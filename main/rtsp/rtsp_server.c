// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "rtsp_server.h"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "audio_receiver.h"
#include "audio_output.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "rtsp_claim.h"
#include "rtsp_conn.h"
#include "rtsp_crypto.h"
#include "rtsp_handlers.h"
#include "rtsp_message.h"
#include "rtsp_relay.h"
#include "rtsp_rsa.h"

#include "ntp_clock.h"
#include "ptp_clock.h"
#include "playback_events.h"
#include "settings.h"
#include "dacp_client.h"

static const char *TAG = "rtsp_server";

#define RTSP_BUFFER_INITIAL 4096
#define RTSP_BUFFER_LARGE   ((size_t)256 * 1024)

#define CLIENT_STACK_SIZE 8192
#define SERVER_STACK_SIZE 4096

static int server_socket = -1;
static TaskHandle_t server_task_handle = NULL;
static bool server_running = false;

// RTSP tasks are restartable. Use dynamic TCB allocation so
// reconnect/start-stop paths cannot reuse static task memory before FreeRTOS
// idle finishes deletion.

// Client slot for tracking connections
typedef struct {
  rtsp_conn_t *conn;
  TaskHandle_t task;
  int socket;
  volatile bool should_stop;
  volatile bool is_old;  // Marked as old client being killed
  volatile bool claimed; // True once this connection starts/owns a session.
                         // Unclaimed connections are passive probes (e.g. the
                         // GET /info iOS sends on wake) and must not disturb
                         // the active session.
  volatile bool remote_control; // Set by a remote-control SETUP: never
                                // claims, and is evicted last
} client_slot_t;

// The session owner, the owner being replaced, and the connections that never
// claim: probes (GET /info, a hub's pair-verify) and remote controls, of which
// the playing iPhone itself keeps one open next to its session and every other
// device reaching the speaker for MediaRemote adds another.
#define RTSP_MAX_CLIENTS 4
static client_slot_t clients[RTSP_MAX_CLIENTS] = {0};
// The slot that owns the session. Written in claim_session() under
// s_slot_mutex, read by the volume API.
static volatile int current_slot = 0;
// Serializes claiming the session against server_task choosing a slot to
// reuse, so the server never stops a connection that is taking over.
static SemaphoreHandle_t s_slot_mutex = NULL;

#define SLOT_EXIT_POLL_MS 100
#define SLOT_EXIT_TIMEOUT 30 // polls, 3 s

// Flag set by the play/pause button to tell the grace period loop
// to send a DACP resume command and keep waiting for reconnect.
static volatile bool s_resume_requested = false;

// Public API for volume control
void airplay_set_volume(float volume_db) {
  client_slot_t *c = &clients[current_slot];
  if (c->conn && !c->is_old) {
    rtsp_conn_set_volume(c->conn, volume_db);
  }
}

int32_t airplay_get_volume_q15(void) {
  client_slot_t *c = &clients[current_slot];
  if (c->conn && !c->is_old) {
    return rtsp_conn_get_volume_q15(c->conn);
  }
  return 16384; // 50% volume for new clients
}

void rtsp_server_request_resume(void) {
  s_resume_requested = true;
}

uint16_t airplay_rtsp_port(void) {
  return settings_airplay_v1() ? 5000 : 7000;
}

// Helper to grow buffer
static uint8_t *grow_buffer(uint8_t *old_buf, size_t old_size, size_t new_size,
                            size_t data_len) {
  (void)old_size;
  uint8_t *new_buf =
      heap_caps_malloc(new_size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!new_buf) {
    new_buf = malloc(new_size);
  }
  if (!new_buf) {
    return NULL;
  }
  if (old_buf && data_len > 0) {
    memcpy(new_buf, old_buf, data_len);
  }
  free(old_buf);
  return new_buf;
}

static void signal_old_client_stop(int old_slot); // forward declaration

// The source has gone, and the MediaRemote sessions its controllers had with
// it went too: close their connections, as Shairport Sync does. They come
// back once the relay is advertised again. Caller holds s_slot_mutex.
static void close_remote_controls(void) {
  rtsp_relay_reset();
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    client_slot_t *c = &clients[i];
    if (c->task != NULL && c->remote_control && !c->should_stop) {
      ESP_LOGI(TAG, "Closing remote control in slot %d", i);
      c->should_stop = true;
      if (c->socket >= 0) {
        shutdown(c->socket, SHUT_RDWR);
      }
    }
  }
}

// Called on the first request of a connection that starts or drives audio
// (rtsp_request_claim()): this connection now owns the session, so the
// previous one is told to stop. Returns false if this connection is itself
// being stopped and must not take over.
static bool claim_session(client_slot_t *slot, const uint8_t *buf) {
  if (slot->claimed) {
    return true;
  }
  // Which request takes the session over (method and path), so a log shows
  // whether a home hub's or a second iPhone's control connection is what
  // stopped a stream.
  const char *req = (const char *)buf;
  int req_line_len = (int)strcspn(req, "\r\n");
  const char *proto = strstr(req, " RTSP/");
  if (proto && proto - req < req_line_len) {
    req_line_len = (int)(proto - req);
  }
  if (req_line_len > 64) {
    req_line_len = 64;
  }
  int idx = (int)(slot - clients);

  xSemaphoreTake(s_slot_mutex, portMAX_DELAY);
  if (slot->should_stop) {
    xSemaphoreGive(s_slot_mutex);
    return false;
  }
  slot->claimed = true;
  // Stop the previous owner only. Probes and remote controls never claimed
  // and hold nothing of the session: a remote control stays open, since the
  // device behind it (often the one now claiming) still uses it.
  bool stopping[RTSP_MAX_CLIENTS] = {false};
  bool replaced = false;
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    if (i != idx && clients[i].claimed && clients[i].task != NULL &&
        !clients[i].is_old) {
      signal_old_client_stop(i);
      stopping[i] = true;
      replaced = true;
    }
  }
  if (replaced) {
    close_remote_controls();
  }
  current_slot = idx;
  xSemaphoreGive(s_slot_mutex);
  ESP_LOGI(TAG, "Slot %d claiming session on \"%.*s\"", idx, req_line_len, req);
  // Whatever the previous owner advertised (relay, its group) is not ours to
  // offer any more; this connection's initial SETUP says what it brings.
  rtsp_session_advert_clear();

  // The old client's cleanup stops audio, NTP and PTP, which are global. Let
  // it finish before this connection's request runs, so it cannot undo the
  // new session's SETUP. Not a task handle comparison: a new task can be
  // given the same handle. is_old alone can be left set if we signal just as
  // the task exits, so stop waiting once the slot has no task either.
  int timeout = SLOT_EXIT_TIMEOUT;
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    while (stopping[i] && clients[i].is_old && clients[i].task != NULL) {
      if (timeout-- <= 0) {
        ESP_LOGW(TAG, "Slot %d still cleaning up, continuing", i);
        break;
      }
      vTaskDelay(pdMS_TO_TICKS(SLOT_EXIT_POLL_MS));
    }
  }
  return true;
}

// Choose the slot for a new connection. Caller holds s_slot_mutex. Never the
// session owner: a connection that has not claimed yet may be only a probe.
// With every slot busy, a probe goes first, then a replaced session still
// cleaning up, and a remote control last.
static int pick_slot_for_new_client(void) {
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    if (clients[i].task == NULL) {
      return i;
    }
  }
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    if (!clients[i].claimed && !clients[i].remote_control) {
      return i; // a probe, or a client that has sent only passive requests
    }
  }
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    if (clients[i].is_old) {
      return i; // a replaced session still cleaning up
    }
  }
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    if (!clients[i].claimed) {
      return i; // a remote control
    }
  }
  return (current_slot + 1) % RTSP_MAX_CLIENTS;
}

// Process buffered RTSP requests
static void process_rtsp_buffer(client_slot_t *slot, uint8_t *buffer,
                                size_t *buf_len) {
  while (*buf_len > 0 && !slot->should_stop) {
    const uint8_t *header_end = rtsp_find_header_end(buffer, *buf_len);
    if (!header_end) {
      break;
    }

    size_t header_len = (size_t)(header_end - buffer) + 4;
    char *header_str = malloc(header_len + 1);
    if (!header_str) {
      *buf_len = 0;
      break;
    }
    memcpy(header_str, buffer, header_len);
    header_str[header_len] = '\0';

    int content_len = rtsp_parse_content_length(header_str);
    if (content_len < 0) {
      content_len = 0;
    }

    size_t total_len = header_len + (size_t)content_len;
    if (total_len > RTSP_BUFFER_LARGE || *buf_len < total_len) {
      free(header_str);
      if (total_len > RTSP_BUFFER_LARGE) {
        *buf_len = 0;
      }
      break;
    }

    // Null-terminate so strcasestr in parse_raw_header won't read past
    // the message boundary (buffer capacity > total_len).
    uint8_t saved = buffer[total_len];
    buffer[total_len] = '\0';
    rtsp_claim_t claim =
        rtsp_request_claim(buffer, total_len, slot->conn->remote_control_only);
    if (claim == RTSP_CLAIM_REMOTE_CONTROL) {
      if (slot->claimed) {
        // Owns the session already: keep treating it as the sender it is.
        ESP_LOGW(TAG,
                 "Slot %d: remote-control SETUP on the session's own "
                 "connection, ignored",
                 (int)(slot - clients));
      } else {
        slot->conn->remote_control_only = true;
        slot->remote_control = true;
        ESP_LOGI(TAG,
                 "Slot %d is a remote control; it leaves the session alone",
                 (int)(slot - clients));
      }
    } else if (claim == RTSP_CLAIM_SESSION && !claim_session(slot, buffer)) {
      // Stopped by the server while taking over: drop the request.
      free(header_str);
      *buf_len = 0;
      break;
    }
    rtsp_dispatch(slot->socket, slot->conn, buffer, total_len);
    buffer[total_len] = saved;
    free(header_str);

    if (*buf_len > total_len) {
      memmove(buffer, buffer + total_len, *buf_len - total_len);
    }
    *buf_len -= total_len;
  }
}

// Client task
static void client_task(void *pvParameters) {
  int slot_idx = (int)(intptr_t)pvParameters;
  client_slot_t *slot = &clients[slot_idx];

  // Create connection state
  rtsp_conn_t *conn = rtsp_conn_create();
  if (!conn) {
    ESP_LOGE(TAG, "Failed to create connection state");
    close(slot->socket);
    slot->socket = -1;
    slot->task = NULL;
    vTaskDelete(NULL);
    return;
  }
  slot->conn = conn;

  // Get client IP address for timing requests
  struct sockaddr_in peer_addr;
  socklen_t peer_len = sizeof(peer_addr);
  if (getpeername(slot->socket, (struct sockaddr *)&peer_addr, &peer_len) ==
      0) {
    conn->client_ip = peer_addr.sin_addr.s_addr;
    ESP_LOGI(TAG, "Client IP: %u.%u.%u.%u",
             (unsigned int)(conn->client_ip & 0xFF),
             (unsigned int)((conn->client_ip >> 8) & 0xFF),
             (unsigned int)((conn->client_ip >> 16) & 0xFF),
             (unsigned int)((conn->client_ip >> 24) & 0xFF));
  }

  // Allocate buffer
  size_t buf_capacity = RTSP_BUFFER_INITIAL;
  uint8_t *buffer = malloc(buf_capacity);
  if (!buffer) {
    ESP_LOGE(TAG, "Failed to allocate buffer");
    rtsp_conn_free(conn);
    slot->conn = NULL;
    close(slot->socket);
    slot->socket = -1;
    slot->task = NULL;
    vTaskDelete(NULL);
    return;
  }

  size_t buf_len = 0;

  // Socket timeout for stop signal responsiveness
  struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
  setsockopt(slot->socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  // Disable Nagle: RTSP control commands (volume, pause) are tiny and must
  // not wait for coalescing/delayed-ACK, which adds tens to hundreds of ms of
  // latency to every command on this connection.
  int nodelay = 1;
  setsockopt(slot->socket, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

  while (server_running && !slot->should_stop) {
    if (conn->encrypted_mode) {
      // Encrypted mode
      while (server_running && conn->encrypted_mode && !slot->should_stop) {
        if (buf_len >= buf_capacity - 1024) {
          size_t new_cap = buf_capacity < RTSP_BUFFER_LARGE ? RTSP_BUFFER_LARGE
                                                            : buf_capacity * 2;
          if (new_cap > RTSP_BUFFER_LARGE) {
            goto cleanup;
          }
          uint8_t *new_buf =
              grow_buffer(buffer, buf_capacity, new_cap, buf_len);
          if (!new_buf) {
            goto cleanup;
          }
          buffer = new_buf;
          buf_capacity = new_cap;
        }

        // A remote control's own sockets must be drained while its RTSP
        // connection is idle, which rtsp_crypto_read_block() never returns
        // from, so wait on all of them and read RTSP only once it has data.
        if (conn->remote_control_only &&
            !rtsp_remote_control_wait(slot->socket, conn, 1000)) {
          continue;
        }
        int block_len = rtsp_crypto_read_block(
            slot->socket, conn, buffer + buf_len, buf_capacity - buf_len);
        if (block_len <= 0) {
          if (slot->should_stop || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            goto cleanup;
          }
          continue;
        }

        buf_len += (size_t)block_len;
        process_rtsp_buffer(slot, buffer, &buf_len);
      }
      goto cleanup;
    }

    // Plain-text mode
    if (buf_len >= buf_capacity - 1024) {
      size_t new_cap = buf_capacity < RTSP_BUFFER_LARGE ? RTSP_BUFFER_LARGE
                                                        : buf_capacity * 2;
      if (new_cap > RTSP_BUFFER_LARGE) {
        break;
      }
      uint8_t *new_buf = grow_buffer(buffer, buf_capacity, new_cap, buf_len);
      if (!new_buf) {
        break;
      }
      buffer = new_buf;
      buf_capacity = new_cap;
    }

    ssize_t recv_len =
        recv(slot->socket, buffer + buf_len, buf_capacity - buf_len, 0);
    if (recv_len <= 0) {
      if (recv_len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        continue;
      }
      break;
    }
    buf_len += (size_t)recv_len;
    process_rtsp_buffer(slot, buffer, &buf_len);
  }

cleanup:
  ESP_LOGI(TAG, "Client slot %d disconnected", slot_idx);
  free(buffer);
  close(slot->socket);
  slot->socket = -1;

  if (!slot->claimed) {
    // Passive probe (e.g. GET /info on phone wake, a hub's pair-verify) or a
    // remote control: never owned a session, so leave audio, NTP, PTP and the
    // session's event port alone. A remote control's own ports close with it.
    rtsp_relay_forget(conn); // before its event socket closes
    if (conn->event_socket >= 0) {
      close(conn->event_socket);
      conn->event_socket = -1;
    }
    rtsp_conn_cleanup(conn);
    rtsp_conn_free(conn);
    slot->conn = NULL;
    slot->should_stop = false;
    slot->is_old = false;
    slot->remote_control = false;
    slot->task = NULL;
    vTaskDelete(NULL);
    return;
  }

  // Immediate: stop audio and NTP
  audio_receiver_stop();
  if (!slot->is_old) {
    // The socket is gone, so the claim on the audio path goes with it. The DACP
    // grace period below only decides when to report a disconnect. A replaced
    // connection releases nothing: is_old is set when the replacement claims
    // the session (its first request that starts audio), so before its SETUP,
    // which already owns the claim.
    audio_receiver_end_session();
    rtsp_session_advert_clear();
    xSemaphoreTake(s_slot_mutex, portMAX_DELAY);
    close_remote_controls();
    xSemaphoreGive(s_slot_mutex);
  }
  audio_output_flush();
  ntp_clock_stop();

  bool has_dacp_remote = conn && conn->protocol_version == 1 &&
                         conn->dacp_id[0] != '\0' &&
                         conn->active_remote[0] != '\0';

  // iOS v1 pause handling needs DACP to distinguish pause from disconnect.
  // Third-party RAOP clients often have no DACP remote; disconnect them
  // immediately instead of delaying slot cleanup with an iOS-only grace path.
  if (has_dacp_remote) {
    if (!slot->should_stop) {
      s_resume_requested = false;
      playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_PAUSED,
                           NULL);

      // Phase 1: let mDNS settle (3 s), but exit early on resume or reconnect
      for (int i = 0; i < 6 && !slot->should_stop; i++) {
        vTaskDelay(pdMS_TO_TICKS(500));
        if (s_resume_requested) {
          ESP_LOGI(TAG,
                   "Resume requested during Phase 1 — skipping to Phase 2");
          break;
        }
      }

      // Phase 2: wait for reconnect as long as DACP service is advertised.
      // Re-probe every ~5 s. The phone unadvertises the service when the
      // user switches away, so disappearance = genuine disconnect.
      if (!slot->should_stop) {
        bool stay = dacp_probe_service() || s_resume_requested;
        if (s_resume_requested) {
          s_resume_requested = false;
          ESP_LOGI(TAG, "Resume requested via button — waiting for reconnect");
          stay = true;
        }
        if (stay) {
          ESP_LOGI(TAG, "DACP still advertised — waiting for reconnect");
        }
        while (stay && !slot->should_stop) {
          // Wait 5 s between probes (10 × 500 ms), checking flags each tick
          for (int i = 0; i < 10 && !slot->should_stop; i++) {
            vTaskDelay(pdMS_TO_TICKS(500));
            if (s_resume_requested) {
              s_resume_requested = false;
              ESP_LOGI(TAG,
                       "Resume requested via button — extending grace period");
            }
          }
          if (slot->should_stop) {
            break;
          }
          // Re-probe: still advertised?
          stay = dacp_probe_service();
          if (stay) {
            ESP_LOGD(TAG, "DACP still advertised — continuing wait");
          } else {
            ESP_LOGI(TAG, "DACP service gone — genuine disconnect");
          }
        }
      }

      if (slot->is_old) {
        // New client connected during grace period — treat as reconnect
        ESP_LOGI(TAG, "Client reconnected during grace period");
      } else {
        ESP_LOGI(TAG, "Grace period expired — full disconnect");
        dacp_clear_session();
        playback_events_emit(PLAYBACK_SOURCE_AIRPLAY,
                             PLAYBACK_EVENT_DISCONNECTED, NULL);
      }
    } else {
      // Forcefully stopped (server shutdown or replaced by new client)
      dacp_clear_session();
      playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_DISCONNECTED,
                           NULL);
    }
  } else {
    // v2 / unknown — no grace period, clear immediately.
    dacp_clear_session();
    playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_DISCONNECTED,
                         NULL);
  }

  // When being replaced by a new client (is_old), skip global state changes —
  // the new session's SETUP already manages PTP and the event port task.
  if (!slot->is_old) {
    ptp_clock_init(); // Restart PTP (stopped during v1 SETUP to free sockets)
    rtsp_stop_event_port_task();
  } else if (rtsp_event_port_listen_socket() >= 0 &&
             rtsp_event_port_listen_socket() == conn->event_socket) {
    // Old task still using our socket — stop it before closing
    rtsp_stop_event_port_task();
  }

  if (conn->event_socket >= 0) {
    close(conn->event_socket);
    conn->event_socket = -1;
  }

  // Clear PTP clock for fresh sync on next connection. Done here, not in
  // rtsp_conn_cleanup(), so a passive probe closing cannot wipe the clock
  // of the session that is still playing.
  ptp_clock_clear();

  rtsp_conn_cleanup(conn);
  rtsp_conn_free(conn);

  slot->conn = NULL;
  slot->socket = -1;
  slot->should_stop = false;
  slot->is_old = false;
  slot->claimed = false;
  slot->remote_control = false;
  slot->task = NULL;

  vTaskDelete(NULL);
}

// Signal old client to stop (non-blocking)
static void signal_old_client_stop(int old_slot) {
  client_slot_t *old = &clients[old_slot];
  if (old->task == NULL) {
    return;
  }

  ESP_LOGI(TAG, "Signaling old client to stop");
  old->is_old = true;
  old->should_stop = true;

  // Shutdown socket to unblock recv
  if (old->socket >= 0) {
    shutdown(old->socket, SHUT_RDWR);
  }
  // Task will clean itself up
}

static void server_task(void *pvParameters) {
  (void)pvParameters;

  struct sockaddr_in server_addr, client_addr;
  socklen_t client_addr_len = sizeof(client_addr);

  if (s_slot_mutex == NULL) {
    s_slot_mutex = xSemaphoreCreateMutex();
    if (s_slot_mutex == NULL) {
      ESP_LOGE(TAG, "Failed to create slot mutex");
      server_task_handle = NULL;
      vTaskDelete(NULL);
      return;
    }
  }

  // Initialize slots
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    clients[i].socket = -1;
    clients[i].conn = NULL;
    clients[i].task = NULL;
    clients[i].should_stop = false;
    clients[i].is_old = false;
    clients[i].claimed = false;
    clients[i].remote_control = false;
  }

  server_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (server_socket < 0) {
    ESP_LOGE(TAG, "Failed to create socket: %d", errno);
    server_task_handle = NULL;
    vTaskDelete(NULL);
    return;
  }

  int opt = 1;
  setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  memset(&server_addr, 0, sizeof(server_addr));
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  server_addr.sin_port = htons(airplay_rtsp_port());

  if (bind(server_socket, (struct sockaddr *)&server_addr,
           sizeof(server_addr)) < 0) {
    ESP_LOGE(TAG, "Failed to bind: %d", errno);
    close(server_socket);
    server_socket = -1;
    server_task_handle = NULL;
    vTaskDelete(NULL);
    return;
  }

  if (listen(server_socket, 5) < 0) {
    ESP_LOGE(TAG, "Failed to listen: %d", errno);
    close(server_socket);
    server_socket = -1;
    server_task_handle = NULL;
    vTaskDelete(NULL);
    return;
  }

  ESP_LOGI(TAG, "RTSP server listening on port %d", airplay_rtsp_port());
  server_running = true;

  while (server_running) {
    int new_socket = accept(server_socket, (struct sockaddr *)&client_addr,
                            &client_addr_len);
    if (new_socket < 0) {
      if (server_running) {
        ESP_LOGE(TAG, "Failed to accept: %d", errno);
      }
      continue;
    }

    ESP_LOGI(TAG, "New client connected");

    // The previous session is not stopped here. It is stopped in
    // claim_session() once the new connection sends a request that starts or
    // drives audio (rtsp_request_claim()), so a probe like GET /info or a
    // hub's pair-verify, or a remote control, cannot kill active playback.
    xSemaphoreTake(s_slot_mutex, portMAX_DELAY);
    int new_slot = pick_slot_for_new_client();
    bool busy = clients[new_slot].task != NULL;
    if (busy) {
      // Its should_stop also stops it from claiming the session meanwhile.
      clients[new_slot].should_stop = true;
      if (clients[new_slot].socket >= 0) {
        shutdown(clients[new_slot].socket, SHUT_RDWR);
      }
    }
    xSemaphoreGive(s_slot_mutex);

    // With static TCBs we MUST NOT reuse a slot until its task is deleted.
    if (busy) {
      int timeout = SLOT_EXIT_TIMEOUT;
      while (clients[new_slot].task != NULL && timeout > 0) {
        vTaskDelay(pdMS_TO_TICKS(SLOT_EXIT_POLL_MS));
        timeout--;
      }
      if (clients[new_slot].task != NULL) {
        ESP_LOGE(TAG, "Slot %d task did not exit in time", new_slot);
        close(new_socket);
        continue;
      }
    }

    xSemaphoreTake(s_slot_mutex, portMAX_DELAY);
    clients[new_slot].socket = new_socket;
    clients[new_slot].should_stop = false;
    clients[new_slot].is_old = false;
    clients[new_slot].claimed = false;
    clients[new_slot].remote_control = false;

    // Start new client task immediately. It blocks on the mutex if it tries
    // to claim before this section ends.
    clients[new_slot].task = NULL;
    BaseType_t task_ret =
        xTaskCreate(client_task, "rtsp_client", CLIENT_STACK_SIZE,
                    (void *)(intptr_t)new_slot, 5, &clients[new_slot].task);
    if (task_ret != pdPASS || clients[new_slot].task == NULL) {
      ESP_LOGE(TAG, "Failed to create client task");
      close(new_socket);
      clients[new_slot].socket = -1;
    }
    xSemaphoreGive(s_slot_mutex);
  }

  // Stop all clients
  for (int i = 0; i < RTSP_MAX_CLIENTS; i++) {
    if (clients[i].task != NULL) {
      clients[i].should_stop = true;
      if (clients[i].socket >= 0) {
        shutdown(clients[i].socket, SHUT_RDWR);
      }
    }
  }

  vTaskDelay(pdMS_TO_TICKS(500));

  if (server_socket >= 0) {
    close(server_socket);
    server_socket = -1;
  }

  server_task_handle = NULL;
  vTaskDelete(NULL);
}

static bool rtsp_server_wait_for_task_stopped(int timeout_ticks) {
  while (server_task_handle != NULL && timeout_ticks-- > 0) {
    vTaskDelay(pdMS_TO_TICKS(50));
  }
  return server_task_handle == NULL;
}

esp_err_t rtsp_server_start(void) {
  if (server_task_handle != NULL) {
    if (server_running) {
      return ESP_ERR_INVALID_STATE;
    }
    ESP_LOGW(TAG, "RTSP server task still stopping, waiting");
    if (!rtsp_server_wait_for_task_stopped(40)) {
      ESP_LOGE(TAG, "Previous RTSP server task did not stop");
      return ESP_ERR_INVALID_STATE;
    }
  }

  // Parsing the key and deriving the first blinding pair costs the best part
  // of a second; a sender waiting on its OPTIONS response gives up before
  // that. Do it before the listener exists so it cannot land mid-request.
  rsa_init();
  rtsp_relay_init();

  BaseType_t task_ret =
      xTaskCreate(server_task, "rtsp_server", SERVER_STACK_SIZE, NULL, 5,
                  &server_task_handle);
  if (task_ret != pdPASS || server_task_handle == NULL) {
    return ESP_FAIL;
  }

  return ESP_OK;
}

void rtsp_server_stop(void) {
  server_running = false;

  if (server_socket >= 0) {
    shutdown(server_socket, SHUT_RDWR);
    close(server_socket);
    server_socket = -1;
  }

  if (server_task_handle != NULL) {
    if (!rtsp_server_wait_for_task_stopped(40)) {
      ESP_LOGW(TAG, "RTSP server task did not exit within timeout");
    }
  }
}
