// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "rtsp_handlers.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sodium.h"

#include "audio_output.h"
#include "audio_receiver.h"
#include "audio_stream.h"
#ifdef CONFIG_BT_A2DP_ENABLE
#include "a2dp_sink.h"
#include "dac.h"
#endif
#include "hap.h"
#include "hap_pairings.h"
#include "ntp_clock.h"
#include "ptp_clock.h"
#include "plist.h"
#include "rtsp_events.h"
#include "rtsp_fairplay.h"
#include "rtsp_relay.h"
#include "rtsp_rsa.h"
#include "settings.h"
#include "socket_utils.h"
#include "tlv8.h"

#include "playback_control.h"
#include "playback_events.h"
#include "dacp_client.h"

static const char *TAG = "rtsp_handlers";
// MediaRemote relay and remote-control connections, under their own tag so
// they can be filtered (or raised to debug: esp_log_level_set("mrp_relay")).
static const char *RELAY_TAG = "mrp_relay";

uint64_t airplay_features(void) {
  return settings_airplay_v1() ? UINT64_C(0x5C4A00) : UINT64_C(0x1C340405C4A00);
}

#define STATUS_FLAG_AUDIO_LINK        (1U << 2)
#define STATUS_FLAG_HK_ACCESS_CONTROL (1U << 10)
#define STATUS_FLAG_SUPPORTS_RELAY    (1U << 11)

// Set by the session owner's initial SETUP, cleared when the session ends or
// is taken over. Read by mDNS from other tasks, hence the lock.
static rtsp_session_advert_t s_advert;
static portMUX_TYPE s_advert_lock = portMUX_INITIALIZER_UNLOCKED;
static void (*s_advert_change_cb)(void);

void rtsp_session_advert_get(rtsp_session_advert_t *out) {
  taskENTER_CRITICAL(&s_advert_lock);
  *out = s_advert;
  taskEXIT_CRITICAL(&s_advert_lock);
}

void rtsp_session_advert_set_change_cb(void (*cb)(void)) {
  s_advert_change_cb = cb;
}

static void session_advert_set(const rtsp_session_advert_t *advert) {
  taskENTER_CRITICAL(&s_advert_lock);
  bool changed = memcmp(&s_advert, advert, sizeof(s_advert)) != 0;
  s_advert = *advert;
  taskEXIT_CRITICAL(&s_advert_lock);
  if (changed) {
    ESP_LOGI(RELAY_TAG, "Advertising relay=%d group=%s leader=%d",
             advert->relay, advert->group_uuid[0] ? advert->group_uuid : "-",
             advert->group_has_leader);
    if (s_advert_change_cb) {
      s_advert_change_cb();
    }
  }
}

void rtsp_session_advert_clear(void) {
  rtsp_session_advert_t none = {0};
  session_advert_set(&none);
}

uint32_t airplay_status_flags(void) {
  uint32_t flags = STATUS_FLAG_AUDIO_LINK;
  if (settings_airplay_v1()) {
    return flags;
  }
  if (hap_homekit_access_control()) {
    flags |= STATUS_FLAG_HK_ACCESS_CONTROL;
  }
  taskENTER_CRITICAL(&s_advert_lock);
  bool relay = s_advert.relay;
  taskEXIT_CRITICAL(&s_advert_lock);
  if (relay) {
    flags |= STATUS_FLAG_SUPPORTS_RELAY;
  }
  return flags;
}

// ============================================================================
// Codec Registry
// ============================================================================
// To add a new codec, add an entry to codec_registry[] below.

static void configure_codec(audio_format_t *fmt, const char *name, int64_t sr,
                            int64_t spf) {
  strlcpy(fmt->codec, name, sizeof(fmt->codec));
  fmt->sample_rate = (int)sr;
  fmt->channels = 2;
  fmt->bits_per_sample = 16;
  fmt->frame_size = (int)spf;
  fmt->max_samples_per_frame = (uint32_t)spf;
  fmt->sample_size = 16;
  fmt->num_channels = 2;
  fmt->sample_rate_config = (uint32_t)sr;
}

// Codec registry - add new codecs here
// ct values: 1=PCM (L16 big-endian, e.g. AirFlash), 2=ALAC, 4=AAC, 8=AAC-ELD,
// 64=OPUS (based on AirPlay 2 protocol)
static const rtsp_codec_t codec_registry[] = {{"PCM", 1},   {"ALAC", 2},
                                              {"AAC", 4},   {"AAC-ELD", 8},
                                              {"OPUS", 64}, {NULL, 0}};

bool rtsp_codec_configure(int64_t type_id, audio_format_t *fmt,
                          int64_t sample_rate, int64_t samples_per_frame) {
  for (const rtsp_codec_t *codec = codec_registry; codec->name; codec++) {
    if (codec->type_id == type_id) {
      configure_codec(fmt, codec->name, sample_rate, samples_per_frame);
      ESP_LOGI(TAG, "Configured codec: %s (ct=%lld, sr=%lld, spf=%lld)",
               codec->name, (long long)type_id, (long long)sample_rate,
               (long long)samples_per_frame);
      return true;
    }
  }
  // Default to ALAC if unknown codec type
  ESP_LOGW(TAG, "Unknown codec type %lld, defaulting to ALAC",
           (long long)type_id);
  configure_codec(fmt, "ALAC", sample_rate, samples_per_frame);
  return false;
}

// Event port task state
#define EVENT_STACK_SIZE 4096 // decrypts late answers

// Default playout latency for realtime (type 96) streams when SETUP does not
// carry a usable latencyMin: 11025 samples = 250 ms at 44.1 kHz.  This is the
// standard AirPlay realtime-stream minimum latency; senders transmit audio
// ~2 s (88200 samples) ahead of this deadline.
#define AIRPLAY_RT_LATENCY_DEFAULT_SAMPLES 11025
static int event_client_socket = -1;
// Guards event_client_socket between the event task (accept,
// close) and rtsp_events.c (POST /command and its response)
static SemaphoreHandle_t event_io_mutex = NULL;
static int event_listen_socket = -1;
static TaskHandle_t event_task_handle = NULL;
static volatile bool event_task_should_stop = false;

void rtsp_get_device_id(char *device_id, size_t len) {
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  snprintf(device_id, len, "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1],
           mac[2], mac[3], mac[4], mac[5]);
}

static int rtsp_create_udp_socket(uint16_t *port) {
  uint16_t bound_port = 0;
  int sock = socket_utils_bind_udp(0, 0, 0, &bound_port);
  if (sock < 0) {
    return -1;
  }
  if (port) {
    *port = bound_port;
  }
  return sock;
}

static int rtsp_create_event_socket(uint16_t *port) {
  uint16_t bound_port = 0;
  int sock = socket_utils_bind_tcp_listener(0, 1, false, &bound_port);
  if (sock < 0) {
    return -1;
  }
  if (port) {
    *port = bound_port;
  }
  return sock;
}

// What a controller sends on its own sockets is read and thrown away, but
// logged: the first bytes of each connection, and the total when it closes.
#define RC_DRAIN_CHUNK 256
#define RC_LOG_BYTES   24

static void rc_log_first_bytes(const char *what, int idx, const uint8_t *buf,
                               size_t len) {
  char hex[RC_LOG_BYTES * 2 + 1];
  size_t n = len < RC_LOG_BYTES ? len : RC_LOG_BYTES;
  for (size_t i = 0; i < n; i++) {
    snprintf(hex + i * 2, 3, "%02x", buf[i]);
  }
  hex[n * 2] = '\0';
  ESP_LOGD(RELAY_TAG, "Remote control: %s %d first bytes (%u): %s%s", what, idx,
           (unsigned)len, hex, len > n ? "..." : "");
}

// Reads everything queued on sock. Returns false once the peer has closed or
// the socket failed, so the caller closes it.
static bool rc_drain(int sock, uint32_t *total, const char *what, int idx) {
  uint8_t buf[RC_DRAIN_CHUNK];
  for (;;) {
    ssize_t n = recv(sock, buf, sizeof(buf), MSG_DONTWAIT);
    if (n > 0) {
      if (*total == 0) {
        rc_log_first_bytes(what, idx, buf, (size_t)n);
      }
      *total += (uint32_t)n;
      continue;
    }
    if (n == 0) {
      return false;
    }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
  }
}

static int rc_accept(int listener, const char *what) {
  struct sockaddr_in addr;
  socklen_t addr_len = sizeof(addr);
  int client = accept(listener, (struct sockaddr *)&addr, &addr_len);
  if (client < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
    ESP_LOGW(RELAY_TAG, "Remote control: %s accept failed: %d", what, errno);
  }
  return client;
}

static void rc_service(rtsp_conn_t *conn) {
  if (conn->event_socket >= 0 && conn->rc_event_client < 0) {
    int client = rc_accept(conn->event_socket, "event");
    if (client >= 0) {
      // Relayed messages are written to it from the source's task: never
      // let a controller that stopped reading hold that task for long.
      struct timeval send_timeout = {.tv_sec = 2, .tv_usec = 0};
      setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &send_timeout,
                 sizeof(send_timeout));
      rtsp_relay_set_event_client(conn, client);
      conn->rc_event_bytes = 0;
      // One controller per connection: the listener is done, and sockets are
      // scarce with a session, its remote controls and the web UI all open.
      close(conn->event_socket);
      conn->event_socket = -1;
      ESP_LOGD(RELAY_TAG, "Remote control: event client connected");
    }
  }
  if (conn->rc_event_client >= 0 &&
      !rc_drain(conn->rc_event_client, &conn->rc_event_bytes, "event", 0)) {
    ESP_LOGD(RELAY_TAG, "Remote control: event connection closed, %u bytes",
             (unsigned)conn->rc_event_bytes);
    rtsp_relay_set_event_client(conn, -1);
  }

  while (conn->rc_data_socket >= 0) {
    int client = rc_accept(conn->rc_data_socket, "data");
    if (client < 0) {
      break;
    }
    int slot = -1;
    for (int i = 0; i < RTSP_RC_DATA_CLIENTS && slot < 0; i++) {
      if (conn->rc_data_clients[i] < 0) {
        slot = i;
      }
    }
    if (slot < 0) {
      ESP_LOGW(RELAY_TAG, "Remote control: no room for another data "
                          "connection, closing it");
      close(client);
      continue;
    }
    conn->rc_data_clients[slot] = client;
    conn->rc_data_bytes[slot] = 0;
    ESP_LOGD(RELAY_TAG, "Remote control: data connection %d accepted", slot);
  }
  for (int i = 0; i < RTSP_RC_DATA_CLIENTS; i++) {
    if (conn->rc_data_clients[i] >= 0 &&
        !rc_drain(conn->rc_data_clients[i], &conn->rc_data_bytes[i], "data",
                  i)) {
      ESP_LOGD(RELAY_TAG, "Remote control: data connection %d closed, %u bytes",
               i, (unsigned)conn->rc_data_bytes[i]);
      close(conn->rc_data_clients[i]);
      conn->rc_data_clients[i] = -1;
    }
  }
}

static void rc_fd_add(int fd, fd_set *set, int *max_fd) {
  if (fd >= 0) {
    FD_SET(fd, set);
    if (fd > *max_fd) {
      *max_fd = fd;
    }
  }
}

bool rtsp_remote_control_wait(int rtsp_socket, rtsp_conn_t *conn,
                              int timeout_ms) {
  fd_set readable;
  FD_ZERO(&readable);
  int max_fd = -1;
  rc_fd_add(rtsp_socket, &readable, &max_fd);
  rc_fd_add(conn->event_socket, &readable, &max_fd);
  rc_fd_add(conn->rc_event_client, &readable, &max_fd);
  rc_fd_add(conn->rc_data_socket, &readable, &max_fd);
  for (int i = 0; i < RTSP_RC_DATA_CLIENTS; i++) {
    rc_fd_add(conn->rc_data_clients[i], &readable, &max_fd);
  }
  struct timeval tv = {.tv_sec = timeout_ms / 1000,
                       .tv_usec = (timeout_ms % 1000) * 1000};
  int ready = select(max_fd + 1, &readable, NULL, NULL, &tv);
  if (ready < 0) {
    return true; // let the blocking read report what is wrong
  }
  rc_service(conn);
  rtsp_relay_retry(conn);
  return ready > 0 && FD_ISSET(rtsp_socket, &readable);
}

static void ensure_stream_ports(rtsp_conn_t *conn, bool buffered) {
  int temp_socket = 0;
  if (!buffered && conn->data_port == 0) {
    temp_socket = rtsp_create_udp_socket(&conn->data_port);
    if (temp_socket > 0) {
      close(temp_socket);
    }
  }
  if (conn->control_port == 0) {
    temp_socket = rtsp_create_udp_socket(&conn->control_port);
    if (temp_socket > 0) {
      close(temp_socket);
    }
  }
  if (conn->timing_port == 0) {
    // Allocate a timing port for RTSP response (required by protocol)
    // Note: For AirPlay 1, we send timing requests TO the client, not receive
    // them
    temp_socket = rtsp_create_udp_socket(&conn->timing_port);
    if (temp_socket > 0) {
      close(temp_socket);
    }
  }
}

static bool start_ntp_timing_or_fail(int socket, rtsp_conn_t *conn,
                                     const rtsp_request_t *req) {
  if (conn->client_timing_port == 0 || conn->client_ip == 0) {
    return true;
  }

  esp_err_t err =
      ntp_clock_start_client(conn->client_ip, conn->client_timing_port);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to start NTP timing client: %s",
             esp_err_to_name(err));
    rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                       NULL, 0);
    return false;
  }
  return true;
}

static bool start_audio_receiver_or_fail(int socket, rtsp_conn_t *conn,
                                         const rtsp_request_t *req,
                                         int64_t stream_type) {
#ifdef CONFIG_BT_A2DP_ENABLE
  // Tear the BT radio down here rather than waiting for the coex task's
  // PLAYING event: that lands ~600 ms after RECORD, by which time these tasks
  // have already tried and failed to allocate their stacks.
  if (!bt_a2dp_sink_is_connected()) {
    (void)bt_a2dp_sink_suspend();
  }
#endif
  audio_receiver_set_stream_type((audio_stream_type_t)stream_type);
  esp_err_t err = audio_receiver_start_stream(
      conn->data_port, conn->control_port, conn->buffered_port);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to start audio receiver: %s", esp_err_to_name(err));
    rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                       NULL, 0);
    return false;
  }
  return true;
}

// Event port task - handles AirPlay 2 session persistence
static void event_port_task(void *pvParameters) {
  int listen_socket = (int)(intptr_t)pvParameters;
  event_listen_socket = listen_socket;

  while (!event_task_should_stop && listen_socket >= 0) {
    fd_set read_fds;
    FD_ZERO(&read_fds);
    FD_SET(listen_socket, &read_fds);

    struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
    int ret = select(listen_socket + 1, &read_fds, NULL, NULL, &tv);

    if (event_task_should_stop) {
      break;
    }

    if (ret < 0) {
      if (errno != EINTR && !event_task_should_stop) {
        ESP_LOGE(TAG, "Event port select error: %d", errno);
      }
      break;
    }

    if (ret == 0) {
      continue;
    }

    // Check stop flag after select unblocks (shutdown() makes socket readable)
    if (event_task_should_stop) {
      break;
    }

    if (FD_ISSET(listen_socket, &read_fds)) {
      struct sockaddr_in client_addr;
      socklen_t addr_len = sizeof(client_addr);
      int client =
          accept(listen_socket, (struct sockaddr *)&client_addr, &addr_len);
      if (client < 0) {
        if (!event_task_should_stop) {
          ESP_LOGE(TAG, "Event port accept error: %d", errno);
        }
        break; // Don't continue - socket is likely invalid
      }

      xSemaphoreTake(event_io_mutex, portMAX_DELAY);
      if (event_client_socket >= 0) {
        close(event_client_socket);
      }
      event_client_socket = client;
      // Answers to POST /command arrive within ms; never block the caller
      // (button task, web UI) for long
      struct timeval rcv_timeout = {.tv_sec = 1, .tv_usec = 0};
      setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &rcv_timeout,
                 sizeof(rcv_timeout));
      rtsp_events_on_client();
      xSemaphoreGive(event_io_mutex);
      ESP_LOGI(TAG, "Event client connected");
      playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_CONNECTED,
                           NULL);

      // Monitor connection for disconnection
      while (event_client_socket >= 0 && !event_task_should_stop) {
        fd_set cfds;
        FD_ZERO(&cfds);
        FD_SET(event_client_socket, &cfds);
        struct timeval ctv = {.tv_sec = 1, .tv_usec = 0};

        ret = select(event_client_socket + 1, &cfds, NULL, NULL, &ctv);
        if (ret < 0) {
          break;
        }
        // Check stop flag after select unblocks
        if (event_task_should_stop) {
          break;
        }
        if (ret > 0 && FD_ISSET(event_client_socket, &cfds)) {
          // A response to POST /command also makes the socket
          // readable. Peek without blocking under the lock (rtsp_events.c
          // reads it), and do not spin on half a block.
          char buf[16];
          xSemaphoreTake(event_io_mutex, portMAX_DELAY);
          ssize_t n = recv(event_client_socket, buf, sizeof(buf),
                           MSG_PEEK | MSG_DONTWAIT);
          bool closed =
              n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK);
          if (closed) {
            close(event_client_socket);
            event_client_socket = -1;
          } else if (n > 0) {
            // Whoever waits for an answer holds the lock: this one is late.
            rtsp_events_on_readable(event_client_socket);
          }
          xSemaphoreGive(event_io_mutex);
          if (closed) {
            break;
          }
          if (n > 0) {
            vTaskDelay(pdMS_TO_TICKS(20));
          }
        }
      }
    }
  }

  xSemaphoreTake(event_io_mutex, portMAX_DELAY);
  if (event_client_socket >= 0) {
    close(event_client_socket);
    event_client_socket = -1;
  }
  // The keys end with the event port
  rtsp_events_clear();
  xSemaphoreGive(event_io_mutex);
  event_listen_socket = -1;
  event_task_handle = NULL;
  vTaskDelete(NULL);
}

static bool event_port_wait_for_task_stopped(int timeout_ticks) {
  while (event_task_handle != NULL && timeout_ticks-- > 0) {
    vTaskDelay(pdMS_TO_TICKS(50));
  }
  return event_task_handle == NULL;
}

esp_err_t rtsp_start_event_port_task(int listen_socket) {
  if (event_task_handle != NULL) {
    rtsp_stop_event_port_task();
    if (!event_port_wait_for_task_stopped(20)) {
      ESP_LOGE(TAG, "Previous event port task did not stop");
      return ESP_ERR_INVALID_STATE;
    }
  }
  if (event_io_mutex == NULL) {
    event_io_mutex = xSemaphoreCreateMutex();
    if (event_io_mutex == NULL) {
      return ESP_ERR_NO_MEM;
    }
  }
  event_task_should_stop = false;
  event_listen_socket = -1;
  event_task_handle = NULL;
  BaseType_t ret =
      xTaskCreate(event_port_task, "event_port", EVENT_STACK_SIZE,
                  (void *)(intptr_t)listen_socket, 5, &event_task_handle);
  if (ret != pdPASS) {
    event_task_handle = NULL;
    ESP_LOGE(TAG, "Failed to create event port task");
    return ESP_FAIL;
  }
  return ESP_OK;
}

int rtsp_event_port_listen_socket(void) {
  return event_listen_socket;
}

// See rtsp_handlers.h
int rtsp_event_client_lock(void) {
  if (event_io_mutex == NULL) {
    return -1;
  }
  xSemaphoreTake(event_io_mutex, portMAX_DELAY);
  return event_client_socket;
}

void rtsp_event_client_unlock(void) {
  if (event_io_mutex != NULL) {
    xSemaphoreGive(event_io_mutex);
  }
}

bool rtsp_event_client_connected(void) {
  return event_client_socket >= 0;
}

void rtsp_stop_event_port_task(void) {
  if (event_task_handle == NULL) {
    return;
  }

  // Signal task to stop
  event_task_should_stop = true;

  // Shutdown sockets to unblock select()
  if (event_client_socket >= 0) {
    shutdown(event_client_socket, SHUT_RDWR);
  }
  if (event_listen_socket >= 0) {
    shutdown(event_listen_socket, SHUT_RDWR);
  }

  if (!event_port_wait_for_task_stopped(20)) {
    ESP_LOGW(TAG, "Event port task did not exit within timeout");
  }
}

// Forward declarations of handlers
static void handle_options(int socket, rtsp_conn_t *conn,
                           const rtsp_request_t *req, const uint8_t *raw,
                           size_t raw_len);
static void handle_get(int socket, rtsp_conn_t *conn, const rtsp_request_t *req,
                       const uint8_t *raw, size_t raw_len);
static void handle_post(int socket, rtsp_conn_t *conn,
                        const rtsp_request_t *req, const uint8_t *raw,
                        size_t raw_len);
static void handle_announce(int socket, rtsp_conn_t *conn,
                            const rtsp_request_t *req, const uint8_t *raw,
                            size_t raw_len);
static void handle_setup(int socket, rtsp_conn_t *conn,
                         const rtsp_request_t *req, const uint8_t *raw,
                         size_t raw_len);
static void handle_record(int socket, rtsp_conn_t *conn,
                          const rtsp_request_t *req, const uint8_t *raw,
                          size_t raw_len);
static void handle_set_parameter(int socket, rtsp_conn_t *conn,
                                 const rtsp_request_t *req, const uint8_t *raw,
                                 size_t raw_len);
static void handle_get_parameter(int socket, rtsp_conn_t *conn,
                                 const rtsp_request_t *req, const uint8_t *raw,
                                 size_t raw_len);
static void handle_pause(int socket, rtsp_conn_t *conn,
                         const rtsp_request_t *req, const uint8_t *raw,
                         size_t raw_len);
static void handle_flush(int socket, rtsp_conn_t *conn,
                         const rtsp_request_t *req, const uint8_t *raw,
                         size_t raw_len);
static void handle_flushbuffered(int socket, rtsp_conn_t *conn,
                                 const rtsp_request_t *req, const uint8_t *raw,
                                 size_t raw_len);
static void handle_teardown(int socket, rtsp_conn_t *conn,
                            const rtsp_request_t *req, const uint8_t *raw,
                            size_t raw_len);
static void handle_setrateanchortime(int socket, rtsp_conn_t *conn,
                                     const rtsp_request_t *req,
                                     const uint8_t *raw, size_t raw_len);
static void handle_setpeers(int socket, rtsp_conn_t *conn,
                            const rtsp_request_t *req, const uint8_t *raw,
                            size_t raw_len);

// Dispatch table
static const rtsp_method_handler_t method_handlers[] = {
    {"OPTIONS", handle_options},
    {"GET", handle_get},
    {"POST", handle_post},
    {"ANNOUNCE", handle_announce},
    {"SETUP", handle_setup},
    {"RECORD", handle_record},
    {"SET_PARAMETER", handle_set_parameter},
    {"GET_PARAMETER", handle_get_parameter},
    {"PAUSE", handle_pause},
    {"FLUSH", handle_flush},
    {"FLUSHBUFFERED", handle_flushbuffered},
    {"TEARDOWN", handle_teardown},
    {"SETRATEANCHORTIME", handle_setrateanchortime},
    {"SETPEERS", handle_setpeers},
    {"SETPEERSX", handle_setpeers},
    {NULL, NULL}};

// Parse a named header value from raw RTSP request data (case-insensitive).
// Returns pointer to a static buffer with the trimmed value, or NULL.
static const char *parse_raw_header(const uint8_t *raw, size_t raw_len,
                                    const char *name) {
  static __thread char value_buf[64]; // one per RTSP task
  if (!raw || !name) {
    return NULL;
  }

  const uint8_t *header_end = rtsp_find_header_end(raw, raw_len);
  if (!header_end) {
    return NULL;
  }

  const char *line = (const char *)raw;
  const char *end = (const char *)header_end;
  size_t name_len = strlen(name);

  while (line < end) {
    const char *line_end = line;
    while (line_end < end && *line_end != '\r' && *line_end != '\n') {
      line_end++;
    }

    if ((size_t)(line_end - line) >= name_len &&
        strncasecmp(line, name, name_len) == 0) {
      const char *hdr = line + name_len;
      // Skip optional whitespace
      while (hdr < line_end && (*hdr == ' ' || *hdr == '\t')) {
        hdr++;
      }

      size_t i = 0;
      while (i < sizeof(value_buf) - 1 && hdr < line_end) {
        value_buf[i] = *hdr;
        hdr++;
        i++;
      }
      value_buf[i] = '\0';
      return value_buf;
    }

    line = line_end;
    while (line < end && (*line == '\r' || *line == '\n')) {
      line++;
    }
  }

  return NULL;
}

static bool request_uses_rtsp(const rtsp_request_t *req) {
  return req && strncasecmp(req->protocol, "RTSP/", 5) == 0;
}

// Requests that start, stop or steer audio. On a remote-control connection
// they are answered and nothing is done: the audio, its volume and its clock
// belong to the device that plays (the Home app's add flow sends RECORD and
// TEARDOWN on its remote-control session).
static bool remote_control_ignores(const char *method) {
  static const char *const k_methods[] = {
      "ANNOUNCE",      "RECORD",   "SET_PARAMETER",     "PAUSE",    "FLUSH",
      "FLUSHBUFFERED", "TEARDOWN", "SETRATEANCHORTIME", "SETPEERS", "SETPEERSX",
  };
  for (size_t i = 0; i < sizeof(k_methods) / sizeof(k_methods[0]); i++) {
    if (strcasecmp(method, k_methods[i]) == 0) {
      return true;
    }
  }
  return false;
}

int rtsp_dispatch(int socket, rtsp_conn_t *conn, const uint8_t *raw_request,
                  size_t raw_len) {
  rtsp_request_t req;
  if (rtsp_request_parse(raw_request, raw_len, &req) < 0) {
    ESP_LOGW(TAG, "Failed to parse RTSP request");
    return -1;
  }

  ESP_LOGD(TAG, "<- %s %s", req.method, req.path);

  // Extract DACP headers if present (AirPlay 1 only — modern iOS AirPlay 2
  // does not send these; it uses MRP for remote control instead).
  // parse_raw_header uses a static buffer — copy before calling again.
  if (conn->dacp_id[0] == '\0') {
    const char *val = parse_raw_header(raw_request, raw_len, "DACP-ID:");
    if (val) {
      strlcpy(conn->dacp_id, val, sizeof(conn->dacp_id));
      ESP_LOGI(TAG, "DACP-ID: %s (from %s)", conn->dacp_id, req.method);
    }
  }
  if (conn->active_remote[0] == '\0') {
    const char *val = parse_raw_header(raw_request, raw_len, "Active-Remote:");
    if (val) {
      strlcpy(conn->active_remote, val, sizeof(conn->active_remote));
      ESP_LOGI(TAG, "Active-Remote: %s (from %s)", conn->active_remote,
               req.method);
    }
  }
  // Update DACP client session when both identifiers are available
  if (conn->dacp_id[0] != '\0' && conn->active_remote[0] != '\0') {
    dacp_set_session(conn->dacp_id, conn->active_remote, conn->client_ip);
  }

  if (conn->remote_control_only && remote_control_ignores(req.method)) {
    ESP_LOGD(RELAY_TAG, "Remote control: %s answered, nothing done",
             req.method);
    rtsp_send_ok(socket, conn, req.cseq);
    return 0;
  }

  // Find handler in dispatch table
  for (const rtsp_method_handler_t *h = method_handlers; h->method; h++) {
    if (strcasecmp(req.method, h->method) == 0) {
      h->handler(socket, conn, &req, raw_request, raw_len);
      return 0;
    }
  }

  ESP_LOGW(TAG, "Unknown method: %s", req.method);
  if (request_uses_rtsp(&req)) {
    rtsp_send_response(socket, conn, 501, "Not Implemented", req.cseq,
                       "Content-Type: text/plain\r\n", "Not Implemented", 15);
  } else {
    rtsp_send_http_response(socket, conn, 501, "Not Implemented", "text/plain",
                            "Not Implemented", 15);
  }
  return 0;
}

// ============================================================================
// Handler implementations
// ============================================================================

static void handle_options(int socket, rtsp_conn_t *conn,
                           const rtsp_request_t *req, const uint8_t *raw,
                           size_t raw_len) {
  // AirPlay v1: handle Apple-Challenge if present. Triggered by request
  // shape, so safe unconditionally — iOS in AirPlay 2 mode does not send
  // this header.
  const char *challenge = parse_raw_header(raw, raw_len, "Apple-Challenge:");
  if (challenge) {
    conn->protocol_version = 1;
  }

  // A classic-only sender inspects this list and gives up straight after
  // OPTIONS if it sees the AirPlay 2 methods, so answer in the dialect this
  // connection is speaking rather than the one the receiver advertises.
  const char *public_methods =
      (conn->protocol_version == 1 || settings_airplay_v1())
          ? "Public: ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, "
            "GET_PARAMETER, SET_PARAMETER\r\n"
          : "Public: ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, "
            "TEARDOWN, OPTIONS, POST, GET, SET_PARAMETER, GET_PARAMETER, "
            "SETPEERS, SETRATEANCHORTIME\r\n";

  if (challenge) {
    // The sender verifies that the response embeds the address it connected
    // to, so take it from the socket: hardcoding the WiFi netif yields 0.0.0.0
    // on an Ethernet-attached board and the sender then walks away silently.
    struct sockaddr_in local = {0};
    socklen_t local_len = sizeof(local);
    if (getsockname(socket, (struct sockaddr *)&local, &local_len) == 0 &&
        local.sin_addr.s_addr != 0) {
      uint8_t mac[6];
      esp_read_mac(mac, ESP_MAC_WIFI_STA);

      char response_b64[512];
      if (rsa_apple_challenge_response(challenge, local.sin_addr.s_addr, mac,
                                       response_b64,
                                       sizeof(response_b64)) == 0) {
        ESP_LOGI(TAG, "Apple-Challenge answered for local IP %s",
                 inet_ntoa(local.sin_addr));
        char headers[768];
        snprintf(headers, sizeof(headers), "%sApple-Response: %s\r\n",
                 public_methods, response_b64);
        rtsp_send_response(socket, conn, 200, "OK", req->cseq, headers, NULL,
                           0);
        return;
      }
    }
    ESP_LOGW(TAG, "Failed to build Apple-Challenge response");
  }

  rtsp_send_response(socket, conn, 200, "OK", req->cseq, public_methods, NULL,
                     0);
}

// Match a request path against a route, ignoring any query string.
static bool path_is(const char *path, const char *route) {
  size_t n = strlen(route);
  return strncmp(path, route, n) == 0 && (path[n] == '\0' || path[n] == '?');
}

static void handle_get(int socket, rtsp_conn_t *conn, const rtsp_request_t *req,
                       const uint8_t *raw, size_t raw_len) {
  (void)raw;
  (void)raw_len;

  if (path_is(req->path, "/info")) {
    // Build info response
    char device_id[18];
    char device_name[65];

    rtsp_get_device_id(device_id, sizeof(device_id));
    settings_get_device_name(device_name, sizeof(device_name));
    const uint8_t *pk = hap_get_public_key();
    uint64_t features = airplay_features();

    int64_t protocol_version = settings_airplay_v1() ? 1 : 2;

    if (request_uses_rtsp(req)) {
      static uint8_t body[1024];
      size_t body_len = bplist_build_info_response(
          body, sizeof(body), device_id, device_name, AIRPLAY_MODEL, pk, 32,
          features, protocol_version, airplay_status_flags(), hap_get_pi(),
          hap_get_psi(), (double)conn->volume_db);
      if (body_len == 0) {
        ESP_LOGE(TAG, "Failed to build binary /info response");
        rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                           NULL, 0);
        return;
      }
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: application/x-apple-binary-plist\r\n",
                         (const char *)body, body_len);
      return;
    }

    static char body[4096];
    plist_t p;

    plist_init(&p, body, sizeof(body));
    plist_begin(&p);
    plist_dict_begin(&p);

    plist_dict_string(&p, "deviceid", device_id);
    plist_dict_uint(&p, "features", features);
    plist_dict_string(&p, "model", AIRPLAY_MODEL);
    plist_dict_string(&p, "protovers", "1.1");
    plist_dict_string(&p, "srcvers", "377.40.00");
    plist_dict_int(&p, "vv", protocol_version);
    plist_dict_int(&p, "statusFlags", airplay_status_flags());
    plist_dict_data(&p, "pk", pk, 32);
    plist_dict_string(&p, "pi", hap_get_pi());
    plist_dict_string(&p, "psi", hap_get_psi());
    plist_dict_string(&p, "name", device_name);

    // Audio formats array
    plist_dict_array_begin(&p, "audioFormats");
    plist_dict_begin(&p);
    plist_dict_int(&p, "type", 96);
    plist_dict_int(&p, "audioInputFormats", 0x01000000);
    plist_dict_int(&p, "audioOutputFormats", 0x01000000);
    plist_dict_end(&p);
    plist_array_end(&p);

    // Audio latencies array
    // Both type 96 (realtime/UDP) and type 103 (buffered/TCP) use PTP-based
    // anchor timing with internal hardware-latency compensation in
    // compute_early_us().  Report 0 so the sender does NOT also adjust its
    // anchor — otherwise the hardware pipeline delay is subtracted twice and
    // the ESP plays ahead of other speakers.  shairport-sync likewise
    // reports no audioLatencies at all.
    plist_dict_array_begin(&p, "audioLatencies");
    plist_dict_begin(&p);
    plist_dict_int(&p, "type", 96);
    plist_dict_int(&p, "audioType", 0x64);
    plist_dict_int(&p, "inputLatencyMicros", 0);
    plist_dict_int(&p, "outputLatencyMicros", 0);
    plist_dict_end(&p);
    plist_dict_begin(&p);
    plist_dict_int(&p, "type", 103);
    plist_dict_int(&p, "audioType", 0x64);
    plist_dict_int(&p, "inputLatencyMicros", 0);
    plist_dict_int(&p, "outputLatencyMicros", 0);
    plist_dict_end(&p);
    plist_array_end(&p);

    plist_dict_end(&p);
    size_t body_len = plist_end(&p);

    rtsp_send_http_response(socket, conn, 200, "OK", "text/x-apple-plist+xml",
                            body, body_len);
  } else {
    ESP_LOGW(TAG, "Unknown GET path: %s", req->path);
    if (request_uses_rtsp(req)) {
      rtsp_send_response(socket, conn, 404, "Not Found", req->cseq,
                         "Content-Type: text/plain\r\n", "Not Found", 9);
    } else {
      rtsp_send_http_response(socket, conn, 404, "Not Found", "text/plain",
                              "Not Found", 9);
    }
  }
}

/* POST /pair-add, /pair-remove, /pair-list. The Home app and home hubs send
 * these over a pair-verified (encrypted) session; anything else is refused
 * before the request is even parsed. */
static void handle_pair_manage(int socket, rtsp_conn_t *conn,
                               const rtsp_request_t *req) {
  static const uint8_t refused[] = {
      TLV_TYPE_STATE, 1, 2, TLV_TYPE_ERROR, 1, TLV_ERROR_AUTHENTICATION};
  const char *const ctype = "Content-Type: application/octet-stream\r\n";

  if (!conn->hap_session || !conn->encrypted_mode || !req->body ||
      req->body_len == 0) {
    ESP_LOGW(TAG, "%s refused: not on an encrypted session", req->path);
    rtsp_send_response(socket, conn, 200, "OK", req->cseq, ctype,
                       (const char *)refused, sizeof(refused));
    return;
  }

  // Room for 16 pairings in a /pair-list answer.
  const size_t capacity = 2048;
  uint8_t *response = malloc(capacity);
  if (!response) {
    rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                       NULL, 0);
    return;
  }

  size_t response_len = 0;
  esp_err_t err;
  if (strstr(req->path, "/pair-add")) {
    err = hap_pair_add(conn->hap_session, req->body, req->body_len, response,
                       capacity, &response_len);
  } else if (strstr(req->path, "/pair-remove")) {
    err = hap_pair_remove(conn->hap_session, req->body, req->body_len, response,
                          capacity, &response_len);
  } else {
    err = hap_pair_list(conn->hap_session, req->body, req->body_len, response,
                        capacity, &response_len);
  }

  if (err == ESP_OK) {
    rtsp_send_response(socket, conn, 200, "OK", req->cseq, ctype,
                       (const char *)response, response_len);
  } else {
    ESP_LOGE(TAG, "%s failed: %s", req->path, esp_err_to_name(err));
    rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                       NULL, 0);
  }
  free(response);
}

/* POST /configure. The Home app sends the speaker's HomeKit settings in a
 * ConfigurationDictionary (Enable_HK_Access_Control, Access_Control_Level,
 * Device_Name, Password) and expects the accessory's identity back:
 * Identifier (pi), Enable_HK_Access_Control, PublicKey, Device_Name and
 * Access_Control_Level. Turning access control on sets status flag bit 10,
 * which the mDNS records pick up through the pairing store's change
 * callback. */
static void handle_configure(int socket, rtsp_conn_t *conn,
                             const rtsp_request_t *req) {
  static const char dict[] = "ConfigurationDictionary";
  bool access_control = hap_homekit_access_control();
  uint8_t acl = hap_homekit_acl();

  if (req->body && req->body_len >= 8 &&
      memcmp(req->body, "bplist00", 8) == 0) {
    bool enable = false;
    if (bplist_find_nested_bool(req->body, req->body_len, dict,
                                "Enable_HK_Access_Control", &enable)) {
      access_control = enable;
    }
    int64_t level = 0;
    if (bplist_find_nested_int(req->body, req->body_len, dict,
                               "Access_Control_Level", &level)) {
      acl = (uint8_t)(level < 0 ? 0 : level > 255 ? 255 : level);
    }
    char password[65];
    if (bplist_find_nested_string(req->body, req->body_len, dict, "Password",
                                  password, sizeof(password)) &&
        password[0] != '\0') {
      // Speaker passwords are not implemented; say so rather than pretend.
      ESP_LOGW(TAG, "/configure: Home app set a speaker password, which this "
                    "firmware does not support; it is ignored");
    }
    sodium_memzero(password, sizeof(password));
  } else {
    ESP_LOGW(TAG, "/configure without a binary plist; reporting current state");
  }

  ESP_LOGI(TAG, "/configure: HomeKit access control %s, level %u",
           access_control ? "on" : "off", acl);
  esp_err_t err = hap_homekit_set_config(access_control, acl);
  if (err != ESP_OK) {
    // Answering 200 would tell the Home app the settings took, and they would
    // be gone after a restart.
    ESP_LOGE(TAG, "/configure: could not store settings: %s",
             esp_err_to_name(err));
    rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                       NULL, 0);
    return;
  }

  char device_name[65];
  settings_get_device_name(device_name, sizeof(device_name));
  uint8_t body[512];
  size_t body_len = bplist_build_configure_response(
      body, sizeof(body), hap_get_pi(), access_control, hap_get_public_key(),
      HAP_ED25519_PUBLIC_KEY_SIZE, device_name, acl);
  if (body_len == 0) {
    rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                       NULL, 0);
    return;
  }
  rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                     "Content-Type: application/x-apple-binary-plist\r\n",
                     (const char *)body, body_len);
}

static void handle_post(int socket, rtsp_conn_t *conn,
                        const rtsp_request_t *req, const uint8_t *raw,
                        size_t raw_len) {
  const uint8_t *body = req->body;
  size_t body_len = req->body_len;

  if (strstr(req->path, "/pair-setup")) {
    conn->protocol_version = 2;
    // Create session if needed
    if (!conn->hap_session) {
      conn->hap_session = hap_session_create();
      if (!conn->hap_session) {
        ESP_LOGE(TAG, "Failed to create HAP session");
        rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                           NULL, 0);
        return;
      }
    }

    uint8_t *response = malloc(2048);
    if (!response) {
      rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                         NULL, 0);
      return;
    }

    size_t response_len = 0;
    esp_err_t err = ESP_FAIL;

    if (body && body_len > 0) {
      size_t state_len;
      const uint8_t *state =
          tlv8_find(body, body_len, TLV_TYPE_STATE, &state_len);

      if (state && state_len == 1) {
        switch (state[0]) {
        default:
          break;
        case 1:
          err = hap_pair_setup_m1(conn->hap_session, body, body_len, response,
                                  2048, &response_len);
          break;
        case 3:
          err = hap_pair_setup_m3(conn->hap_session, body, body_len, response,
                                  2048, &response_len);
          break;
        case 5:
          err = hap_pair_setup_m5(conn->hap_session, body, body_len, response,
                                  2048, &response_len);
          break;
        }
      }
    }

    if (err == ESP_OK && response_len > 0) {
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: application/octet-stream\r\n",
                         (const char *)response, response_len);

      if (conn->hap_session && conn->hap_session->pair_setup_state == 4 &&
          conn->hap_session->session_established) {
        conn->encrypted_mode = true;
      }
    } else {
      ESP_LOGE(TAG, "Pair-setup failed: err=%d", err);
      static const uint8_t error_response[] = {0x06, 0x01, 0x02,
                                               0x07, 0x01, 0x02};
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: application/octet-stream\r\n",
                         (const char *)error_response, sizeof(error_response));
    }

    free(response);

  } else if (strstr(req->path, "/pair-verify")) {
    conn->protocol_version = 2;
    if (!conn->hap_session) {
      conn->hap_session = hap_session_create();
      if (!conn->hap_session) {
        rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                           NULL, 0);
        return;
      }
    }

    uint8_t *response = malloc(1024);
    if (!response) {
      rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                         NULL, 0);
      return;
    }

    size_t response_len = 0;
    esp_err_t err = ESP_FAIL;

    if (body && body_len > 0) {
      size_t state_len;
      const uint8_t *state =
          tlv8_find(body, body_len, TLV_TYPE_STATE, &state_len);

      if (state && state_len == 1) {
        if (state[0] == 0x01) {
          err = hap_pair_verify_m1(conn->hap_session, body, body_len, response,
                                   1024, &response_len);
        } else if (state[0] == 0x03) {
          err = hap_pair_verify_m3(conn->hap_session, body, body_len, response,
                                   1024, &response_len);
          // TLV8 pair-verify M3 establishes RTSP channel encryption
          if (err == ESP_OK &&
              conn->hap_session->pair_verify_state == PAIR_VERIFY_STATE_M4) {
            conn->encrypted_mode = true;
            ESP_LOGI(TAG, "RTSP encryption enabled (TLV8 pair-verify)");
          }
        }
      } else {
        // Raw format - used for audio encryption keys, not RTSP encryption
        if (conn->hap_session->pair_verify_state == 0) {
          err = hap_pair_verify_m1_raw(conn->hap_session, body, body_len,
                                       response, 1024, &response_len);
        } else if (conn->hap_session->pair_verify_state ==
                   PAIR_VERIFY_STATE_M2) {
          err = hap_pair_verify_m3_raw(conn->hap_session, body, body_len,
                                       response, 1024, &response_len);
          if (err == ESP_OK) {
            ESP_LOGI(TAG, "Raw pair-verify complete (RTSP unencrypted)");
          }
        }
      }
    }

    if (err == ESP_OK && response_len > 0) {
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: application/octet-stream\r\n",
                         (const char *)response, response_len);
    } else {
      ESP_LOGE(TAG, "Pair-verify failed, err=%d", err);
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: application/octet-stream\r\n",
                         "\x06\x01\x04\x07\x01\x02", 6);
    }

    free(response);

  } else if (strstr(req->path, "/pair-add") ||
             strstr(req->path, "/pair-remove") ||
             strstr(req->path, "/pair-list")) {
    handle_pair_manage(socket, conn, req);

  } else if (strstr(req->path, "/configure")) {
    handle_configure(socket, conn, req);

  } else if (strstr(req->path, "/fp-setup")) {
    uint8_t *fp_response = NULL;
    size_t fp_response_len = 0;

    if (body && body_len >= 16) {
      if (rtsp_fairplay_handle(body, body_len, &fp_response,
                               &fp_response_len) == 0) {
        rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                           "Content-Type: application/octet-stream\r\n",
                           (const char *)fp_response, fp_response_len);
        free(fp_response);
        return;
      }
    }

    rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                       "Content-Type: application/octet-stream\r\n", "\x00", 1);

  } else if (strstr(req->path, "/command")) {
    if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
      int64_t cmd_type = 0;
      if (bplist_find_int(body, body_len, "type", &cmd_type)) {
        ESP_LOGI(TAG, "/command type=%lld", (long long)cmd_type);
      }
    }
    // A relayed MediaRemote message is tagged with its data stream.
    const char *stream_header =
        parse_raw_header(raw, raw_len, "X-Apple-StreamID:");
    uint32_t stream_id =
        stream_header ? (uint32_t)strtoul(stream_header, NULL, 10) : 0;
    if (conn->remote_control_only) {
      // A controller's messages, for the source. Answered first: passing
      // them on waits for the source's answer.
      rtsp_send_ok(socket, conn, req->cseq);
      rtsp_relay_from_controller(conn, stream_id ? stream_id : 1, body,
                                 body_len);
    } else if (stream_id != 0 && !conn->owns_session) {
      // Only the device that plays has anything to tell the controllers.
      ESP_LOGW(RELAY_TAG,
               "/command for stream %u ignored: not from the session's owner",
               (unsigned)stream_id);
      rtsp_send_ok(socket, conn, req->cseq);
    } else if (stream_id != 0) {
      // The source's reply or update for a controller, answered with an
      // empty plist as an AirPort Express does.
      rtsp_relay_from_source(stream_id, body, body_len);
      uint8_t empty[64];
      size_t empty_len = bplist_build_empty_dict(empty, sizeof(empty));
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: application/x-apple-binary-plist\r\n",
                         (const char *)empty, empty_len);
    } else {
      rtsp_send_ok(socket, conn, req->cseq);
    }

  } else if (strstr(req->path, "/feedback")) {
    if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
      int64_t value;
      if (bplist_find_int(body, body_len, "networkTimeSecs", &value)) {
        ESP_LOGI(TAG, "/feedback has networkTimeSecs=%lld", (long long)value);
      }
    }

    // For buffered audio streams (type 103), send a proper feedback response
    // with stream status. This acts as a keepalive to prevent iPhone from
    // sending TEARDOWN during extended pause.
    if (conn->stream_type == 103) {
      uint8_t response[128];
      size_t response_len = bplist_build_feedback_response(
          response, sizeof(response), conn->stream_type, 44100.0);

      if (response_len > 0) {
        ESP_LOGD(
            TAG,
            "/feedback responding with stream status (type=%lld, sr=44100)",
            (long long)conn->stream_type);
        rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                           "Content-Type: application/x-apple-binary-plist\r\n",
                           (const char *)response, response_len);
      } else {
        // Fallback to simple OK if response build fails
        rtsp_send_ok(socket, conn, req->cseq);
      }
    } else {
      // For non-buffered streams, simple OK is fine
      rtsp_send_ok(socket, conn, req->cseq);
    }

  } else {
    rtsp_send_ok(socket, conn, req->cseq);
  }
}

static void parse_sdp(rtsp_conn_t *conn, const char *sdp, size_t len) {
  (void)len;

  audio_format_t format = {0};
  audio_encrypt_t encrypt = {0};
  encrypt.type = AUDIO_ENCRYPT_NONE;

  format.sample_rate = 44100;
  format.channels = 2;
  format.bits_per_sample = 16;
  format.frame_size = 352;
  strcpy(format.codec, "AppleLossless");

  const char *rtpmap = strstr(sdp, "a=rtpmap:");
  if (rtpmap) {
    sscanf(rtpmap, "a=rtpmap:%*d %31s", format.codec);
    char *slash = strchr(format.codec, '/');
    if (slash) {
      *slash = '\0';
      int sr = 0;
      int ch = 0;
      // NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion)
      if (sscanf(slash + 1, "%d/%d", &sr, &ch) >= 1) {
        if (sr > 0) {
          format.sample_rate = sr;
        }
        if (ch > 0) {
          format.channels = ch;
        }
      }
    }
  }

  const char *fmtp = strstr(sdp, "a=fmtp:");
  if (fmtp) {
    unsigned int frame_len, bit_depth, pb, mb, kb, num_ch, max_run, max_frame,
        avg_rate, rate;
    unsigned int compat;
    // NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion)
    int matched = sscanf(fmtp, "a=fmtp:%*d %u %u %u %u %u %u %u %u %u %u %u",
                         &frame_len, &compat, &bit_depth, &pb, &mb, &kb,
                         &num_ch, &max_run, &max_frame, &avg_rate, &rate);
    if (matched >= 7) {
      format.max_samples_per_frame = frame_len;
      format.sample_size = bit_depth;
      format.rice_history_mult = pb;
      format.rice_initial_history = mb;
      format.rice_limit = kb;
      format.num_channels = num_ch;
      format.channels = (int)num_ch;
      format.bits_per_sample = (int)bit_depth;
      if (matched >= 8) {
        format.max_run = max_run;
      }
      if (matched >= 9) {
        format.max_coded_frame_size = max_frame;
      }
      if (matched >= 10) {
        format.avg_bit_rate = avg_rate;
      }
      if (matched >= 11) {
        format.sample_rate_config = rate;
        format.sample_rate = (int)rate;
      }
    }
  }

  if ((strstr(format.codec, "AAC") || strstr(format.codec, "aac") ||
       strstr(format.codec, "mpeg4-generic") ||
       strstr(format.codec, "MPEG4-GENERIC")) &&
      format.max_samples_per_frame == 0) {
    format.frame_size = 1024;
    format.max_samples_per_frame = 1024;
  }

  // AirPlay v1: parse RSA-encrypted AES key and IV from SDP. Triggered by
  // SDP shape so safe unconditionally — AirPlay 2 uses HAP-derived keys
  // and never embeds rsaaeskey in ANNOUNCE.
  const char *rsaaeskey = strcasestr(sdp, "rsaaeskey:");
  const char *aesiv_str = strcasestr(sdp, "aesiv:");
  if (rsaaeskey && aesiv_str) {
    conn->protocol_version = 1;
    // Extract base64 key (may span multiple lines, concatenate until next
    // field or end of SDP). In practice it's a single long base64 line.
    rsaaeskey += strlen("rsaaeskey:");
    while (*rsaaeskey == ' ' || *rsaaeskey == '\t') {
      rsaaeskey++;
    }

    // Collect key characters (skip whitespace/newlines within base64)
    char key_b64[512];
    size_t ki = 0;
    for (const char *p = rsaaeskey; *p && ki < sizeof(key_b64) - 1; p++) {
      if (*p == '\r' || *p == '\n') {
        // Check if next non-space char is start of a new SDP field (e.g. "a=")
        const char *q = p + 1;
        while (*q == '\r' || *q == '\n' || *q == ' ') {
          q++;
        }
        if (*q == 'a' && *(q + 1) == '=') {
          break;
        }
      } else if (*p != ' ' && *p != '\t') {
        key_b64[ki++] = *p;
      }
    }
    key_b64[ki] = '\0';

    // Extract IV
    aesiv_str += strlen("aesiv:");
    while (*aesiv_str == ' ' || *aesiv_str == '\t') {
      aesiv_str++;
    }
    char iv_b64[64];
    size_t ii = 0;
    for (const char *p = aesiv_str;
         *p && *p != '\r' && *p != '\n' && ii < sizeof(iv_b64) - 1; p++) {
      iv_b64[ii++] = *p;
    }
    iv_b64[ii] = '\0';

    // Decrypt AES key using RSA
    uint8_t aes_key[32];
    size_t aes_key_len = 0;
    if (rsa_decrypt_aes_key(key_b64, aes_key, sizeof(aes_key), &aes_key_len) ==
            0 &&
        aes_key_len >= 16) {
      encrypt.type = AUDIO_ENCRYPT_AES_CBC;
      memcpy(encrypt.key, aes_key, aes_key_len);
      encrypt.key_len = aes_key_len;

      // Decode IV
      size_t iv_len = 0;
      if (sodium_base642bin(encrypt.iv, sizeof(encrypt.iv), iv_b64,
                            strlen(iv_b64), "\r\n \t", &iv_len, NULL,
                            sodium_base64_VARIANT_ORIGINAL_NO_PADDING) != 0) {
        sodium_base642bin(encrypt.iv, sizeof(encrypt.iv), iv_b64,
                          strlen(iv_b64), "\r\n \t", &iv_len, NULL,
                          sodium_base64_VARIANT_ORIGINAL);
      }
      ESP_LOGI(TAG,
               "AirPlay v1: AES-CBC encryption configured (key=%zu iv=%zu)",
               aes_key_len, iv_len);
    }
  }

  // Update connection state
  strlcpy(conn->codec, format.codec, sizeof(conn->codec));
  conn->sample_rate = format.sample_rate;
  conn->channels = format.channels;
  conn->bits_per_sample = format.bits_per_sample;

  audio_receiver_set_format(&format);

  if (encrypt.type != AUDIO_ENCRYPT_NONE) {
    audio_receiver_set_encryption(&encrypt);
  }
}

static void handle_announce(int socket, rtsp_conn_t *conn,
                            const rtsp_request_t *req, const uint8_t *raw,
                            size_t raw_len) {
  (void)raw;
  (void)raw_len;

  if (req->body && req->body_len > 0) {
    parse_sdp(conn, (const char *)req->body, req->body_len);
  }

  rtsp_send_ok(socket, conn, req->cseq);
}

// Bench logging for the MediaRemote relay experiment: what a sender says about
// relay and remote control in its SETUP. Nothing here changes how the SETUP is
// handled.
static const char *relay_flag(bool found, bool value) {
  if (!found) {
    return "absent";
  }
  return value ? "true" : "false";
}

typedef struct {
  char text[384];
  size_t len;
} relay_strings_t;

static void relay_collect_string(const char *str, void *ctx) {
  relay_strings_t *out = ctx;
  if (out->len + 1 >= sizeof(out->text)) {
    return;
  }
  int n = snprintf(out->text + out->len, sizeof(out->text) - out->len, "%s%s",
                   out->len ? " " : "", str);
  if (n > 0) {
    out->len += (size_t)n;
    if (out->len >= sizeof(out->text)) {
      out->len = sizeof(out->text) - 1;
    }
  }
}

static void log_relay_setup(const uint8_t *body, size_t body_len,
                            bool has_streams, size_t stream_count) {
  if (!has_streams) {
    // Initial SETUP: the session-level keys. A second iPhone asking to remote
    // control sends isRemoteControlOnly; a source able to relay sends
    // senderSupportsRelay.
    bool rc_only = false;
    bool relay = false;
    bool has_rc_only = bplist_find_nested_bool(body, body_len, NULL,
                                               "isRemoteControlOnly", &rc_only);
    bool has_relay = bplist_find_nested_bool(body, body_len, NULL,
                                             "senderSupportsRelay", &relay);
    char name[64] = "?";
    char model[32] = "?";
    char device_id[32] = "?";
    char timing[16] = "?";
    bplist_find_string(body, body_len, "name", name, sizeof(name));
    bplist_find_string(body, body_len, "model", model, sizeof(model));
    bplist_find_string(body, body_len, "deviceID", device_id,
                       sizeof(device_id));
    bplist_find_string(body, body_len, "timingProtocol", timing,
                       sizeof(timing));
    ESP_LOGD(RELAY_TAG,
             "SETUP from \"%s\" model=%s deviceID=%s timing=%s: "
             "isRemoteControlOnly=%s senderSupportsRelay=%s",
             name, model, device_id, timing, relay_flag(has_rc_only, rc_only),
             relay_flag(has_relay, relay));
    return;
  }

  // Stream SETUP: audio is type 96 or 103; the MediaRemote data stream is
  // type 130 (controlType 2 for remote control, 1 for a play queue).
  bool other_stream = false;
  for (size_t i = 0; i < stream_count; i++) {
    bplist_kv_info_t kv[16];
    size_t kv_count = 0;
    int64_t type = -1;
    int64_t control_type = -1;
    if (!bplist_get_stream_kv_info(body, body_len, i, kv, 16, &kv_count)) {
      continue;
    }
    for (size_t k = 0; k < kv_count; k++) {
      if (kv[k].value_type != BPLIST_VALUE_INT) {
        continue;
      }
      if (strcmp(kv[k].key, "type") == 0) {
        type = kv[k].int_value;
      } else if (strcmp(kv[k].key, "controlType") == 0) {
        control_type = kv[k].int_value;
      }
    }
    ESP_LOGD(RELAY_TAG, "SETUP stream %zu: type=%lld controlType=%lld", i,
             (long long)type, (long long)control_type);
    if (type != 96 && type != 103) {
      other_stream = true;
    }
  }
  if (other_stream) {
    // Every string in the request, keys included: carries clientTypeUUID,
    // channelID and clientUUID for a type 130 stream.
    relay_strings_t strings = {0};
    bplist_for_each_string(body, body_len, relay_collect_string, &strings);
    ESP_LOGD(RELAY_TAG, "SETUP non-audio stream strings: %s", strings.text);
  }
}

// SETUP on a remote-control connection (rtsp_conn.h): an event port of its
// own for the initial SETUP, and for a type 130 MediaRemote data stream a
// streamID and a data port, as Shairport Sync answers them. Never audio, NTP,
// PTP or the session's event channel, which belong to the device that plays.
static void handle_remote_control_setup(int socket, rtsp_conn_t *conn,
                                        const rtsp_request_t *req,
                                        bool has_streams, size_t stream_count) {
  conn->protocol_version = 2;
  uint8_t plist[128];
  size_t plist_len = 0;

  if (!has_streams) {
    if (conn->rc_event_client >= 0) {
      // A repeated initial SETUP: its controller connects afresh. Closed by
      // the relay, which may be writing to it from the source's task.
      rtsp_relay_set_event_client(conn, -1);
    }
    if (conn->event_socket < 0) {
      conn->event_socket =
          socket_utils_bind_tcp_listener(0, 1, true, &conn->event_port);
      if (conn->event_socket < 0) {
        conn->event_port = 0;
        rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                           NULL, 0);
        return;
      }
    }
    ESP_LOGD(RELAY_TAG, "Remote control: event port %u", conn->event_port);
    plist_len =
        bplist_build_initial_setup(plist, sizeof(plist), conn->event_port);
  } else {
    int64_t type = -1;
    size_t ekey_len = 0, eiv_len = 0, shk_len = 0;
    if (stream_count == 0 ||
        !bplist_get_stream_info(req->body, req->body_len, 0, &type, &ekey_len,
                                &eiv_len, &shk_len) ||
        type != 130) {
      // Audio belongs to the connection that owns the session.
      ESP_LOGW(RELAY_TAG, "Remote control: stream SETUP of type %lld refused",
               (long long)type);
      rtsp_send_response(socket, conn, 453, "Not Enough Bandwidth", req->cseq,
                         NULL, NULL, 0);
      return;
    }
    if (conn->rc_data_socket < 0) {
      conn->rc_data_socket =
          socket_utils_bind_tcp_listener(0, 1, true, &conn->rc_data_port);
      if (conn->rc_data_socket < 0) {
        conn->rc_data_port = 0;
        rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                           NULL, 0);
        return;
      }
    }
    conn->rc_stream_cnt++;
    ESP_LOGD(RELAY_TAG, "Remote control: MediaRemote stream %u, data port %u",
             (unsigned)conn->rc_stream_cnt, conn->rc_data_port);
    plist_len = bplist_build_remote_control_stream_setup(
        plist, sizeof(plist), conn->rc_stream_cnt, conn->rc_data_port);
  }

  if (plist_len == 0) {
    rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                       NULL, 0);
    return;
  }
  rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                     "Content-Type: application/x-apple-binary-plist\r\n",
                     (const char *)plist, plist_len);
}

static void handle_setup(int socket, rtsp_conn_t *conn,
                         const rtsp_request_t *req, const uint8_t *raw,
                         size_t raw_len) {
  (void)raw_len;

  const uint8_t *body = req->body;
  size_t body_len = req->body_len;

  bool is_bplist =
      strstr(req->content_type, "application/x-apple-binary-plist") != NULL;

  // Check for streams array
  bool request_has_streams = false;
  size_t stream_count = 0;
  if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
    if (bplist_get_streams_count(body, body_len, &stream_count)) {
      request_has_streams = true;
    }
  }

  ESP_LOGI(TAG, "SETUP: has_streams=%d, stream_count=%zu", request_has_streams,
           stream_count);
  if (is_bplist && body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
    log_relay_setup(body, body_len, request_has_streams, stream_count);
  }
  if (conn->remote_control_only) {
    handle_remote_control_setup(socket, conn, req, request_has_streams,
                                stream_count);
    return;
  }

  // AirPlay v1 stream SETUP is identified by a Transport header and no bplist
  // streams array. Classify it before opening AirPlay 2-only resources.
  bool is_v1_transport_setup =
      !request_has_streams &&
      parse_raw_header(raw, raw_len, "Transport:") != NULL;

  if (body && body_len > 0 && is_bplist && request_has_streams) {
    conn->protocol_version = 2;
    for (size_t i = 0; i < stream_count; i++) {
      int64_t stream_type = -1;
      size_t ekey_len = 0, eiv_len = 0, shk_len = 0;
      if (bplist_get_stream_info(body, body_len, i, &stream_type, &ekey_len,
                                 &eiv_len, &shk_len)) {
        if (i == 0) {
          conn->stream_type = stream_type;
          audio_receiver_set_stream_type((audio_stream_type_t)stream_type);
        }

        bplist_kv_info_t kv[16];
        size_t kv_count = 0;
        int64_t codec_type = -1;
        int64_t sample_rate = 44100;
        int64_t samples_per_frame = 352;

        if (bplist_get_stream_kv_info(body, body_len, i, kv, 16, &kv_count)) {
          for (size_t k = 0; k < kv_count; k++) {
            if (kv[k].value_type == BPLIST_VALUE_INT) {
              if (strcmp(kv[k].key, "ct") == 0) {
                codec_type = kv[k].int_value;
              } else if (strcmp(kv[k].key, "sr") == 0) {
                sample_rate = kv[k].int_value;
              } else if (strcmp(kv[k].key, "spf") == 0) {
                samples_per_frame = kv[k].int_value;
              } else if (strcmp(kv[k].key, "controlPort") == 0) {
                conn->client_control_port = (uint16_t)kv[k].int_value;
              }
            }
          }

          // Use codec registry to configure audio format
          audio_format_t format = {0};
          rtsp_codec_configure(codec_type, &format, sample_rate,
                               samples_per_frame);
          audio_receiver_set_format(&format);
        }
      }
    }
  }

  // Process encryption keys
  if (body && body_len > 0) {
    uint8_t ekey_encrypted[64];
    size_t ekey_len = 0;
    uint8_t eiv[16];
    size_t eiv_len = 0;
    uint8_t shk[32];
    size_t shk_len = 0;

    int64_t crypto_stream_type = conn->stream_type > 0 ? conn->stream_type : 96;
    bool has_stream_crypto = bplist_find_stream_crypto(
        body, body_len, crypto_stream_type, ekey_encrypted,
        sizeof(ekey_encrypted), &ekey_len, eiv, sizeof(eiv), &eiv_len, shk,
        sizeof(shk), &shk_len);

    if (!has_stream_crypto || (ekey_len == 0 && shk_len == 0)) {
      bplist_find_data_deep(body, body_len, "ekey", ekey_encrypted,
                            sizeof(ekey_encrypted), &ekey_len);
      bplist_find_data_deep(body, body_len, "eiv", eiv, sizeof(eiv), &eiv_len);
      bplist_find_data_deep(body, body_len, "shk", shk, sizeof(shk), &shk_len);
    }

    // iOS 26.5 and later leave the key out when an app picks the receiver
    // itself (Spotify's in-app picker, "AirplayHandoffDevice") for a realtime
    // stream.  Nothing derived from the pairing decrypts it; a HomePod plays
    // it, third-party receivers do not (shairport-sync #2238).  Say so, since
    // the session otherwise looks healthy and simply stays silent.
    if (request_has_streams && shk_len == 0 && ekey_len == 0) {
      ESP_LOGW(TAG, "SETUP: stream has no key (shk); its audio cannot be "
                    "decrypted. Pick this speaker from Control Center instead "
                    "of the app.");
    }

    audio_encrypt_t audio_encrypt = {0};
    bool encryption_set = false;

    if (shk_len >= 16) {
      audio_encrypt.type = AUDIO_ENCRYPT_CHACHA20_POLY1305;
      memcpy(audio_encrypt.key, shk, shk_len > 32 ? 32 : shk_len);
      audio_encrypt.key_len = shk_len > 32 ? 32 : shk_len;
      if (eiv_len >= 16) {
        memcpy(audio_encrypt.iv, eiv, 16);
      }
      audio_receiver_set_encryption(&audio_encrypt);
      encryption_set = true;
    } else if (ekey_len > 16 && conn->hap_session &&
               conn->hap_session->session_established) {
      uint8_t nonce[12] = {0};
      uint8_t decrypted_key[32];
      unsigned long long decrypted_len;

      if (crypto_aead_chacha20poly1305_ietf_decrypt(
              decrypted_key, &decrypted_len, NULL, ekey_encrypted, ekey_len,
              NULL, 0, nonce, conn->hap_session->shared_secret) == 0 &&
          decrypted_len >= 16) {
        audio_encrypt.type = AUDIO_ENCRYPT_CHACHA20_POLY1305;
        memcpy(audio_encrypt.key, decrypted_key,
               decrypted_len > 32 ? 32 : decrypted_len);
        audio_encrypt.key_len = decrypted_len > 32 ? 32 : decrypted_len;
        if (eiv_len >= 16) {
          memcpy(audio_encrypt.iv, eiv, 16);
        }
        audio_receiver_set_encryption(&audio_encrypt);
        encryption_set = true;
      }
    }

    if (!encryption_set && conn->hap_session &&
        conn->hap_session->session_established) {
      audio_encrypt.type = AUDIO_ENCRYPT_CHACHA20_POLY1305;
      if (hap_derive_audio_key(conn->hap_session, audio_encrypt.key,
                               sizeof(audio_encrypt.key)) == ESP_OK) {
        audio_encrypt.key_len = 32;
        if (eiv_len >= 16) {
          memcpy(audio_encrypt.iv, eiv, 16);
        }
        audio_receiver_set_encryption(&audio_encrypt);
      }
    }
  }

  // Create event port if needed
  if (!is_v1_transport_setup && conn->event_port == 0) {
    conn->event_socket = rtsp_create_event_socket(&conn->event_port);
    if (conn->event_socket >= 0) {
      if (rtsp_start_event_port_task(conn->event_socket) == ESP_OK) {
        ESP_LOGI(TAG, "SETUP: Created event port %u", conn->event_port);
      } else {
        close(conn->event_socket);
        conn->event_socket = -1;
        conn->event_port = 0;
        rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                           NULL, 0);
        return;
      }
    }
  }

  // Handle initial SETUP vs stream SETUP
  if (!request_has_streams) {
    // AirPlay v1: SETUP has no bplist body — transport info is in the header.
    // Detected by request shape (Transport: header present); AirPlay 2's
    // initial SETUP has neither streams nor a Transport header.
    if (is_v1_transport_setup) {
      ESP_LOGI(TAG, "SETUP: AirPlay v1 stream setup");
      conn->protocol_version = 1;
      int64_t stream_type = 96; // RTP
      conn->stream_type = stream_type;

      // Parse client's control and timing ports from Transport header
      rtsp_parse_transport((const char *)raw, &conn->client_control_port,
                           &conn->client_timing_port);
      ESP_LOGI(TAG, "Client ports: control=%u timing=%u",
               conn->client_control_port, conn->client_timing_port);

      if (!start_ntp_timing_or_fail(socket, conn, req)) {
        return;
      }

      ensure_stream_ports(conn, false);

      char transport_response[256];
      snprintf(transport_response, sizeof(transport_response),
               "Transport: RTP/AVP/UDP;unicast;mode=record;"
               "server_port=%d;control_port=%d;timing_port=%d\r\n"
               "Session: 1\r\n",
               conn->data_port, conn->control_port, conn->timing_port);
      rtsp_send_response(socket, conn, 200, "OK", req->cseq, transport_response,
                         NULL, 0);

      // Configure audio format — RAOP default is ALAC 44100/352
      audio_format_t format = {0};
      rtsp_codec_configure(2, &format, 44100, 352); // ct=2 is ALAC
      audio_receiver_set_format(&format);
      audio_receiver_set_stream_type((audio_stream_type_t)stream_type);

      // Stop PTP (AirPlay 2 timing) to free socket slots for audio.
      // Audio stream will be started by the subsequent RECORD command.
      ptp_clock_stop();

      conn->stream_active = true;
      return;
    }

    ESP_LOGI(TAG, "SETUP: Initial connection setup (no streams)");

    // AirPlay 2 with NTP timing (senders that time a realtime stream with
    // NTP, as OwnTone does): the sender answers timing requests on timingPort
    // and its sync packets carry that NTP clock.
    char timing_protocol[8] = {0};
    if (is_bplist &&
        bplist_find_string(body, body_len, "timingProtocol", timing_protocol,
                           sizeof(timing_protocol)) &&
        strcmp(timing_protocol, "NTP") == 0) {
      int64_t timing_port = 0;
      if (bplist_find_int(body, body_len, "timingPort", &timing_port) &&
          timing_port > 0 && timing_port <= UINT16_MAX) {
        conn->client_timing_port = (uint16_t)timing_port;
        ESP_LOGI(TAG, "SETUP: NTP timing, client timing port %u",
                 conn->client_timing_port);
        if (!start_ntp_timing_or_fail(socket, conn, req)) {
          return;
        }
      } else {
        // Without a clock the session's anchors can never be scheduled.
        ESP_LOGW(TAG,
                 "SETUP: NTP timing requested without a usable timingPort");
      }
    }

    // Remote control over the event channel needs the group
    // UUID (destination of the commands) and the session's event keys
    if (is_bplist) {
      char group_uuid[64] = "";
      bplist_find_string(body, body_len, "groupUUID", group_uuid,
                         sizeof(group_uuid));
      rtsp_events_setup(conn->hap_session, group_uuid);

      // Advertise what shairport-sync advertises for its MediaRemote relay:
      // status flag bit 11 only if this sender offered to relay, and the
      // sender's group as ours while it plays.
      rtsp_session_advert_t advert = {0};
      bplist_find_nested_bool(body, body_len, NULL, "senderSupportsRelay",
                              &advert.relay);
      bplist_find_nested_bool(body, body_len, NULL, "groupContainsGroupLeader",
                              &advert.group_has_leader);
      size_t group_len = strlen(group_uuid);
      if (group_len < sizeof(advert.group_uuid)) {
        memcpy(advert.group_uuid, group_uuid, group_len + 1);
      }
      session_advert_set(&advert);
    }

    if (is_bplist) {
      uint8_t plist_body[128];
      size_t plist_len = bplist_build_initial_setup(
          plist_body, sizeof(plist_body), conn->event_port);
      if (plist_len == 0) {
        rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                           NULL, 0);
        return;
      }
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: application/x-apple-binary-plist\r\n",
                         (const char *)plist_body, plist_len);
    } else {
      rtsp_send_ok(socket, conn, req->cseq);
    }
    return;
  }

  // Stream SETUP
  int64_t stream_type = conn->stream_type;
  if (stream_type == 0) {
    stream_type = 96;
  }

  ESP_LOGI(TAG, "SETUP: Stream setup, stream_type=%lld",
           (long long)stream_type);

  bool buffered = audio_stream_uses_buffer((audio_stream_type_t)stream_type);
  if (buffered) {
    esp_err_t err = audio_receiver_start_buffered(0);
    if (err != ESP_OK) {
      rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                         NULL, 0);
      return;
    }
    conn->buffered_port = audio_receiver_get_buffered_port();
  }

  ensure_stream_ports(conn, buffered);

  uint16_t response_data_port =
      buffered ? conn->buffered_port : conn->data_port;

  if (!start_audio_receiver_or_fail(socket, conn, req, stream_type)) {
    return;
  }

  // Playout latency.  For REALTIME streams (type 96) the anchor from
  // SETRATEANCHORTIME maps an RTP timestamp onto the sender's source
  // timeline; actual playout is expected latencyMin samples later.  Every
  // reference receiver applies this, so playing at the anchor directly puts
  // this device ~250 ms AHEAD of the rest of a multi-room group (issue #54:
  // an empirical +300 ms offset on a build that subtracted 46 ms of
  // hardware latency — net +254 ms — gave near-perfect sync; 11025 samples
  // is 250.0 ms).  Use the sender's latencyMin from the SETUP stream dict
  // when present and sane, else the AirPlay default of 11025.
  // Buffered streams (type 103) schedule playout with the anchor directly.
  // Only applied on the AirPlay 2 (bplist SETUP) path; the AirPlay 1 path
  // keeps its existing behavior (0) — no field evidence either way there.
  if (!is_bplist || buffered) {
    audio_receiver_set_playout_latency_samples(0);
  } else {
    int64_t latency_min = 0;
    const char *latency_src = "default";
    // latencyMin is a per-stream key inside the SETUP streams[] dict, not a
    // top-level key — read it the same way as ct/sr/spf above.
    if (body && body_len > 0) {
      bplist_kv_info_t kv[16];
      size_t kv_count = 0;
      if (bplist_get_stream_kv_info(body, body_len, 0, kv, 16, &kv_count)) {
        for (size_t k = 0; k < kv_count; k++) {
          if (kv[k].value_type == BPLIST_VALUE_INT &&
              strcmp(kv[k].key, "latencyMin") == 0) {
            latency_min = kv[k].int_value;
            break;
          }
        }
      }
    }
    if (latency_min > 0 && latency_min <= INT64_C(5) * 44100) {
      latency_src = "SETUP latencyMin";
    } else {
      latency_min = AIRPLAY_RT_LATENCY_DEFAULT_SAMPLES;
    }
    audio_receiver_set_playout_latency_samples((uint32_t)latency_min);
    ESP_LOGI(TAG, "Realtime playout latency: %lld samples (%lld ms, %s)",
             (long long)latency_min, (long long)(latency_min * 1000 / 44100),
             latency_src);
  }

  if (is_bplist) {
    uint8_t plist_body[256];
    size_t plist_len = bplist_build_stream_setup(
        plist_body, sizeof(plist_body), stream_type, response_data_port,
        conn->control_port,
        stream_type == 103 ? AP2_AUDIO_BUFFER_SIZE
                           : AP2_REALTIME_AUDIO_BUFFER_SIZE);
    if (plist_len == 0) {
      audio_receiver_stop();
      rtsp_send_response(socket, conn, 500, "Internal Error", req->cseq, NULL,
                         NULL, 0);
      return;
    }
    ESP_LOGI(TAG, "SETUP response: type=%lld dataPort=%u controlPort=%u",
             (long long)stream_type, response_data_port, conn->control_port);
    rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                       "Content-Type: application/x-apple-binary-plist\r\n",
                       (const char *)plist_body, plist_len);
  } else {
    // AirPlay 1: Parse client's ports from Transport header
    rtsp_parse_transport((const char *)raw, &conn->client_control_port,
                         &conn->client_timing_port);
    ESP_LOGI(TAG, "Client ports: control=%u timing=%u",
             conn->client_control_port, conn->client_timing_port);

    if (!start_ntp_timing_or_fail(socket, conn, req)) {
      audio_receiver_stop();
      return;
    }

    char transport_response[256];
    snprintf(transport_response, sizeof(transport_response),
             "Transport: RTP/AVP/UDP;unicast;mode=record;"
             "server_port=%d;control_port=%d;timing_port=%d\r\n"
             "Session: 1\r\n",
             conn->data_port, conn->control_port, conn->timing_port);
    rtsp_send_response(socket, conn, 200, "OK", req->cseq, transport_response,
                       NULL, 0);
  }

  // Enable NACK retransmission if we know the client's control port
  if (conn->client_control_port > 0 && conn->client_ip != 0) {
    audio_receiver_set_client_control(conn->client_ip,
                                      conn->client_control_port);
  }

#ifdef CONFIG_BT_A2DP_ENABLE
  // Apply saved AirPlay volume before playback starts — the DAC may have
  // been left at a different level by Bluetooth A2DP.
  dac_set_volume(conn->volume_db);
#endif

  audio_receiver_set_playing(true);
  conn->stream_paused = false;
  conn->stream_active = true;
  // RECORD emits PLAYING on the initial connection only; a resume after a
  // stream TEARDOWN sends just a new SETUP, so emit it here too or the DAC
  // stays in the standby it entered on pause and the stream plays silent.
  playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_PLAYING, NULL);
}

static void handle_record(int socket, rtsp_conn_t *conn,
                          const rtsp_request_t *req, const uint8_t *raw,
                          size_t raw_len) {
  (void)raw;
  (void)raw_len;

  ESP_LOGI(TAG, "RECORD received - starting playback, stream_paused was %d",
           conn->stream_paused);

#ifdef CONFIG_BT_A2DP_ENABLE
  // Ensure DAC is at the saved AirPlay volume before any audio plays —
  // Bluetooth A2DP may have left it at a different level.
  dac_set_volume(conn->volume_db);
#endif

  if (conn->stream_paused) {
    // Resuming from PAUSE: the stream listener is still running and the
    // timing anchor has been preserved.  Just re-enable playout; the
    // pause-duration offset in audio_timing will re-align the timestamps.
    ESP_LOGI(TAG, "RECORD: resuming from pause, skipping stream restart");
    audio_receiver_set_playing(true);
  } else {
    // Fresh start or post-teardown reconnect: full stream restart.
    if (!start_audio_receiver_or_fail(socket, conn, req, conn->stream_type)) {
      return;
    }
    if (conn->client_control_port > 0 && conn->client_ip != 0) {
      audio_receiver_set_client_control(conn->client_ip,
                                        conn->client_control_port);
    }
    audio_receiver_set_playing(true);
  }
  conn->stream_paused = false;
  playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_PLAYING, NULL);

  // AirPlay 1 RECORD is always type 96 (realtime/UDP) with NTP sync.
  // Internal timing already compensates for hardware latency, so report 0.
  char headers[128];
  uint32_t latency_samples = 0;
  snprintf(headers, sizeof(headers),
           "Audio-Latency: %" PRIu32 "\r\n"
           "Audio-Jack-Status: connected\r\n",
           latency_samples);

  rtsp_send_response(socket, conn, 200, "OK", req->cseq, headers, NULL, 0);
}

// ============================================================================
// Metadata and Progress Logging Helpers
// ============================================================================

/**
 * Format time in seconds as mm:ss string
 * @param seconds Time in seconds
 * @param out Output buffer (at least 8 bytes for "999:59\0")
 * @param out_size Size of output buffer
 */
static void format_time_mmss(uint32_t seconds, char *out, size_t out_size) {
  uint32_t mins = seconds / 60;
  uint32_t secs = seconds % 60;
  snprintf(out, out_size, "%" PRIu32 ":%02" PRIu32, mins, secs);
}

/**
 * Parse DMAP-tagged data and extract metadata into struct
 * DMAP format: 4-byte tag, 4-byte BE length, data
 * Common tags:
 *   minm = item name (track title)
 *   asar = artist
 *   asal = album
 *   asgn = genre
 *   asai = album id (64-bit)
 */
#define DMAP_MAX_NESTING 8

static void parse_dmap_metadata(const uint8_t *data, size_t len,
                                playback_metadata_t *meta, int depth) {
  size_t pos = 0;

  if (depth > DMAP_MAX_NESTING) {
    return;
  }

  while (pos + 8 <= len) {
    // Read 4-byte tag
    char tag[5] = {0};
    memcpy(tag, data + pos, 4);
    pos += 4;

    // Read 4-byte big-endian length
    uint32_t item_len = ((uint32_t)data[pos] << 24) |
                        ((uint32_t)data[pos + 1] << 16) |
                        ((uint32_t)data[pos + 2] << 8) | data[pos + 3];
    pos += 4;

    // Subtraction, not pos + item_len: that addition wraps on 32-bit size_t
    // for a hostile length and would let a malformed frame read out of bounds.
    if (item_len > len - pos) {
      break; // Malformed
    }

    // Extract known metadata tags
    if (strcmp(tag, "minm") == 0 && item_len > 0) {
      size_t copy_len = item_len < METADATA_STRING_MAX - 1
                            ? item_len
                            : METADATA_STRING_MAX - 1;
      memcpy(meta->title, data + pos, copy_len);
      meta->title[copy_len] = '\0';
      ESP_LOGI(TAG, "  Title  = %s", meta->title);
    } else if (strcmp(tag, "asar") == 0 && item_len > 0) {
      size_t copy_len = item_len < METADATA_STRING_MAX - 1
                            ? item_len
                            : METADATA_STRING_MAX - 1;
      memcpy(meta->artist, data + pos, copy_len);
      meta->artist[copy_len] = '\0';
      ESP_LOGI(TAG, "  Artist = %s", meta->artist);
    } else if (strcmp(tag, "asal") == 0 && item_len > 0) {
      size_t copy_len = item_len < METADATA_STRING_MAX - 1
                            ? item_len
                            : METADATA_STRING_MAX - 1;
      memcpy(meta->album, data + pos, copy_len);
      meta->album[copy_len] = '\0';
      ESP_LOGI(TAG, "  Album  = %s", meta->album);
    } else if (strcmp(tag, "asgn") == 0 && item_len > 0) {
      size_t copy_len = item_len < METADATA_STRING_MAX - 1
                            ? item_len
                            : METADATA_STRING_MAX - 1;
      memcpy(meta->genre, data + pos, copy_len);
      meta->genre[copy_len] = '\0';
      ESP_LOGI(TAG, "  Genre  = %s", meta->genre);
    } else if (strcmp(tag, "mlit") == 0 || strcmp(tag, "cmst") == 0 ||
               strcmp(tag, "mdst") == 0) {
      // Container tags - recurse into them
      parse_dmap_metadata(data + pos, item_len, meta, depth + 1);
    }

    pos += item_len;
  }
}

/**
 * Parse progress string and populate metadata fields
 * Progress format: "start/current/end" in RTP timestamp units
 * Sample rate is typically 44100
 */
static void parse_progress(const char *progress_str, uint32_t sample_rate,
                           playback_metadata_t *meta) {
  uint64_t start = 0, current = 0, end = 0;

  // NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion)
  if (sscanf(progress_str, "%" PRIu64 "/%" PRIu64 "/%" PRIu64, &start, &current,
             &end) == 3) {
    if (sample_rate == 0) {
      sample_rate = 44100; // Default sample rate
    }

    // RTP timestamps are 32 bits and wrap.  At a track change `current` can
    // still lie just before `start`: that is the beginning of the track, not
    // the huge number an unsigned difference makes of it.
    const int32_t played = (int32_t)((uint32_t)current - (uint32_t)start);
    meta->position_secs = played > 0 ? (uint32_t)played / sample_rate : 0;
    meta->duration_secs = ((uint32_t)end - (uint32_t)start) / sample_rate;

    char pos_str[16], dur_str[16];
    format_time_mmss(meta->position_secs, pos_str, sizeof(pos_str));
    format_time_mmss(meta->duration_secs, dur_str, sizeof(dur_str));

    ESP_LOGI(TAG,
             "Progress: %s / %s (raw: %" PRIu64 "/%" PRIu64 "/%" PRIu64 ")",
             pos_str, dur_str, start, current, end);
  }
}

static void handle_set_parameter(int socket, rtsp_conn_t *conn,
                                 const rtsp_request_t *req, const uint8_t *raw,
                                 size_t raw_len) {
  const uint8_t *body = req->body;
  size_t body_len = req->body_len;
  playback_event_data_t event_data;
  memset(&event_data, 0, sizeof(event_data));
  bool has_metadata = false;

  // Check for progress header in raw request
  const char *progress_hdr = strstr((const char *)raw, "progress:");
  if (!progress_hdr) {
    progress_hdr = strstr((const char *)raw, "Progress:");
  }
  if (progress_hdr) {
    // Find end of header line
    const char *line_end = strstr(progress_hdr, "\r\n");
    if (line_end) {
      size_t val_start = 9; // Length of "progress:"
      while (progress_hdr[val_start] == ' ') {
        val_start++;
      }
      char progress_val[64];
      size_t val_len = line_end - (progress_hdr + val_start);
      if (val_len < sizeof(progress_val)) {
        memcpy(progress_val, progress_hdr + val_start, val_len);
        progress_val[val_len] = '\0';
        parse_progress(progress_val, 44100, &event_data.metadata);
        has_metadata = true;
      }
    }
  }

  if (strstr(req->content_type, "text/parameters")) {
    if (body) {
      if (strstr((const char *)body, "volume:")) {
        const char *vol = strstr((const char *)body, "volume:");
        if (vol) {
          float volume = strtof(vol + 7, NULL);
          ESP_LOGI(TAG, "SET_PARAMETER: volume=%.2f dB", volume);
          // Turning the sender's volume lifts a mute made on this device;
          // the sender's own mute (-144) leaves it in place.
          if (volume > -30.0f) {
            playback_control_set_muted(false);
          }
          rtsp_conn_set_volume(conn, volume);
        }
      }
      // Check for progress in body (AirPlay 1 style)
      const char *prog = strstr((const char *)body, "progress:");
      if (prog) {
        prog += 9;
        while (*prog == ' ') {
          prog++;
        }
        parse_progress(prog, 44100, &event_data.metadata);
        has_metadata = true;
      }
    }
  } else if (strstr(req->content_type, "application/x-dmap-tagged")) {
    // DMAP-tagged metadata (AirPlay 1)
    if (body && body_len > 0) {
      ESP_LOGI(TAG, "Received DMAP metadata (%zu bytes)", body_len);
      parse_dmap_metadata(body, body_len, &event_data.metadata, 0);
      has_metadata = true;
    }
  } else if (strstr(req->content_type, "image/jpeg") ||
             strstr(req->content_type, "image/png")) {
#ifdef CONFIG_ENABLE_AIRPLAY_ARTWORK
    // Artwork - log and flag in metadata
    ESP_LOGI(TAG, "Received artwork: %s (%zu bytes)", req->content_type,
             body_len);
    event_data.metadata.has_artwork = true;
    has_metadata = true;
#else
    // Artwork reception disabled — ignore it.  The md txt record already asks
    // senders not to transmit cover art, but some send it regardless.
    ESP_LOGD(TAG, "Ignoring artwork (%s, %zu bytes): disabled in config",
             req->content_type, body_len);
#endif
  } else if (strstr(req->content_type, "application/x-apple-binary-plist")) {
    if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
      int64_t value;
      if (bplist_find_int(body, body_len, "networkTimeSecs", &value)) {
        ESP_LOGI(TAG, "SET_PARAMETER: networkTimeSecs=%lld", (long long)value);
      }
      double rate;
      if (bplist_find_real(body, body_len, "rate", &rate)) {
        ESP_LOGI(TAG, "SET_PARAMETER: rate=%.2f", rate);
      }
      // Try to extract metadata from bplist (AirPlay 2)
      char str_val[METADATA_STRING_MAX];
      if (bplist_find_string(body, body_len, "itemName", str_val,
                             sizeof(str_val))) {
        ESP_LOGI(TAG, "Metadata: Title = %s", str_val);
        strlcpy(event_data.metadata.title, str_val, METADATA_STRING_MAX);
        has_metadata = true;
      }
      if (bplist_find_string(body, body_len, "artistName", str_val,
                             sizeof(str_val))) {
        ESP_LOGI(TAG, "Metadata: Artist = %s", str_val);
        strlcpy(event_data.metadata.artist, str_val, METADATA_STRING_MAX);
        has_metadata = true;
      }
      if (bplist_find_string(body, body_len, "albumName", str_val,
                             sizeof(str_val))) {
        ESP_LOGI(TAG, "Metadata: Album = %s", str_val);
        strlcpy(event_data.metadata.album, str_val, METADATA_STRING_MAX);
        has_metadata = true;
      }
      // Progress info from bplist
      double elapsed = 0, duration = 0;
      if (bplist_find_real(body, body_len, "elapsed", &elapsed)) {
        event_data.metadata.position_secs = (uint32_t)elapsed;
        has_metadata = true;
        char elapsed_str[16];
        format_time_mmss((uint32_t)elapsed, elapsed_str, sizeof(elapsed_str));
        if (bplist_find_real(body, body_len, "duration", &duration)) {
          event_data.metadata.duration_secs = (uint32_t)duration;
          char duration_str[16];
          format_time_mmss((uint32_t)duration, duration_str,
                           sizeof(duration_str));
          ESP_LOGI(TAG, "Progress: %s / %s", elapsed_str, duration_str);
        } else {
          ESP_LOGI(TAG, "Progress: %s", elapsed_str);
        }
      }
    }
  }

  if (has_metadata) {
    playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_METADATA,
                         &event_data);
  }

  rtsp_send_ok(socket, conn, req->cseq);
}

static void handle_get_parameter(int socket, rtsp_conn_t *conn,
                                 const rtsp_request_t *req, const uint8_t *raw,
                                 size_t raw_len) {
  (void)raw;
  (void)raw_len;

  if (req->body && req->body_len > 0) {
    if (strstr((const char *)req->body, "volume")) {
      char vol_response[32];
      int vol_len = snprintf(vol_response, sizeof(vol_response),
                             "volume: %.2f\r\n", conn->volume_db);
      rtsp_send_response(socket, conn, 200, "OK", req->cseq,
                         "Content-Type: text/parameters\r\n", vol_response,
                         vol_len);
      return;
    }
  }

  rtsp_send_ok(socket, conn, req->cseq);
}

static void handle_pause(int socket, rtsp_conn_t *conn,
                         const rtsp_request_t *req, const uint8_t *raw,
                         size_t raw_len) {
  (void)raw;
  (void)raw_len;

  ESP_LOGI(TAG, "PAUSE received");

  // Stop the audio consumer but leave the buffer filling.  The phone will
  // send a fresh SETRATEANCHORTIME (rate=1) anchor on resume that re-aligns
  // the buffered frames to the correct wall-clock position.
  audio_receiver_pause();
  audio_output_flush();
  conn->stream_paused = true;

  rtsp_send_ok(socket, conn, req->cseq);
}

// The flush point from a FLUSH's "RTP-Info: seq=...;rtptime=..." header.
static bool parse_flush_rtptime(const uint8_t *raw, size_t raw_len,
                                uint32_t *rtptime) {
  static const char key[] = "rtptime=";
  const size_t key_len = sizeof(key) - 1;
  if (!raw) {
    return false;
  }
  const uint8_t *end = rtsp_find_header_end(raw, raw_len);
  size_t len = end ? (size_t)(end - raw) : raw_len;
  for (size_t i = 0; i + key_len < len; i++) {
    if (strncasecmp((const char *)raw + i, key, key_len) != 0) {
      continue;
    }
    uint64_t value = 0;
    size_t j = i + key_len;
    if (j >= len || raw[j] < '0' || raw[j] > '9') {
      return false;
    }
    for (; j < len && raw[j] >= '0' && raw[j] <= '9'; j++) {
      value = value * 10 + (uint64_t)(raw[j] - '0');
      if (value > UINT32_MAX) {
        return false;
      }
    }
    *rtptime = (uint32_t)value;
    return true;
  }
  return false;
}

static void handle_flush(int socket, rtsp_conn_t *conn,
                         const rtsp_request_t *req, const uint8_t *raw,
                         size_t raw_len) {
  // Plain FLUSH: AirPlay 1, and AirPlay 2 realtime (macOS).  Always immediate.
  uint32_t until_rtp = 0;
  bool until_valid = parse_flush_rtptime(raw, raw_len, &until_rtp);
  if (until_valid) {
    ESP_LOGI(TAG, "FLUSH received (rtptime=%" PRIu32 ")", until_rtp);
  } else {
    ESP_LOGI(TAG, "FLUSH received");
  }
  audio_receiver_realtime_flush(until_valid, until_rtp);
  audio_output_flush();
  rtsp_send_ok(socket, conn, req->cseq);
}

static void handle_flushbuffered(int socket, rtsp_conn_t *conn,
                                 const rtsp_request_t *req, const uint8_t *raw,
                                 size_t raw_len) {
  (void)raw;
  (void)raw_len;

  const uint8_t *body = req->body;
  size_t body_len = req->body_len;

  // AirPlay 2 FLUSHBUFFERED carries an optional bplist with:
  //   flushFromSeq / flushFromTS  — first sequence/timestamp to discard
  //   flushUntilSeq / flushUntilTS — last sequence/timestamp to discard
  //
  // If flushFromSeq is absent → immediate flush (stop and discard everything).
  // If flushFromSeq is present → deferred flush: keep playing existing buffered
  //   content until flushUntilTS is reached, then discard and start fresh.
  //   The phone simultaneously starts streaming the new track, which fills the
  //   buffer beyond flushUntilTS; the decode task detects the boundary and
  //   triggers the bulk-flush at the right moment.
  bool has_deferred = false;
  if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
    int64_t flush_from_seq = 0, flush_from_ts = 0;
    int64_t flush_until_seq = 0, flush_until_ts = 0;
    bool got_from_seq =
        bplist_find_int(body, body_len, "flushFromSeq", &flush_from_seq);
    bool got_from_ts =
        bplist_find_int(body, body_len, "flushFromTS", &flush_from_ts);
    bool got_until_seq =
        bplist_find_int(body, body_len, "flushUntilSeq", &flush_until_seq);
    bool got_until_ts =
        bplist_find_int(body, body_len, "flushUntilTS", &flush_until_ts);

    if (got_from_seq && got_from_ts && got_until_seq && got_until_ts) {
      has_deferred = true;
      ESP_LOGI(TAG,
               "FLUSHBUFFERED deferred: fromSeq=%" PRId64 " fromTS=%" PRId64
               " untilSeq=%" PRId64 " untilTS=%" PRId64,
               flush_from_seq, flush_from_ts, flush_until_seq, flush_until_ts);
      // Arm the deferred flush.  Do NOT flush the audio output immediately —
      // let it drain naturally to the boundary so the current track finishes.
      audio_receiver_set_deferred_flush((uint32_t)flush_until_ts);
    } else {
      ESP_LOGI(TAG, "FLUSHBUFFERED immediate (missing from/until fields)");
    }
  }

  if (!has_deferred) {
    // Immediate flush: discard everything and reset now.
    audio_receiver_seek_flush();
    audio_output_flush();
  }

  rtsp_send_ok(socket, conn, req->cseq);
}

static void handle_teardown(int socket, rtsp_conn_t *conn,
                            const rtsp_request_t *req, const uint8_t *raw,
                            size_t raw_len) {
  (void)raw;
  (void)raw_len;

  const uint8_t *body = req->body;
  size_t body_len = req->body_len;
  bool has_streams = false;
  size_t stream_count = 0;

  if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
    if (bplist_get_streams_count(body, body_len, &stream_count)) {
      has_streams = true;
    }
  }

  // TEARDOWN with streams = stream teardown (may be followed by new SETUP)
  // TEARDOWN without streams = full session teardown (disconnect)
  ESP_LOGI(TAG, "TEARDOWN: has_streams=%d stream_count=%zu", has_streams,
           stream_count);
  // Stream-level teardown is a pause: freeze playout immediately so audio
  // silences on ALL boards. playing=false makes the output emit silence at
  // once (software mute, for software-volume/DAC-less boards); the synchronous
  // PAUSED event mutes the hardware DAC.  Both run ahead of the slower
  // receiver/decoder teardown below (audio_receiver_stop can block ~1 s
  // waiting for the listener task to exit).
  if (has_streams) {
    audio_receiver_set_playing(false);
    settings_persist_volume();
    playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_PAUSED, NULL);
  }
  audio_receiver_stop();
  audio_output_flush();
  // Drop PTP lock + offset history if they went stale.  AirPlay group
  // rejoins reuse the same PTP master clock_id, and samples missed while we
  // were detached must not be reused.  But a phone moving to its next track
  // tears down and sets up again within half a second while its SYNCs keep
  // arriving; clearing then cost a ~0.75 s re-lock that the start skipped.
  ptp_clock_end_session();
  conn->stream_active = false;
  conn->stream_paused =
      has_streams; // Keep session ready if only streams torn down

  if (!has_streams) {
    // Full teardown — server cleanup will emit PLAYBACK_EVENT_DISCONNECTED
    // when the TCP connection closes.
    // Release the audio path now rather than behind the grace period below:
    // the session is over, so anything else waiting for the speaker can have
    // it. A stream-level teardown is a pause and deliberately keeps the claim.
    audio_receiver_end_session();
    // A stream-level teardown keeps the delay exchange: the sender need not
    // repeat SETPEERS before the next stream.
    ptp_clock_set_delay_req_enabled(false);
    // For v1 sessions, keep the DACP session alive across teardown so the
    // grace period can probe mDNS to differentiate pause from real
    // disconnect. v2 sessions clear immediately.
    if (conn->protocol_version != 1) {
      dacp_clear_session();
      conn->dacp_id[0] = '\0';
      conn->active_remote[0] = '\0';
    }
    ntp_clock_stop();
    conn->timing_port = 0;
  }

  rtsp_send_ok(socket, conn, req->cseq);
}

static void handle_setrateanchortime(int socket, rtsp_conn_t *conn,
                                     const rtsp_request_t *req,
                                     const uint8_t *raw, size_t raw_len) {
  (void)raw;
  (void)raw_len;

  const uint8_t *body = req->body;
  size_t body_len = req->body_len;

  double rate = 1.0;
  uint64_t clock_id = 0;
  uint64_t network_time_secs = 0;
  uint64_t network_time_frac = 0;
  uint64_t rtp_time = 0;

  if (body && body_len > 0 && body_len >= 8 &&
      memcmp(body, "bplist00", 8) == 0) {
    if (!bplist_find_real(body, body_len, "rate", &rate)) {
      int64_t rate_int;
      if (bplist_find_int(body, body_len, "rate", &rate_int)) {
        rate = (double)rate_int;
      }
    }

    int64_t value;
    if (bplist_find_int(body, body_len, "networkTimeTimelineID", &value)) {
      clock_id = (uint64_t)value;
    }
    if (bplist_find_int(body, body_len, "networkTimeSecs", &value)) {
      network_time_secs = (uint64_t)value;
    }
    if (bplist_find_int(body, body_len, "networkTimeFrac", &value)) {
      network_time_frac = (uint64_t)value;
    }
    if (bplist_find_int(body, body_len, "rtpTime", &value)) {
      rtp_time = (uint64_t)value;
    }

    ESP_LOGI(TAG, "SETRATEANCHORTIME: secs=%llu, rtp=%llu, rate=%.1f",
             (unsigned long long)network_time_secs,
             (unsigned long long)rtp_time, rate);

    if (network_time_secs != 0 && rtp_time != 0) {
      uint64_t frac = network_time_frac >> 32;
      frac = (frac * 1000000000ULL) >> 32;
      uint64_t network_time_ns = network_time_secs * 1000000000ULL + frac;
      audio_receiver_set_anchor_time(clock_id, network_time_ns,
                                     (uint32_t)rtp_time);
    }
  }

  if (rate == 0.0) {
    ESP_LOGI(TAG, "SETRATEANCHORTIME: rate=0 -> PAUSING");
    // Mute the DAC first via the synchronous event so audio stops now.
    playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_PAUSED, NULL);
    conn->stream_paused = true;
    audio_receiver_pause();
    audio_output_flush();
    settings_persist_volume();
  } else {
    ESP_LOGI(TAG, "SETRATEANCHORTIME: rate=%.1f -> RESUMING (was_paused=%d)",
             rate, conn->stream_paused);
    conn->stream_paused = false;
    audio_receiver_set_playing(true);
    playback_events_emit(PLAYBACK_SOURCE_AIRPLAY, PLAYBACK_EVENT_PLAYING, NULL);
  }

  rtsp_send_ok(socket, conn, req->cseq);
}

typedef struct {
  uint32_t ips[8];
  size_t count;
} peer_list_t;

static void collect_peer(const char *str, void *ctx) {
  peer_list_t *peers = ctx;
  struct in_addr addr;
  if (peers->count >= sizeof(peers->ips) / sizeof(peers->ips[0]) ||
      inet_pton(AF_INET, str, &addr) != 1) {
    return;
  }
  for (size_t i = 0; i < peers->count; i++) {
    if (peers->ips[i] == addr.s_addr) {
      return;
    }
  }
  peers->ips[peers->count++] = addr.s_addr;
}

static void handle_setpeers(int socket, rtsp_conn_t *conn,
                            const rtsp_request_t *req, const uint8_t *raw,
                            size_t raw_len) {
  (void)raw;
  (void)raw_len;

  const uint8_t *body = req->body;
  size_t body_len = req->body_len;

  ESP_LOGI(TAG, "%s: body_len=%zu", req->method, body_len);
  if (body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0) {
    // The group's IPv4 addresses, wherever they sit: SETPEERS is an array of
    // address strings, SETPEERSX an array of dictionaries whose Addresses
    // arrays hold them.  Anything else (IPv6, keys, IDs) does not parse.
    peer_list_t peers = {0};
    bplist_for_each_string(body, body_len, collect_peer, &peers);
    ptp_clock_set_peers(peers.ips, peers.count);
    ESP_LOGI(TAG, "%s: %u IPv4 peer(s)", req->method, (unsigned)peers.count);
  }

  // PTP peers changed.  If the grandmaster moves to one of them (a HomePod
  // joining takes it from the phone), ptp_clock follows it once the anchor's
  // master goes quiet, in the anchor's timeline.  Do NOT reset the audio timing
  // anchor here: the anchor's network_time_ns is in absolute PTP time, and
  // compute_early_us auto-corrects via ptp_clock_get_offset_ns() as PTP
  // re-locks. Resetting mid-stream orphans the pre-buffer (up to ~23 s of
  // audio) with no valid anchor, causing consecutive-early detection to
  // invalidate the anchor and break playback.
  ESP_LOGI(TAG, "SETPEERS: PTP peers changed, clock will re-lock");
  ptp_clock_set_delay_req_enabled(true);

  rtsp_send_ok(socket, conn, req->cseq);
}
