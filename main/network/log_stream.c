// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * WebSocket-based log streaming over HTTP.
 *
 * Intercepts ESP-IDF log output via esp_log_set_vprintf(), stores lines
 * in a ring buffer, and broadcasts them to any connected WebSocket
 * client on /ws/logs.  UART output is preserved.
 */

#include "log_stream.h"
#include "spiram_task.h"
#include "web_server.h"

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_http_server.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Ring buffer size — must be power of two for masking. */
#define LOG_RING_SIZE 8192
#define LOG_RING_MASK (LOG_RING_SIZE - 1)
/* Rolling history.  The 8 KB ring above only feeds the live WebSocket and is
 * drained by the browser, so it cannot answer "what happened just before I
 * heard that glitch".  This second ring is never consumed: with the 1 Hz
 * playout line plus occasional driver chatter it holds roughly 10 to 30
 * minutes, and /api/log/history serves its tail on demand. */
#define LOG_HISTORY_SIZE (512 * 1024)

#define BROADCAST_TASK_STACK  4096
#define BROADCAST_INTERVAL_MS 100
#define MAX_SEND_CHUNK        1024

static char *s_ring;
/* Rolling history ring; written by the log hook, read only by the HTTP handler.
 * s_hist_total is monotonic, so the oldest byte still held is
 * s_hist_total - min(s_hist_total, LOG_HISTORY_SIZE). */
static char *s_hist;
static size_t s_hist_total;
static volatile size_t s_head; /* next write position  */
static volatile size_t s_tail; /* next read position   */
static SemaphoreHandle_t s_mutex;

static httpd_handle_t s_server;

static vprintf_like_t s_orig_vprintf;

/* ------------------------------------------------------------------ */
/*  Ring buffer helpers (protected by s_mutex)                         */
/* ------------------------------------------------------------------ */

static inline size_t ring_used(void) {
  return (s_head - s_tail) & LOG_RING_MASK;
}

static void ring_write(const char *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    /* If head is about to overwrite tail, discard oldest byte. */
    if (((s_head + 1) & LOG_RING_MASK) == (s_tail & LOG_RING_MASK)) {
      s_tail = (s_tail + 1) & LOG_RING_MASK;
    }
    s_ring[s_head & LOG_RING_MASK] = data[i];
    s_head = (s_head + 1) & LOG_RING_MASK;
  }
}

static void hist_write(const char *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    s_hist[s_hist_total % LOG_HISTORY_SIZE] = data[i];
    s_hist_total++;
  }
}

static size_t ring_read(char *buf, size_t max) {
  size_t avail = ring_used();
  if (avail > max) {
    avail = max;
  }
  for (size_t i = 0; i < avail; i++) {
    buf[i] = s_ring[s_tail & LOG_RING_MASK];
    s_tail = (s_tail + 1) & LOG_RING_MASK;
  }
  return avail;
}

/* ------------------------------------------------------------------ */
/*  Log hook — called from any task/ISR-safe context by esp_log       */
/* ------------------------------------------------------------------ */

static int log_vprintf_hook(const char *fmt, va_list args) {
  /* The copy is taken before anything else touches args.  C99 7.15p3 makes the
   * argument list indeterminate once it has been passed to a function that
   * consumed it with va_arg, so copying afterwards is undefined behaviour - and
   * on ABIs where va_list is a struct that the callee advances in place (x86-64
   * SysV), it is not merely theoretical: the second pass reads past the end.
   * Here va_list is a pointer and newlib advances a local copy, so the old
   * order happened to work; it costs nothing to not depend on that. */
  va_list copy;
  va_copy(copy, args);

  /* Always print to UART first. */
  int ret = s_orig_vprintf(fmt, args);

  /* Format into a stack buffer and push to ring.  The stall diagnostics run
   * well past 256 bytes, and a truncated line has no newline: it then glues
   * itself onto the following line and the history becomes unreadable. */
  char buf[512];
  int len = vsnprintf(buf, sizeof(buf), fmt, copy);
  va_end(copy);

  if (len > 0) {
    if ((size_t)len >= sizeof(buf)) {
      len = sizeof(buf) - 2;
      buf[len++] = '\n';
      buf[len] = '\0';
    }
    if (xSemaphoreTake(s_mutex, 0) == pdTRUE) {
      ring_write(buf, (size_t)len);
      if (s_hist) {
        hist_write(buf, (size_t)len);
      }
      xSemaphoreGive(s_mutex);
    }
    /* If the mutex is held we silently drop — better than blocking a log call.
     */
  }
  return ret;
}

/* ------------------------------------------------------------------ */
/*  WebSocket handler                                                  */
/* ------------------------------------------------------------------ */

#ifdef CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT
/* Identity tag for a session that handshook on /ws/logs.  Only the address is
 * ever compared; nothing dereferences it, so reading it from the broadcast
 * task cannot race a session teardown. */
static const char s_log_client_tag[] = "log_stream/ws";

/* httpd frees a session context with free() when no free function is given,
 * and the tag above is static storage, so it needs a no-op. */
static void log_client_tag_free(void *ctx) {
  (void)ctx;
}

/* The server answers the WebSocket handshake itself and does not invoke the
 * URI handler for it, so this is where a viewer is recognised.  Tagging the
 * session is what keeps log frames off the other WebSocket endpoints: every
 * socket on the server looks alike to httpd_ws_get_fd_info(), and writing a
 * log frame into, say, the Sendspin socket both corrupts that protocol and
 * interleaves with its own writes.  Without the option there is only ever
 * one WebSocket endpoint, so every WebSocket socket is a viewer. */
static esp_err_t ws_log_connected(httpd_req_t *req) {
  req->sess_ctx = (void *)s_log_client_tag;
  req->free_ctx = log_client_tag_free;
  return ESP_OK;
}
#endif

static esp_err_t ws_log_handler(httpd_req_t *req) {
  /* Only a plain HTTP GET reaches here now; a real handshake is handled by
   * the server and reported through ws_log_connected() above. */
  if (req->method == HTTP_GET) {
    return ESP_OK;
  }

  /* A log viewer only receives, but browsers still send frames here (notably
   * CLOSE on tab close/reconnect).  Probe the length, then CONSUME the
   * payload: reading only the header (max_len 0) leaves the 4-byte mask key
   * and payload in the socket, so the next frame is parsed mid-stream and
   * misreported as "not properly masked", failing the handler.  Fully
   * draining each frame keeps the framing aligned; ignore recv errors instead
   * of returning them (which httpd logs as "uri handler execution failed"). */
  httpd_ws_frame_t frame = {0};
  if (httpd_ws_recv_frame(req, &frame, 0) != ESP_OK) {
    return ESP_OK;
  }
  /* Drain the payload whatever its size.  httpd_ws_recv_frame() refuses a frame
   * longer than the buffer with ESP_ERR_INVALID_SIZE and consumes nothing, so
   * the partial variant is the one to use here: it reads what fits, leaves the
   * rest in frame.left_len, and unmasks at the right offset each time.  This is
   * also what keeps a 200-byte ping from turning into a closed socket. */
  uint8_t scratch[128];
  while (frame.left_len > 0) {
    frame.payload = scratch;
    if (httpd_ws_recv_frame_part(req, &frame, sizeof(scratch)) != ESP_OK) {
      return ESP_OK;
    }
  }
  return ESP_OK;
}

/* ------------------------------------------------------------------ */
/*  Broadcast task                                                     */
/* ------------------------------------------------------------------ */

static void broadcast_task(void *arg) {
  (void)arg;
  char buf[MAX_SEND_CHUNK];

  while (1) {
    vTaskDelay(pdMS_TO_TICKS(BROADCAST_INTERVAL_MS));

    /* Discover active viewers fresh each tick.  A client that disconnected
     * simply stops appearing here, so log frames can never be sent to a
     * reused fd now serving an unrelated request: httpd clears the session
     * context when it frees the session, so the tag cannot outlive it. */
    int fds[CONFIG_LWIP_MAX_SOCKETS];
    size_t fd_count = CONFIG_LWIP_MAX_SOCKETS;
    if (httpd_get_client_list(s_server, &fd_count, fds) != ESP_OK) {
      continue;
    }

    int ws_fds[CONFIG_LWIP_MAX_SOCKETS];
    size_t ws_count = 0;
    for (size_t i = 0; i < fd_count; i++) {
      if (httpd_ws_get_fd_info(s_server, fds[i]) != HTTPD_WS_CLIENT_WEBSOCKET) {
        continue;
      }
#ifdef CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT
      if (httpd_sess_get_ctx(s_server, fds[i]) != (void *)s_log_client_tag) {
        continue;
      }
#endif
      ws_fds[ws_count++] = fds[i];
    }
    if (ws_count == 0) {
      continue; /* leave data in the ring as backlog for the next viewer */
    }

    size_t len = 0;
    if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(50)) == pdTRUE) {
      len = ring_read(buf, sizeof(buf));
      xSemaphoreGive(s_mutex);
    }
    if (len == 0) {
      continue;
    }

    httpd_ws_frame_t frame = {
        .type = HTTPD_WS_TYPE_TEXT,
        .payload = (uint8_t *)buf,
        .len = len,
    };

    for (size_t i = 0; i < ws_count; i++) {
      esp_err_t err = httpd_ws_send_frame_async(s_server, ws_fds[i], &frame);
      if (err != ESP_OK) {
        /* Session is closing; httpd cleans it up and it will no longer
         * be listed on the next tick. */
        ESP_LOGD("log_stream", "WS send to fd=%d failed: %s", ws_fds[i],
                 esp_err_to_name(err));
      }
    }
  }
}

/* ------------------------------------------------------------------ */
/*  Rolling history                                                    */
/* ------------------------------------------------------------------ */

#define LOG_HIST_DEFAULT_TAIL (128 * 1024)

/* Serve the tail of the history ring as text.
 *
 * The copy runs in 32 KB chunks under the same short mutex the log hook uses,
 * re-acquiring it per chunk, so even a full 512 KB tail never locks the hook out
 * for longer than one chunk.  The buffer is allocated before that: a half
 * megabyte PSRAM malloc is the slowest thing in this handler and the hook drops
 * a line whenever it cannot get the mutex.  Sending happens with the lock
 * released. */
static esp_err_t log_history_handler(httpd_req_t *req) {
  if (!web_request_trusted(req)) {
    httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "Forbidden");
    return ESP_FAIL;
  }

  size_t want = LOG_HIST_DEFAULT_TAIL;
  char query[64];
  char val[16];
  if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK &&
      httpd_query_key_value(query, "tail", val, sizeof(val)) == ESP_OK) {
    long t = strtol(val, NULL, 10);
    if (t > 0) {
      want = (size_t)t;
    }
  }

  if (want > LOG_HISTORY_SIZE) {
    want = LOG_HISTORY_SIZE;
  }

  /* Size the buffer against what the ring holds now.  s_hist_total only grows,
   * so a snapshot is enough and the buffer stays large enough for the copy. */
  size_t avail = 0;
  if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(200)) == pdTRUE) {
    avail = s_hist_total < LOG_HISTORY_SIZE ? s_hist_total : LOG_HISTORY_SIZE;
    xSemaphoreGive(s_mutex);
  }
  if (want > avail) {
    want = avail;
  }

  char *copy = NULL;
  if (want > 0 && s_hist) {
    copy = heap_caps_malloc(want, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!copy) {
      copy = malloc(want);
    }
    if (!copy) {
      httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "No memory");
      return ESP_FAIL;
    }
    /* Oldest byte first.  The writer only appends at the head, which is where
     * this copy starts when want is the whole ring; even then it can reach the
     * very first bytes of the oldest line before this chunk is taken, and that
     * partial line is dropped by the boundary skip below. */
    const size_t copy_chunk = 32768;
    size_t src = 0;
    size_t done = 0;
    int have_src = 0;
    while (done < want) {
      size_t n = want - done;
      if (n > copy_chunk) {
        n = copy_chunk;
      }
      if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(200)) != pdTRUE) {
        free(copy);
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Busy");
        return ESP_FAIL;
      }
      if (!have_src) {
        src = (s_hist_total - want) % LOG_HISTORY_SIZE;
        have_src = 1;
      }
      size_t first = LOG_HISTORY_SIZE - src;
      if (first > n) {
        first = n;
      }
      memcpy(copy + done, s_hist + src, first);
      if (n > first) {
        memcpy(copy + done + first, s_hist, n - first);
      }
      xSemaphoreGive(s_mutex);
      src += n;
      if (src >= LOG_HISTORY_SIZE) {
        src -= LOG_HISTORY_SIZE;
      }
      done += n;
    }
  }

  if (!copy && want > 0) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "No memory");
    return ESP_FAIL;
  }

  /* Start on a line boundary so the page never shows a torn first line. */
  size_t off = 0;
  if (copy) {
    while (off < want && copy[off] != '\n') {
      off++;
    }
    if (off < want) {
      off++;
    }
  }

  httpd_resp_set_type(req, "text/plain; charset=utf-8");
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");

  esp_err_t err = ESP_OK;
  const size_t chunk = 4096;
  for (size_t pos = off; pos < want; pos += chunk) {
    const size_t n = (want - pos) < chunk ? (want - pos) : chunk;
    err = httpd_resp_send_chunk(req, copy + pos, n);
    if (err != ESP_OK) {
      break;
    }
  }
  if (err == ESP_OK) {
    httpd_resp_send_chunk(req, NULL, 0);
  }
  free(copy);
  return err;
}
/* ------------------------------------------------------------------ */
/*  Public API                                                         */
/* ------------------------------------------------------------------ */

esp_err_t log_stream_init(void) {
  s_mutex = xSemaphoreCreateMutex();
  if (!s_mutex) {
    return ESP_ERR_NO_MEM;
  }

#ifdef CONFIG_SPIRAM
  s_ring = heap_caps_malloc(LOG_RING_SIZE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#endif
  if (!s_ring) {
    s_ring = malloc(LOG_RING_SIZE);
  }
  if (!s_ring) {
    return ESP_ERR_NO_MEM;
  }

  s_head = s_tail = 0;

  /* History ring: PSRAM only.  512 KB off the internal heap would starve the
   * decoder, and it is read at most once per page load. */
#ifdef CONFIG_SPIRAM
  s_hist = heap_caps_malloc(LOG_HISTORY_SIZE, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#endif
  if (s_hist) {
    s_hist_total = 0;
  } else {
    ESP_LOGW("log_stream", "History ring unavailable; /api/log/history will be empty");
  }

  /* Hook into esp_log — keep the original so UART output continues. */
  s_orig_vprintf = esp_log_set_vprintf(log_vprintf_hook);

  return ESP_OK;
}

#ifdef CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT
/* A browser lets any site open a WebSocket to any address, so the handshake
 * is where another site is turned away; afterwards the stream is just sent. */
static esp_err_t ws_log_allowed(httpd_req_t *req) {
  return web_request_trusted(req) ? ESP_OK : ESP_FAIL;
}
#endif

esp_err_t log_stream_register(httpd_handle_t server) {
  s_server = server;

  httpd_uri_t ws_uri = {
      .uri = "/ws/logs",
      .method = HTTP_GET,
      .handler = ws_log_handler,
      .is_websocket = true,
#ifdef CONFIG_HTTPD_WS_PRE_HANDSHAKE_CB_SUPPORT
      .ws_pre_handshake_cb = ws_log_allowed,
#endif
#ifdef CONFIG_HTTPD_WS_POST_HANDSHAKE_CB_SUPPORT
      .ws_post_handshake_cb = ws_log_connected,
#endif
  };
  esp_err_t err = httpd_register_uri_handler(server, &ws_uri);
  if (err != ESP_OK) {
    ESP_LOGE("log_stream", "Failed to register /ws/logs: %s",
             esp_err_to_name(err));
    return err;
  }

  httpd_uri_t hist_uri = {.uri = "/api/log/history",
                           .method = HTTP_GET,
                           .handler = log_history_handler};
  httpd_register_uri_handler(server, &hist_uri);

  task_create_spiram(broadcast_task, "log_ws", BROADCAST_TASK_STACK, NULL, 3,
                     NULL, NULL);
  ESP_LOGI("log_stream", "Log streaming on /ws/logs");
  return ESP_OK;
}
