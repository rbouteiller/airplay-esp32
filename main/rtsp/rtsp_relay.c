// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// MediaRemote relay, see rtsp_relay.h.

#include "rtsp_relay.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "plist.h"
#include "rtsp_events.h"

static const char *TAG = "mrp_relay";

// The type UUID of a remote-control session, as an AirPort Express sends it.
#define RELAY_CLIENT_TYPE_UUID "1910A70F-DBC0-4242-AF95-115DB30604E1"
#define RELAY_MAX_STREAMS      8
#define RELAY_PLIST_ROOM       96 // bplist around the relayed data
#define RELAY_LOG_TYPES        12
#define RELAY_CREATE_MAX       384 // the remoteConrolSessionCreate plist
#define RELAY_OPEN_TRIES       5   // refusals before the stream is used anyway
#define RELAY_OPEN_RETRY_US    1000000
#define RELAY_HELD_MAX         16384 // messages held for one stream, bytes

// MediaRemote message types that act at once (pyatv's ProtocolMessage.proto)
#define MRP_SEND_COMMAND 1
#define MRP_SET_VOLUME   51

typedef struct {
  rtsp_conn_t *conn; // the controller; NULL if the entry is free
  uint32_t controller_stream;
  uint32_t source_stream;
  bool opened;         // the source has the session
  uint8_t refusals;    // of the session request
  int64_t next_try_us; // no session request before this
  uint8_t *held;       // messages waiting for the session, allocated
  size_t held_len;
} relay_entry_t;

// The map, the stream counter and every write to a controller's event socket
// (its descriptor and nonce) are guarded by s_lock.
static relay_entry_t s_map[RELAY_MAX_STREAMS];
static uint32_t s_next_stream = 1;
static SemaphoreHandle_t s_lock;

void rtsp_relay_init(void) {
  if (s_lock == NULL) {
    s_lock = xSemaphoreCreateMutex();
  }
}

static void lock(void) {
  xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void) {
  xSemaphoreGive(s_lock);
}

// The MediaRemote message types in a run of length-prefixed protobufs (field
// 1 of each ProtocolMessage), for the log: "15,38,16".
static bool read_varint(const uint8_t *p, size_t len, size_t *pos,
                        uint64_t *out) {
  uint64_t v = 0;
  for (int shift = 0; shift < 64 && *pos < len; shift += 7) {
    uint8_t b = p[(*pos)++];
    v |= (uint64_t)(b & 0x7F) << shift;
    if ((b & 0x80) == 0) {
      *out = v;
      return true;
    }
  }
  return false;
}

static void describe_types(const uint8_t *data, size_t len, char *out,
                           size_t cap) {
  size_t pos = 0;
  size_t used = 0;
  int count = 0;
  out[0] = '\0';
  while (pos < len) {
    uint64_t msg_len = 0;
    if (!read_varint(data, len, &pos, &msg_len) || msg_len > len - pos) {
      snprintf(out + used, cap - used, "%sbad framing", count ? "," : "");
      return;
    }
    const uint8_t *m = data + pos;
    pos += (size_t)msg_len;
    uint64_t type = 0;
    size_t p = 0;
    uint64_t key = 0;
    // The type is field 1, a varint, and comes first.
    if (read_varint(m, (size_t)msg_len, &p, &key) && key == 0x08) {
      read_varint(m, (size_t)msg_len, &p, &type);
    }
    if (count == RELAY_LOG_TYPES) {
      snprintf(out + used, cap - used, ",...");
      return;
    }
    int n = snprintf(out + used, cap - used, "%s%llu", count ? "," : "",
                     (unsigned long long)type);
    if (n < 0 || (size_t)n >= cap - used) {
      return;
    }
    used += (size_t)n;
    count++;
  }
}

static void random_uuid(char *out, size_t len) {
  uint8_t b[16];
  esp_fill_random(b, sizeof(b));
  b[6] = (b[6] & 0x0F) | 0x40;
  b[8] = (b[8] & 0x3F) | 0x80;
  snprintf(out, len,
           "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-"
           "%02X%02X%02X%02X%02X%02X",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10],
           b[11], b[12], b[13], b[14], b[15]);
}

// {params: {data}} around data, allocated; free() it.
static uint8_t *wrap_data(const uint8_t *data, size_t len, size_t *out_len) {
  size_t cap = len + RELAY_PLIST_ROOM;
  uint8_t *plist = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!plist) {
    return NULL;
  }
  *out_len = bplist_build_command_data(plist, cap, data, len);
  if (*out_len == 0) {
    free(plist);
    return NULL;
  }
  return plist;
}

static bool extract_data(const uint8_t *body, size_t body_len,
                         const uint8_t **data, size_t *len) {
  return body && body_len >= 8 && memcmp(body, "bplist00", 8) == 0 &&
         bplist_find_nested_data_ref(body, body_len, "params", "data", data,
                                     len) &&
         *len > 0;
}

// Caller holds s_lock. NULL once the stream was forgotten.
static relay_entry_t *find_entry(const rtsp_conn_t *conn,
                                 uint32_t source_stream) {
  for (int i = 0; i < RELAY_MAX_STREAMS; i++) {
    if (s_map[i].conn == conn && s_map[i].source_stream == source_stream) {
      return &s_map[i];
    }
  }
  return NULL;
}

// Caller holds s_lock.
static void free_entry(relay_entry_t *e) {
  free(e->held);
  memset(e, 0, sizeof(*e));
}

static void send_to_source(uint32_t controller_stream, uint32_t source_stream,
                           const uint8_t *data, size_t len) {
  char types[64];
  describe_types(data, len, types, sizeof(types));
  size_t plist_len = 0;
  uint8_t *plist = wrap_data(data, len, &plist_len);
  bool ok = plist && rtsp_events_post_stream(plist, plist_len, source_stream);
  free(plist);
  // One line per message: debug only, a volume drag sends dozens.
  if (ok) {
    ESP_LOGD(TAG,
             "Controller stream %u -> source stream %u: %zu bytes, types %s",
             (unsigned)controller_stream, (unsigned)source_stream, len, types);
  } else {
    ESP_LOGW(TAG,
             "Controller stream %u -> source stream %u: %zu bytes, types "
             "%s, not accepted",
             (unsigned)controller_stream, (unsigned)source_stream, len, types);
  }
}

// Ask the source for the stream's session, unless it has it or it is too soon
// to ask again, and send what was held for it. true: the stream can be used.
// Called from the controller's task only, so its messages stay in order.
static bool open_session(rtsp_conn_t *conn, uint32_t source_stream) {
  int64_t now = esp_timer_get_time();
  lock();
  relay_entry_t *e = find_entry(conn, source_stream);
  bool opened = e && e->opened;
  bool due = e && !e->opened && now >= e->next_try_us;
  uint32_t controller_stream = e ? e->controller_stream : 0;
  unlock();
  if (!due || !rtsp_events_can_post()) {
    return opened; // without a source, wait for one: that is no refusal
  }

  char client_uuid[40];
  random_uuid(client_uuid, sizeof(client_uuid));
  // About 215 bytes with two 36-character UUIDs.
  uint8_t create[RELAY_CREATE_MAX];
  size_t create_len =
      bplist_build_session_create(create, sizeof(create), source_stream,
                                  RELAY_CLIENT_TYPE_UUID, client_uuid);
  if (create_len == 0) {
    ESP_LOGE(TAG, "Session request does not fit %u bytes",
             (unsigned)sizeof(create));
    return false;
  }
  bool ok = rtsp_events_post_stream(create, create_len, 0);
  bool refused = !ok && rtsp_events_can_post(); // or the channel was lost

  uint8_t *held = NULL;
  size_t held_len = 0;
  lock();
  e = find_entry(conn, source_stream); // the source may have gone meanwhile
  if (e) {
    e->refusals += refused ? 1 : 0;
    e->next_try_us = esp_timer_get_time() + RELAY_OPEN_RETRY_US;
    if (ok || e->refusals >= RELAY_OPEN_TRIES) {
      opened = e->opened = true;
      held = e->held;
      held_len = e->held_len;
      e->held = NULL;
      e->held_len = 0;
    }
  }
  unlock();

  if (ok) {
    ESP_LOGI(TAG, "Session for controller stream %u opened as stream %u",
             (unsigned)controller_stream, (unsigned)source_stream);
  } else {
    ESP_LOGW(TAG, "Session for controller stream %u (stream %u) %s%s",
             (unsigned)controller_stream, (unsigned)source_stream,
             refused ? "refused" : "not opened, event channel lost",
             opened ? ", not asking again" : "");
  }
  if (held) {
    send_to_source(controller_stream, source_stream, held, held_len);
    free(held);
  }
  return opened;
}

// Keep the messages for when the session opens. Not the ones that act at
// once: a play/pause must not go off when a source turns up minutes later.
static void hold(rtsp_conn_t *conn, uint32_t source_stream, const uint8_t *data,
                 size_t len) {
  size_t pos = 0;
  size_t dropped = 0;
  lock();
  relay_entry_t *e = find_entry(conn, source_stream);
  while (e && pos < len) {
    size_t start = pos;
    uint64_t msg_len = 0;
    if (!read_varint(data, len, &pos, &msg_len) || msg_len > len - pos) {
      dropped++;
      break;
    }
    const uint8_t *m = data + pos;
    pos += (size_t)msg_len;
    size_t p = 0;
    uint64_t key = 0;
    uint64_t type = 0;
    if (read_varint(m, (size_t)msg_len, &p, &key) && key == 0x08) {
      read_varint(m, (size_t)msg_len, &p, &type);
    }
    size_t size = pos - start;
    uint8_t *grown = NULL;
    if (type != MRP_SEND_COMMAND && type != MRP_SET_VOLUME &&
        size <= RELAY_HELD_MAX - e->held_len) {
      grown = heap_caps_realloc(e->held, e->held_len + size,
                                MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (!grown) {
      dropped++;
      continue;
    }
    memcpy(grown + e->held_len, data + start, size);
    e->held = grown;
    e->held_len += size;
  }
  unlock();
  if (dropped > 0) {
    ESP_LOGW(TAG, "Stream %u has no session yet: %zu message(s) dropped",
             (unsigned)source_stream, dropped);
  }
}

void rtsp_relay_from_controller(rtsp_conn_t *conn, uint32_t controller_stream,
                                const uint8_t *body, size_t body_len) {
  const uint8_t *data = NULL;
  size_t len = 0;
  if (!extract_data(body, body_len, &data, &len)) {
    return; // an empty keepalive POST
  }

  uint32_t source_stream = 0;
  bool opened = false;
  lock();
  for (int i = 0; i < RELAY_MAX_STREAMS && source_stream == 0; i++) {
    if (s_map[i].conn == conn &&
        s_map[i].controller_stream == controller_stream) {
      source_stream = s_map[i].source_stream;
      opened = s_map[i].opened;
    }
  }
  if (source_stream == 0) {
    // A free entry, or else this controller's oldest: it sets up a new stream
    // without closing the one it gave up on.
    relay_entry_t *e = NULL;
    for (int i = 0; i < RELAY_MAX_STREAMS; i++) {
      if (s_map[i].conn == NULL) {
        e = &s_map[i];
        break;
      }
      if (s_map[i].conn == conn &&
          (e == NULL || s_map[i].source_stream < e->source_stream)) {
        e = &s_map[i];
      }
    }
    if (e) {
      free_entry(e);
      source_stream = s_next_stream++;
      e->conn = conn;
      e->controller_stream = controller_stream;
      e->source_stream = source_stream;
    }
  }
  unlock();
  if (source_stream == 0) {
    ESP_LOGW(TAG, "No room for another controller stream");
    return;
  }

  if (opened || open_session(conn, source_stream)) {
    send_to_source(controller_stream, source_stream, data, len);
  } else {
    hold(conn, source_stream, data, len);
    conn->rc_relay_pending = true;
  }
}

void rtsp_relay_retry(rtsp_conn_t *conn) {
  // Checked first: the lock can be held for a while by a slow write.
  if (!conn->rc_relay_pending || !rtsp_events_can_post()) {
    return;
  }
  uint32_t waiting[RELAY_MAX_STREAMS];
  int count = 0;
  lock();
  for (int i = 0; i < RELAY_MAX_STREAMS; i++) {
    if (s_map[i].conn == conn && !s_map[i].opened) {
      waiting[count++] = s_map[i].source_stream;
    }
  }
  unlock();
  bool pending = false;
  for (int i = 0; i < count; i++) {
    if (!open_session(conn, waiting[i])) {
      pending = true;
    }
  }
  conn->rc_relay_pending = pending;
}

bool rtsp_relay_from_source(uint32_t source_stream, const uint8_t *body,
                            size_t body_len) {
  const uint8_t *data = NULL;
  size_t len = 0;
  if (!extract_data(body, body_len, &data, &len)) {
    return false;
  }
  char types[64];
  describe_types(data, len, types, sizeof(types));
  size_t plist_len = 0;
  uint8_t *plist = wrap_data(data, len, &plist_len);
  if (!plist) {
    ESP_LOGW(TAG, "No memory for %zu bytes from source stream %u", len,
             (unsigned)source_stream);
    return true;
  }

  bool found = false;
  bool sent = false;
  uint32_t controller_stream = 0;
  lock();
  for (int i = 0; i < RELAY_MAX_STREAMS && !found; i++) {
    rtsp_conn_t *c = s_map[i].conn;
    if (c == NULL || s_map[i].source_stream != source_stream) {
      continue;
    }
    found = true;
    controller_stream = s_map[i].controller_stream;
    if (c->rc_event_client >= 0 && c->hap_session &&
        c->hap_session->event_keys_valid) {
      sent = rtsp_events_write_command(
          c->rc_event_client, c->hap_session->event_write_key,
          &c->rc_event_write_nonce, plist, plist_len, controller_stream);
      if (!sent) {
        // Half a block may be out: nothing later would decrypt. Its task
        // sees the socket fail and closes the connection.
        shutdown(c->rc_event_client, SHUT_RDWR);
      }
    }
  }
  unlock();
  free(plist);

  if (found && sent) {
    ESP_LOGD(TAG,
             "Source stream %u -> controller stream %u: %zu bytes, types %s",
             (unsigned)source_stream, (unsigned)controller_stream, len, types);
  } else if (found) {
    ESP_LOGW(TAG,
             "Source stream %u -> controller stream %u: %zu bytes, types %s, "
             "not sent",
             (unsigned)source_stream, (unsigned)controller_stream, len, types);
  } else {
    ESP_LOGD(TAG, "Source stream %u (none of ours): %zu bytes, types %s",
             (unsigned)source_stream, len, types);
  }
  return found;
}

void rtsp_relay_set_event_client(rtsp_conn_t *conn, int sock) {
  lock();
  if (conn->rc_event_client >= 0 && conn->rc_event_client != sock) {
    close(conn->rc_event_client);
  }
  conn->rc_event_client = sock;
  conn->rc_event_write_nonce = 0;
  unlock();
}

void rtsp_relay_forget(rtsp_conn_t *conn) {
  lock();
  for (int i = 0; i < RELAY_MAX_STREAMS; i++) {
    if (s_map[i].conn == conn) {
      free_entry(&s_map[i]);
    }
  }
  unlock();
}

void rtsp_relay_reset(void) {
  lock();
  for (int i = 0; i < RELAY_MAX_STREAMS; i++) {
    free_entry(&s_map[i]);
  }
  s_next_stream = 1;
  unlock();
}
