// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// AirPlay 2 remote control over the event channel, see rtsp_events.h.

#include "rtsp_events.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "sodium.h"

#include "plist.h"
#include "rtsp_handlers.h"

static const char *TAG = "rtsp_events";

#define EVENT_BLOCK_MAX   1024 // plaintext per encrypted block, as on RTSP
#define EVENT_MSG_MAX     2048 // request (header + plist) of our own commands
#define EVENT_RESP_MAX    4096 // response, only the status line is used
#define EVENT_ARCHIVE_MAX 512
#define EVENT_HEADER_ROOM 192     // request line and headers of a POST /command
#define EVENT_ANSWER_US   1000000 // how long a caller waits for the answer

static uint8_t s_write_key[32];
static uint8_t s_read_key[32];
static uint64_t s_write_nonce;
static uint64_t s_read_nonce;
static bool s_keys_valid;
static char s_group_uuid[64];

// What has arrived so far, kept between calls: an answer that comes late, or
// in pieces, is picked up where it was left. Allocated once, in PSRAM.
typedef struct {
  uint8_t block[2 + EVENT_BLOCK_MAX + 16]; // length, ciphertext and tag
  size_t block_have;
  char resp[EVENT_RESP_MAX + EVENT_BLOCK_MAX + 1]; // plaintext, terminated
  size_t resp_have;
} event_rx_t;
static event_rx_t *s_rx;

static void rx_reset(void) {
  if (s_rx) {
    s_rx->block_have = 0;
    s_rx->resp_have = 0;
    s_rx->resp[0] = '\0';
  }
}

// Keys, group UUID and nonces change only under the event socket lock, the
// same lock post_command() holds while it uses them
void rtsp_events_setup(const hap_session_t *session, const char *group_uuid) {
  bool keys_valid = session && session->event_keys_valid;
  rtsp_event_client_lock();
  s_keys_valid = keys_valid;
  if (keys_valid) {
    memcpy(s_write_key, session->event_write_key, sizeof(s_write_key));
    memcpy(s_read_key, session->event_read_key, sizeof(s_read_key));
  }
  strlcpy(s_group_uuid, group_uuid ? group_uuid : "", sizeof(s_group_uuid));
  s_write_nonce = 0;
  s_read_nonce = 0;
  rx_reset();
  rtsp_event_client_unlock();
  ESP_LOGI(TAG, "Event channel: keys %s, group %s",
           keys_valid ? "ok" : "missing",
           group_uuid && group_uuid[0] ? group_uuid : "missing");
}

void rtsp_events_on_client(void) {
  s_write_nonce = 0;
  s_read_nonce = 0;
  rx_reset();
}

void rtsp_events_clear(void) {
  s_keys_valid = false;
  sodium_memzero(s_write_key, sizeof(s_write_key));
  sodium_memzero(s_read_key, sizeof(s_read_key));
  s_group_uuid[0] = '\0';
  rx_reset();
}

bool rtsp_events_ready(void) {
  return s_keys_valid && s_group_uuid[0] != '\0' &&
         rtsp_event_client_connected();
}

static bool send_all(int sock, const uint8_t *data, size_t len) {
  while (len > 0) {
    ssize_t r = send(sock, data, len, 0);
    if (r <= 0) {
      return false;
    }
    data += r;
    len -= (size_t)r;
  }
  return true;
}

static bool write_encrypted(int sock, const uint8_t *key, uint64_t *nonce_ctr,
                            const uint8_t *data, size_t len) {
  uint8_t *block = malloc(EVENT_BLOCK_MAX + 16);
  if (!block) {
    return false;
  }
  bool ok = true;
  while (ok && len > 0) {
    uint16_t n = len > EVENT_BLOCK_MAX ? EVENT_BLOCK_MAX : (uint16_t)len;
    uint8_t aad[2] = {(uint8_t)n, (uint8_t)(n >> 8)};
    uint8_t nonce[12] = {0};
    memcpy(nonce + 4, nonce_ctr, 8);
    unsigned long long ct_len = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(block, &ct_len, data, n, aad,
                                              sizeof(aad), NULL, nonce, key);
    (*nonce_ctr)++;
    ok = send_all(sock, aad, sizeof(aad)) &&
         send_all(sock, block, (size_t)ct_len);
    data += n;
    len -= n;
  }
  free(block);
  return ok;
}

typedef enum {
  RX_WAIT, // nothing complete yet
  RX_ANSWER,
  RX_BROKEN, // closed, or the stream makes no sense any more
} rx_result_t;

// Take one whole answer (header and Content-Length body) off the plaintext.
static rx_result_t take_answer(int *status) {
  const char *end = strstr(s_rx->resp, "\r\n\r\n");
  if (!end) {
    return s_rx->resp_have > EVENT_RESP_MAX ? RX_BROKEN : RX_WAIT;
  }
  size_t header_len = (size_t)(end - s_rx->resp) + 4;
  size_t body_len = 0;
  const char *cl = strcasestr(s_rx->resp, "Content-Length:");
  if (cl && cl < end) {
    body_len = (size_t)strtoul(cl + 15, NULL, 10);
  }
  if (body_len > EVENT_RESP_MAX || header_len + body_len > EVENT_RESP_MAX) {
    return RX_BROKEN;
  }
  if (s_rx->resp_have < header_len + body_len) {
    return RX_WAIT;
  }
  if (strncmp(s_rx->resp, "RTSP/1.", 7) != 0) {
    ESP_LOGW(TAG, "Not a response on the event channel");
    return RX_BROKEN;
  }
  *status = (int)strtol(s_rx->resp + 9, NULL, 10);
  if (*status < 200 || *status >= 300) {
    // What it said, on one line, to see why it refused
    char text[161];
    size_t total = header_len + body_len;
    size_t n = total < sizeof(text) - 1 ? total : sizeof(text) - 1;
    for (size_t i = 0; i < n; i++) {
      char c = s_rx->resp[i];
      text[i] = (c == '\r' || c == '\n') ? '|' : (c < 32 || c > 126) ? '.' : c;
    }
    text[n] = '\0';
    ESP_LOGW(TAG, "Sender answered %d: %s", *status, text);
  }
  s_rx->resp_have -= header_len + body_len;
  memmove(s_rx->resp, s_rx->resp + header_len + body_len,
          s_rx->resp_have + 1); // with the terminator
  return RX_ANSWER;
}

// Decrypt the complete block in s_rx->block, n bytes of text, onto resp.
static bool take_block(size_t n) {
  uint8_t nonce[12] = {0};
  memcpy(nonce + 4, &s_read_nonce, 8);
  unsigned long long pt_len = 0;
  if (s_rx->resp_have > EVENT_RESP_MAX ||
      crypto_aead_chacha20poly1305_ietf_decrypt(
          (uint8_t *)s_rx->resp + s_rx->resp_have, &pt_len, NULL,
          s_rx->block + 2, n + 16, s_rx->block, 2, nonce, s_read_key) != 0) {
    ESP_LOGW(TAG, "Response does not decrypt (wrong event keys?)");
    return false;
  }
  s_read_nonce++;
  s_rx->resp_have += (size_t)pt_len;
  s_rx->resp[s_rx->resp_have] = '\0';
  s_rx->block_have = 0;
  return true;
}

// The next answer, waiting at most wait_us for it. RX_WAIT loses nothing: the
// next call goes on from there.
static rx_result_t next_answer(int sock, int64_t wait_us, int *status) {
  int64_t deadline = esp_timer_get_time() + wait_us;
  while (true) {
    rx_result_t result = take_answer(status);
    if (result != RX_WAIT) {
      return result;
    }
    size_t want = 2;
    if (s_rx->block_have >= 2) {
      size_t n = (size_t)s_rx->block[0] | ((size_t)s_rx->block[1] << 8);
      if (n == 0 || n > EVENT_BLOCK_MAX) {
        ESP_LOGW(TAG, "Invalid block length %u", (unsigned)n);
        return RX_BROKEN;
      }
      want = 2 + n + 16;
      if (s_rx->block_have == want) {
        if (!take_block(n)) {
          return RX_BROKEN;
        }
        continue;
      }
    }
    ssize_t got = recv(sock, s_rx->block + s_rx->block_have,
                       want - s_rx->block_have, MSG_DONTWAIT);
    if (got > 0) {
      s_rx->block_have += (size_t)got;
      continue;
    }
    if (got == 0 ||
        (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
      return RX_BROKEN;
    }
    int64_t left = deadline - esp_timer_get_time();
    if (left <= 0) {
      return RX_WAIT;
    }
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(sock, &readable);
    struct timeval tv = {.tv_sec = (time_t)(left / 1000000),
                         .tv_usec = (suseconds_t)(left % 1000000)};
    (void)select(sock + 1, &readable, NULL, NULL, &tv);
  }
}

static void give_up(const char *why) {
  ESP_LOGW(TAG, "%s, event channel given up", why);
  s_keys_valid = false;
  rx_reset();
}

// Take the answers that came after their callers stopped waiting. false: the
// channel was given up.
static bool drain_answers(int sock) {
  int status = 0;
  rx_result_t result = RX_ANSWER;
  while (result == RX_ANSWER) {
    result = next_answer(sock, 0, &status);
    if (result == RX_ANSWER) {
      ESP_LOGI(TAG, "Late answer: %d", status);
    }
  }
  if (result == RX_BROKEN) {
    give_up("Invalid data");
    return false;
  }
  return true;
}

void rtsp_events_on_readable(int sock) {
  if (s_keys_valid && s_rx) {
    (void)drain_answers(sock);
    return;
  }
  // Nobody will read it any more: unread data holds Wi-Fi buffers.
  uint8_t junk[64];
  while (recv(sock, junk, sizeof(junk), MSG_DONTWAIT) > 0) {
  }
}

// "POST /command" with the plist as its body, X-Apple-StreamID when stream_id
// is not 0. Allocated, sized to the plist; free() it. NULL without memory.
static uint8_t *build_request(const uint8_t *plist, size_t plist_len,
                              uint32_t stream_id, size_t *out_len) {
  uint8_t *msg = heap_caps_malloc(EVENT_HEADER_ROOM + plist_len,
                                  MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!msg) {
    return NULL;
  }
  char stream_header[40] = "";
  if (stream_id != 0) {
    snprintf(stream_header, sizeof(stream_header), "X-Apple-StreamID: %u\r\n",
             (unsigned)stream_id);
  }
  int header_len = snprintf((char *)msg, EVENT_HEADER_ROOM,
                            "POST /command RTSP/1.0\r\n"
                            "Content-Length: %u\r\n"
                            "%s"
                            "Content-Type: application/x-apple-binary-plist\r\n"
                            "\r\n",
                            (unsigned)plist_len, stream_header);
  if (header_len <= 0 || header_len >= EVENT_HEADER_ROOM) {
    free(msg);
    return NULL;
  }
  memcpy(msg + header_len, plist, plist_len);
  *out_len = (size_t)header_len + plist_len;
  return msg;
}

// POST /command with the plist, then the answer, under the socket lock. An
// answer that does not come in time is not a failure: the sender has the
// request, and only answers late when it or the Wi-Fi is busy.
static bool post_command(const uint8_t *plist, size_t plist_len,
                         uint32_t stream_id) {
  size_t msg_len = 0;
  uint8_t *msg = build_request(plist, plist_len, stream_id, &msg_len);
  if (!msg) {
    return false;
  }
  bool ok = false;
  int sock = rtsp_event_client_lock();
  if (!s_rx) {
    s_rx =
        heap_caps_calloc(1, sizeof(*s_rx), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  }
  if (sock >= 0 && s_keys_valid && s_rx && drain_answers(sock)) {
    if (write_encrypted(sock, s_write_key, &s_write_nonce, msg, msg_len)) {
      int status = 0;
      switch (next_answer(sock, EVENT_ANSWER_US, &status)) {
      case RX_ANSWER:
        ok = status >= 200 && status < 300;
        break;
      case RX_WAIT:
        ESP_LOGW(TAG, "No answer within a second, carrying on");
        ok = true;
        break;
      case RX_BROKEN:
        give_up("No valid response");
        break;
      }
    } else {
      // The write nonce has moved on, the sender may hold half a block:
      // the next command would not decrypt
      give_up("Send failed");
    }
  }
  rtsp_event_client_unlock();
  free(msg);
  return ok;
}

static void random_uuid(char *out, size_t len) {
  uint8_t b[16];
  esp_fill_random(b, sizeof(b));
  b[6] = (b[6] & 0x0F) | 0x40; // version 4
  b[8] = (b[8] & 0x3F) | 0x80; // variant
  snprintf(out, len,
           "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-"
           "%02X%02X%02X%02X%02X%02X",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10],
           b[11], b[12], b[13], b[14], b[15]);
}

bool rtsp_events_send_command(unsigned int command) {
  if (!rtsp_events_ready()) {
    return false;
  }
  uint8_t *buf = malloc(EVENT_ARCHIVE_MAX + EVENT_MSG_MAX);
  if (!buf) {
    return false;
  }
  uint8_t *archive = buf;
  uint8_t *plist = buf + EVENT_ARCHIVE_MAX;
  char command_id[40];
  random_uuid(command_id, sizeof(command_id));
  char group_uuid[sizeof(s_group_uuid)];
  rtsp_event_client_lock();
  strlcpy(group_uuid, s_group_uuid, sizeof(group_uuid));
  rtsp_event_client_unlock();
  size_t archive_len =
      bplist_build_group_archive(archive, EVENT_ARCHIVE_MAX, group_uuid);
  size_t plist_len = archive_len ? bplist_build_media_remote_command(
                                       plist, EVENT_MSG_MAX - 256, command,
                                       command_id, archive, archive_len)
                                 : 0;
  bool ok = plist_len > 0 && post_command(plist, plist_len, 0);
  ESP_LOGI(TAG, "Command %u %s", command, ok ? "sent" : "failed");
  free(buf);
  return ok;
}

bool rtsp_events_send_volume(double unit_volume) {
  if (!rtsp_events_ready()) {
    return false;
  }
  if (unit_volume < 0.0) {
    unit_volume = 0.0;
  } else if (unit_volume > 1.0) {
    unit_volume = 1.0;
  }
  uint8_t plist[256];
  size_t plist_len =
      bplist_build_volume_command(plist, sizeof(plist), unit_volume);
  bool ok = plist_len > 0 && post_command(plist, plist_len, 0);
  ESP_LOGI(TAG, "Volume %.2f %s", unit_volume, ok ? "sent" : "failed");
  return ok;
}

bool rtsp_events_can_post(void) {
  return s_keys_valid && rtsp_event_client_connected();
}

bool rtsp_events_post_stream(const uint8_t *plist, size_t plist_len,
                             uint32_t stream_id) {
  if (!rtsp_events_can_post()) {
    return false;
  }
  return post_command(plist, plist_len, stream_id);
}

bool rtsp_events_write_command(int sock, const uint8_t *write_key,
                               uint64_t *write_nonce, const uint8_t *plist,
                               size_t plist_len, uint32_t stream_id) {
  size_t msg_len = 0;
  uint8_t *msg = build_request(plist, plist_len, stream_id, &msg_len);
  if (!msg) {
    return false;
  }
  bool ok = write_encrypted(sock, write_key, write_nonce, msg, msg_len);
  free(msg);
  return ok;
}
