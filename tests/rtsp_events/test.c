// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* The event channel (main/rtsp/rtsp_events.c) with this file as the sender. */

#include <assert.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include "mocks.h"
#include "plist.h"
#include "rtsp_events.h"

static int s_board = -1;  // the board's end of the event connection
static int s_sender = -1; // ours
static bool s_locked;
static hap_session_t s_session;
static uint64_t s_answer_nonce;  // of the next block we send
static uint64_t s_request_nonce; // of the next block the board sends

// --- What rtsp_events.c calls ----------------------------------------------

int rtsp_event_client_lock(void) {
  assert(!s_locked);
  s_locked = true;
  return s_board;
}

void rtsp_event_client_unlock(void) {
  assert(s_locked);
  s_locked = false;
}

bool rtsp_event_client_connected(void) {
  return s_board >= 0;
}

static void make_tag(uint8_t tag[16], const uint8_t *key, const uint8_t *nonce,
                     const uint8_t *ad) {
  memcpy(tag, key, 6);
  memcpy(tag + 6, nonce + 4, 8);
  memcpy(tag + 14, ad, 2);
}

int crypto_aead_chacha20poly1305_ietf_encrypt(
    unsigned char *c, unsigned long long *clen, const unsigned char *m,
    unsigned long long mlen, const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec, const unsigned char *npub,
    const unsigned char *k) {
  (void)nsec;
  assert(adlen == 2);
  memmove(c, m, mlen);
  make_tag(c + mlen, k, npub, ad);
  *clen = mlen + 16;
  return 0;
}

int crypto_aead_chacha20poly1305_ietf_decrypt(
    unsigned char *m, unsigned long long *mlen, unsigned char *nsec,
    const unsigned char *c, unsigned long long clen, const unsigned char *ad,
    unsigned long long adlen, const unsigned char *npub,
    const unsigned char *k) {
  (void)nsec;
  assert(adlen == 2 && clen >= 16);
  uint8_t tag[16];
  make_tag(tag, k, npub, ad);
  if (memcmp(tag, c + clen - 16, 16) != 0) {
    return -1;
  }
  memmove(m, c, clen - 16);
  *mlen = clen - 16;
  return 0;
}

// Not used by what is tested here.
size_t bplist_build_group_archive(uint8_t *out, size_t cap, const char *uuid) {
  (void)out, (void)cap, (void)uuid;
  return 0;
}
size_t bplist_build_media_remote_command(uint8_t *out, size_t cap,
                                         unsigned int command, const char *id,
                                         const uint8_t *archive, size_t len) {
  (void)out, (void)cap, (void)command, (void)id, (void)archive, (void)len;
  return 0;
}
size_t bplist_build_volume_command(uint8_t *out, size_t cap, double volume) {
  (void)out, (void)cap, (void)volume;
  return 0;
}

// --- The sender -------------------------------------------------------------

static size_t make_block(uint8_t *out, const char *text, size_t len) {
  uint8_t nonce[12] = {0};
  memcpy(nonce + 4, &s_answer_nonce, 8);
  s_answer_nonce++;
  out[0] = (uint8_t)len;
  out[1] = (uint8_t)(len >> 8);
  unsigned long long clen = 0;
  crypto_aead_chacha20poly1305_ietf_encrypt(
      out + 2, &clen, (const uint8_t *)text, len, out, 2, NULL, nonce,
      s_session.event_read_key);
  return 2 + (size_t)clen;
}

static void send_bytes(const uint8_t *p, size_t len) {
  assert(send(s_sender, p, len, 0) == (ssize_t)len);
}

static void answer(const char *text) {
  uint8_t block[1100];
  send_bytes(block, make_block(block, text, strlen(text)));
}

// Every request so far must have arrived whole and in order.
static int read_requests(void) {
  static uint8_t buf[65536];
  static char text[65536];
  size_t have = 0;
  ssize_t n = 0;
  while ((n = recv(s_sender, buf + have, sizeof(buf) - have, MSG_DONTWAIT)) >
         0) {
    have += (size_t)n;
  }
  size_t text_len = 0;
  for (size_t pos = 0; pos < have;) {
    size_t len = buf[pos] | (size_t)buf[pos + 1] << 8;
    uint8_t nonce[12] = {0};
    memcpy(nonce + 4, &s_request_nonce, 8);
    s_request_nonce++;
    unsigned long long out = 0;
    assert(crypto_aead_chacha20poly1305_ietf_decrypt(
               (uint8_t *)text + text_len, &out, NULL, buf + pos + 2, len + 16,
               buf + pos, 2, nonce, s_session.event_write_key) == 0);
    text_len += (size_t)out;
    pos += 2 + len + 16;
  }
  static const char start[] = "POST /command";
  int count = 0;
  for (size_t i = 0; i + sizeof(start) <= text_len; i++) {
    count += memcmp(text + i, start, sizeof(start) - 1) == 0;
  }
  return count;
}

typedef struct {
  int delay_ms;
  const uint8_t *data;
  size_t len;
} later_t;

static void *send_later(void *arg) {
  const later_t *l = arg;
  usleep((useconds_t)l->delay_ms * 1000);
  send_bytes(l->data, l->len);
  return NULL;
}

static void connect_sender(void) {
  if (s_board >= 0) {
    close(s_board);
    close(s_sender);
  }
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  s_board = sv[0];
  s_sender = sv[1];
  s_answer_nonce = 0;
  s_request_nonce = 0;
  // As the event port task sets it: only the old code relied on it.
  struct timeval tv = {.tv_sec = 1};
  setsockopt(s_board, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  memset(s_session.event_write_key, 0x11, sizeof(s_session.event_write_key));
  memset(s_session.event_read_key, 0x22, sizeof(s_session.event_read_key));
  s_session.event_keys_valid = true;
  rtsp_events_setup(&s_session, "group");
}

#define OK_ANSWER  "RTSP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"
#define BAD_ANSWER "RTSP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
static const uint8_t PLIST[] = "bplist00 stand-in";

static bool post(void) {
  return rtsp_events_post_stream(PLIST, sizeof(PLIST), 1);
}

// --- Tests ------------------------------------------------------------------

// In time: the answer decides. Sent from a thread, as whatever is there
// before the request belongs to an earlier one.
static bool post_answered(const char *text) {
  uint8_t block[1100];
  later_t l = {50, block, make_block(block, text, strlen(text))};
  pthread_t t;
  pthread_create(&t, NULL, send_later, &l);
  bool ok = post();
  pthread_join(t, NULL);
  return ok;
}

static void test_answers(void) {
  connect_sender();
  assert(post_answered(OK_ANSWER));
  assert(!post_answered(BAD_ANSWER)); // refused, but the channel stays
  assert(post_answered("RTSP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello"));
  assert(post_answered(OK_ANSWER));
  assert(read_requests() == 4);
  printf("PASS: answers in time decide the result\n");
}

static void test_late(void) {
  connect_sender();
  int64_t start = esp_timer_get_time();
  assert(post()); // no answer: sent all the same
  int64_t waited = esp_timer_get_time() - start;
  assert(waited > 900000 && waited < 1500000);
  assert(rtsp_events_ready());

  // The answer comes late, and the next request gets its own.
  answer(BAD_ANSWER);
  assert(post_answered(OK_ANSWER));
  assert(read_requests() == 2);

  // Late, with nobody asking anything: the event port task takes it.
  answer(BAD_ANSWER);
  answer(OK_ANSWER);
  rtsp_event_client_lock();
  rtsp_events_on_readable(s_board);
  rtsp_event_client_unlock();
  char b;
  assert(recv(s_board, &b, 1, MSG_DONTWAIT) < 0); // all read
  assert(rtsp_events_ready() && post_answered(OK_ANSWER));
  printf("PASS: a late answer does not end the channel\n");
}

static void test_pieces(void) {
  // Cut in the length, the text and the tag: the first piece within the wait,
  // the rest after it.
  uint8_t block[1100];
  for (int cut = 1; cut < 50; cut += 24) {
    connect_sender();
    size_t len = make_block(block, OK_ANSWER, strlen(OK_ANSWER));
    later_t l = {50, block, (size_t)cut};
    assert((size_t)cut < len);
    pthread_t t;
    pthread_create(&t, NULL, send_later, &l);
    assert(post());
    pthread_join(t, NULL);
    send_bytes(block + cut, len - (size_t)cut);
    assert(post_answered(OK_ANSWER));
    assert(!post_answered(BAD_ANSWER)); // still in step
  }

  // One answer over two blocks, and two answers in one.
  connect_sender();
  uint8_t two[2200];
  size_t len = make_block(two, "RTSP/1.0 200 OK\r\nConte", 22);
  len += make_block(two + len, "nt-Length: 2\r\n\r\nok", 18);
  later_t l = {50, two, len};
  pthread_t t;
  pthread_create(&t, NULL, send_later, &l);
  assert(post());
  pthread_join(t, NULL);
  assert(!post_answered(BAD_ANSWER OK_ANSWER));
  assert(!post_answered(BAD_ANSWER));
  printf("PASS: answers in pieces are put together\n");
}

static void test_broken(void) {
  // Wrong key or out of step, an impossible length, not an answer, a body
  // that would not fit, and a closed connection end the channel at once.
  static const char *const bad[] = {
      "POST /command RTSP/1.0\r\n\r\n",
      "RTSP/1.0 200 OK\r\nContent-Length: 999999\r\n\r\n",
      "RTSP/1.0 200 OK\r\nContent-Length: -1\r\n\r\n",
  };
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    connect_sender();
    assert(!post_answered(bad[i]) && !rtsp_events_can_post());
  }
  connect_sender();
  s_answer_nonce = 5;
  assert(!post_answered(OK_ANSWER) && !rtsp_events_can_post());
  connect_sender();
  send_bytes((const uint8_t *)"\xff\xff", 2);
  assert(!post() && !rtsp_events_can_post());
  // What comes after that is read and thrown away.
  send_bytes(PLIST, sizeof(PLIST));
  rtsp_events_on_readable(s_board);
  char b;
  assert(recv(s_board, &b, 1, MSG_DONTWAIT) < 0);
  // A new session starts clean.
  connect_sender();
  assert(post_answered(OK_ANSWER));
  shutdown(s_sender, SHUT_WR);
  assert(!post() && !rtsp_events_can_post());
  printf("PASS: invalid data ends the channel until the next session\n");
}

int main(void) {
  test_answers();
  test_late();
  test_pieces();
  test_broken();
  return 0;
}
