// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* The MediaRemote relay's stream map (main/rtsp/rtsp_relay.c), with the
 * event channel replaced by recorders: what goes to the source (session
 * requests and relayed messages, by stream number) and what goes to a
 * controller's event socket. Controllers' event sockets are socketpairs, so
 * a shutdown after a failed write can be seen from the other end. */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "plist.h"
#include "rtsp_events.h"
#include "rtsp_relay.h"

int mock_mutex_token, mock_locked;
int64_t mock_time_us;

int xSemaphoreTake(SemaphoreHandle_t s, int ticks) {
  (void)s;
  (void)ticks;
  assert(!mock_locked); // the relay never holds its lock across a call back
  mock_locked = 1;
  return 1;
}

int xSemaphoreGive(SemaphoreHandle_t s) {
  (void)s;
  assert(mock_locked);
  mock_locked = 0;
  return 1;
}

// --- The event channel, recorded ------------------------------------------

#define MAX_CALLS 32

typedef struct {
  uint32_t stream_id;
  uint8_t *plist;
  size_t len;
} posted_t;

typedef struct {
  int sock;
  const uint8_t *key;
  uint64_t *nonce;
  uint32_t stream_id;
  uint8_t *plist;
  size_t len;
} written_t;

static posted_t s_posted[MAX_CALLS];
static int s_posted_n;
static written_t s_written[MAX_CALLS];
static int s_written_n;
static bool s_can_post = true;
static bool s_post_ok = true;
static bool s_write_ok = true;

static uint8_t *copy(const uint8_t *p, size_t len) {
  uint8_t *c = malloc(len);
  assert(c);
  memcpy(c, p, len);
  return c;
}

bool rtsp_events_can_post(void) {
  return s_can_post;
}

bool rtsp_events_post_stream(const uint8_t *plist, size_t plist_len,
                             uint32_t stream_id) {
  assert(!mock_locked);
  assert(s_posted_n < MAX_CALLS);
  s_posted[s_posted_n++] =
      (posted_t){stream_id, copy(plist, plist_len), plist_len};
  return s_post_ok;
}

bool rtsp_events_write_command(int sock, const uint8_t *write_key,
                               uint64_t *write_nonce, const uint8_t *plist,
                               size_t plist_len, uint32_t stream_id) {
  assert(mock_locked); // serialised with rtsp_relay_set_event_client
  assert(s_written_n < MAX_CALLS);
  s_written[s_written_n++] = (written_t){
      sock,     write_key, write_nonce, stream_id, copy(plist, plist_len),
      plist_len};
  if (s_write_ok) {
    (*write_nonce)++;
  }
  return s_write_ok;
}

static void clear_calls(void) {
  for (int i = 0; i < s_posted_n; i++) {
    free(s_posted[i].plist);
  }
  for (int i = 0; i < s_written_n; i++) {
    free(s_written[i].plist);
  }
  s_posted_n = 0;
  s_written_n = 0;
}

// --- Controllers ------------------------------------------------------------

typedef struct {
  rtsp_conn_t conn;
  hap_session_t session;
  int peer; // the other end of its event socket
} controller_t;

static void controller_init(controller_t *c, uint8_t key_byte) {
  memset(c, 0, sizeof(*c));
  memset(c->session.event_write_key, key_byte,
         sizeof(c->session.event_write_key));
  c->session.event_keys_valid = true;
  c->conn.hap_session = &c->session;
  c->conn.remote_control_only = true;
  c->conn.rc_event_client = -1;
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  rtsp_relay_set_event_client(&c->conn, sv[0]);
  c->peer = sv[1];
}

static void controller_close(controller_t *c) {
  rtsp_relay_forget(&c->conn);
  rtsp_relay_set_event_client(&c->conn, -1);
  close(c->peer);
}

// --- Messages ---------------------------------------------------------------

// A POST /command body: {params: {data}} around a few framed protobufs.
static size_t command_body(uint8_t *out, size_t cap, uint8_t tag) {
  // Two ProtocolMessages, types 15 (DEVICE_INFO) and 38, each length-framed.
  const uint8_t data[] = {0x04, 0x08, 0x0F, 0x10, tag,
                          0x04, 0x08, 0x26, 0x10, tag};
  size_t len = bplist_build_command_data(out, cap, data, sizeof(data));
  assert(len > 0);
  return len;
}

static void expect_data(const uint8_t *plist, size_t len, uint8_t tag) {
  const uint8_t *data = NULL;
  size_t data_len = 0;
  assert(bplist_find_nested_data_ref(plist, len, "params", "data", &data,
                                     &data_len));
  assert(data_len == 10);
  assert(data[4] == tag && data[9] == tag);
}

static bool is_uuid(const char *s) {
  if (strlen(s) != 36) {
    return false;
  }
  for (int i = 0; i < 36; i++) {
    bool dash = i == 8 || i == 13 || i == 18 || i == 23;
    if (dash ? s[i] != '-' : strchr("0123456789ABCDEF", s[i]) == NULL) {
      return false;
    }
  }
  return s[14] == '4'; // version 4
}

static void expect_create(const posted_t *p, uint32_t stream, char *uuid_out) {
  assert(p->stream_id == 0); // on the session's channel, untagged
  char type[48];
  assert(bplist_find_string(p->plist, p->len, "type", type, sizeof(type)));
  assert(strcmp(type, "remoteConrolSessionCreate") == 0);
  int64_t id = 0;
  assert(bplist_find_int(p->plist, p->len, "streamID", &id));
  assert(id == (int64_t)stream);
  char uuid[48];
  assert(bplist_find_string(p->plist, p->len, "clientTypeUUID", uuid,
                            sizeof(uuid)));
  assert(strcmp(uuid, "1910A70F-DBC0-4242-AF95-115DB30604E1") == 0);
  assert(
      bplist_find_string(p->plist, p->len, "clientUUID", uuid, sizeof(uuid)));
  assert(is_uuid(uuid));
  if (uuid_out) {
    strcpy(uuid_out, uuid);
  }
}

static bool peer_sees_eof(int peer) {
  int flags = fcntl(peer, F_GETFL);
  fcntl(peer, F_SETFL, flags | O_NONBLOCK);
  char b;
  ssize_t n = read(peer, &b, 1);
  fcntl(peer, F_SETFL, flags);
  return n == 0;
}

static bool fd_open(int fd) {
  return fcntl(fd, F_GETFD) != -1 || errno != EBADF;
}

// --- Tests ------------------------------------------------------------------

static void test_sessions_and_routing(void) {
  rtsp_relay_reset();
  controller_t a, b;
  controller_init(&a, 0xA1);
  controller_init(&b, 0xB2);
  uint8_t body[128];
  size_t len;

  // A's first message on its stream 7: a session request, then the message.
  len = command_body(body, sizeof(body), 1);
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  assert(s_posted_n == 2);
  char uuid_a7[48];
  expect_create(&s_posted[0], 1, uuid_a7);
  assert(s_posted[1].stream_id == 1);
  expect_data(s_posted[1].plist, s_posted[1].len, 1);
  clear_calls();

  // The same stream again: no second session request.
  len = command_body(body, sizeof(body), 2);
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  assert(s_posted_n == 1 && s_posted[0].stream_id == 1);
  expect_data(s_posted[0].plist, s_posted[0].len, 2);
  clear_calls();

  // Another stream of A, and B's stream 7: sessions of their own.
  char uuid_a9[48], uuid_b7[48];
  rtsp_relay_from_controller(&a.conn, 9, body, len);
  assert(s_posted_n == 2 && s_posted[1].stream_id == 2);
  expect_create(&s_posted[0], 2, uuid_a9);
  clear_calls();
  rtsp_relay_from_controller(&b.conn, 7, body, len);
  assert(s_posted_n == 2 && s_posted[1].stream_id == 3);
  expect_create(&s_posted[0], 3, uuid_b7);
  clear_calls();
  assert(strcmp(uuid_a7, uuid_a9) != 0 && strcmp(uuid_a9, uuid_b7) != 0);

  // The source answers on each of our streams: each answer goes to the
  // controller that asked, tagged with its own stream number, with its keys.
  len = command_body(body, sizeof(body), 3);
  assert(rtsp_relay_from_source(1, body, len));
  assert(rtsp_relay_from_source(3, body, len));
  assert(rtsp_relay_from_source(2, body, len));
  assert(s_written_n == 3 && s_posted_n == 0);
  const struct {
    controller_t *c;
    uint32_t stream;
  } want[] = {{&a, 7}, {&b, 7}, {&a, 9}};
  for (int i = 0; i < 3; i++) {
    assert(s_written[i].sock == want[i].c->conn.rc_event_client);
    assert(s_written[i].key == want[i].c->session.event_write_key);
    assert(s_written[i].nonce == &want[i].c->conn.rc_event_write_nonce);
    assert(s_written[i].stream_id == want[i].stream);
    expect_data(s_written[i].plist, s_written[i].len, 3);
  }
  assert(a.conn.rc_event_write_nonce == 2 && b.conn.rc_event_write_nonce == 1);
  clear_calls();

  // A stream that is none of ours is left to the caller.
  assert(!rtsp_relay_from_source(4, body, len));
  assert(!rtsp_relay_from_source(0, body, len));
  assert(s_written_n == 0);

  // A goes away: its streams are forgotten, B's still route, and A's next
  // connection gets a new stream number.
  controller_close(&a);
  assert(!rtsp_relay_from_source(1, body, len));
  assert(!rtsp_relay_from_source(2, body, len));
  assert(rtsp_relay_from_source(3, body, len) && s_written_n == 1);
  clear_calls();
  controller_init(&a, 0xA1);
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  assert(s_posted_n == 2);
  expect_create(&s_posted[0], 4, NULL);
  clear_calls();

  // The source goes: everything is forgotten and numbering starts again.
  rtsp_relay_reset();
  assert(!rtsp_relay_from_source(3, body, len));
  assert(!rtsp_relay_from_source(4, body, len));
  rtsp_relay_from_controller(&b.conn, 7, body, len);
  assert(s_posted_n == 2);
  expect_create(&s_posted[0], 1, NULL);
  clear_calls();

  controller_close(&a);
  controller_close(&b);
  printf("PASS: controller streams get sessions of their own, and the "
         "source's answers reach the controller that asked\n");
}

static void test_ignored_bodies(void) {
  rtsp_relay_reset();
  controller_t a;
  controller_init(&a, 0xA1);
  uint8_t body[128];
  size_t len = command_body(body, sizeof(body), 1);

  // Keepalives and anything that is not {params: {data}}: nothing posted,
  // no stream taken.
  rtsp_relay_from_controller(&a.conn, 7, NULL, 0);
  rtsp_relay_from_controller(&a.conn, 7, (const uint8_t *)"bplist00", 8);
  rtsp_relay_from_controller(&a.conn, 7, body, len - 1);
  uint8_t empty[64];
  size_t empty_len = bplist_build_empty_dict(empty, sizeof(empty));
  rtsp_relay_from_controller(&a.conn, 7, empty, empty_len);
  uint8_t no_data[64];
  size_t no_data_len = bplist_build_command_data(no_data, sizeof(no_data),
                                                 (const uint8_t *)"", 0);
  if (no_data_len) {
    rtsp_relay_from_controller(&a.conn, 7, no_data, no_data_len);
  }
  assert(s_posted_n == 0);
  assert(!rtsp_relay_from_source(1, empty, empty_len));

  // The first real message still gets stream 1.
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  assert(s_posted_n == 2);
  expect_create(&s_posted[0], 1, NULL);
  clear_calls();

  // A truncated or empty answer from the source is not relayed.
  assert(!rtsp_relay_from_source(1, body, len - 1));
  assert(!rtsp_relay_from_source(1, empty, empty_len));
  assert(s_written_n == 0);

  controller_close(&a);
  printf("PASS: keepalives and malformed bodies take no stream and are not "
         "relayed\n");
}

static void test_event_socket(void) {
  rtsp_relay_reset();
  controller_t a;
  controller_init(&a, 0xA1);
  uint8_t body[128];
  size_t len = command_body(body, sizeof(body), 1);
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  clear_calls();

  // No event connection yet (or no event keys): the stream is ours, but
  // nothing is written.
  int sock = a.conn.rc_event_client;
  a.conn.rc_event_client = -1;
  assert(rtsp_relay_from_source(1, body, len) && s_written_n == 0);
  a.conn.rc_event_client = sock;
  a.session.event_keys_valid = false;
  assert(rtsp_relay_from_source(1, body, len) && s_written_n == 0);
  a.session.event_keys_valid = true;

  // A new event connection replaces the old one: the old is closed, and
  // the nonce starts again.
  assert(rtsp_relay_from_source(1, body, len) && s_written_n == 1);
  assert(a.conn.rc_event_write_nonce == 1);
  clear_calls();
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  rtsp_relay_set_event_client(&a.conn, sv[0]);
  assert(!fd_open(sock));
  close(a.peer);
  a.peer = sv[1];
  assert(a.conn.rc_event_client == sv[0]);
  assert(a.conn.rc_event_write_nonce == 0);

  // A failed write shuts the socket down: half an encrypted block may be
  // out, and nothing after it would decrypt.
  s_write_ok = false;
  assert(rtsp_relay_from_source(1, body, len) && s_written_n == 1);
  s_write_ok = true;
  assert(peer_sees_eof(a.peer));
  clear_calls();

  controller_close(&a);
  printf("PASS: event connections are replaced and closed, and a failed "
         "write shuts the socket down\n");
}

// The types in the relayed data, one byte each: what was sent, in order.
static void expect_types(const posted_t *p, const char *types) {
  const uint8_t *data = NULL;
  size_t len = 0;
  assert(bplist_find_nested_data_ref(p->plist, p->len, "params", "data", &data,
                                     &len));
  size_t pos = 0;
  for (; *types; types++) {
    assert(pos < len && data[pos + 2] == (uint8_t)*types);
    pos += 1U + data[pos];
  }
  assert(pos == len);
}

static size_t typed_body(uint8_t *out, size_t cap, const char *types) {
  uint8_t data[64];
  size_t n = 0;
  for (; *types; types++) {
    const uint8_t msg[] = {0x04, 0x08, (uint8_t)*types, 0x10, 0x01};
    memcpy(data + n, msg, sizeof(msg));
    n += sizeof(msg);
  }
  return bplist_build_command_data(out, cap, data, n);
}

static void test_retry(void) {
  rtsp_relay_reset();
  controller_t a;
  controller_init(&a, 0xA1);
  uint8_t body[160];

  // Nothing plays yet: nothing is asked or sent, however long it takes, and
  // that does not count as a refusal. A play/pause (1) and a volume (51) are
  // not kept.
  s_can_post = false;
  size_t len = typed_body(body, sizeof(body), "\x0f\x26");
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  len = typed_body(body, sizeof(body), "\x01\x10\x33");
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  for (int i = 0; i < 20; i++) {
    mock_time_us += 1000000;
    rtsp_relay_retry(&a.conn);
  }
  assert(s_posted_n == 0);

  // The event channel is there: the session, then all that was held.
  s_can_post = true;
  rtsp_relay_retry(&a.conn);
  assert(s_posted_n == 2);
  expect_create(&s_posted[0], 1, NULL);
  assert(s_posted[1].stream_id == 1);
  expect_types(&s_posted[1], "\x0f\x26\x10");
  clear_calls();
  mock_time_us += 5000000;
  rtsp_relay_retry(&a.conn);
  assert(s_posted_n == 0);

  // With a session, a play/pause goes straight through.
  len = typed_body(body, sizeof(body), "\x01");
  rtsp_relay_from_controller(&a.conn, 7, body, len);
  assert(s_posted_n == 1);
  expect_types(&s_posted[0], "\x01");
  clear_calls();

  // Refused: asked again a second later, not at once, on the same stream.
  s_post_ok = false;
  len = typed_body(body, sizeof(body), "\x0f");
  rtsp_relay_from_controller(&a.conn, 9, body, len);
  assert(s_posted_n == 1);
  expect_create(&s_posted[0], 2, NULL);
  clear_calls();
  rtsp_relay_retry(&a.conn);
  len = typed_body(body, sizeof(body), "\x26");
  rtsp_relay_from_controller(&a.conn, 9, body, len);
  assert(s_posted_n == 0);
  mock_time_us += 1000000;
  s_post_ok = true;
  // The next message finds the session open: what was held goes first.
  len = typed_body(body, sizeof(body), "\x01");
  rtsp_relay_from_controller(&a.conn, 9, body, len);
  assert(s_posted_n == 3);
  expect_create(&s_posted[0], 2, NULL);
  expect_types(&s_posted[1], "\x0f\x26");
  expect_types(&s_posted[2], "\x01");
  clear_calls();

  // Refused for good: five requests, then the stream is used regardless.
  s_post_ok = false;
  len = typed_body(body, sizeof(body), "\x0f");
  rtsp_relay_from_controller(&a.conn, 11, body, len);
  for (int i = 0; i < 10; i++) {
    mock_time_us += 1000000;
    rtsp_relay_retry(&a.conn);
  }
  assert(s_posted_n == 6);
  for (int i = 0; i < 5; i++) {
    expect_create(&s_posted[i], 3, NULL);
  }
  assert(s_posted[5].stream_id == 3);
  s_post_ok = true;
  clear_calls();

  // Held messages are bounded, and freed with the stream (AddressSanitizer
  // would report them) when the controller or the source goes.
  s_can_post = false;
  len = typed_body(body, sizeof(body), "\x0f\x26\x10\x0f\x26\x10");
  for (int i = 0; i < 1000; i++) {
    rtsp_relay_from_controller(&a.conn, 13, body, len);
  }
  s_can_post = true;
  mock_time_us += 1000000;
  rtsp_relay_retry(&a.conn);
  assert(s_posted_n == 2 && s_posted[1].len <= 16384 + 96);
  clear_calls();
  s_can_post = false;
  rtsp_relay_from_controller(&a.conn, 15, body, len);
  rtsp_relay_forget(&a.conn);
  rtsp_relay_from_controller(&a.conn, 15, body, len);
  rtsp_relay_reset();
  s_can_post = true;
  rtsp_relay_retry(&a.conn);
  assert(s_posted_n == 0);

  controller_close(&a);
  printf("PASS: a session the source does not accept yet is asked for again, "
         "and gets the messages held for it\n");
}

static void test_full_map(void) {
  rtsp_relay_reset();
  controller_t a, b;
  controller_init(&a, 0xA1);
  controller_init(&b, 0xB2);
  uint8_t body[128];
  size_t len = command_body(body, sizeof(body), 1);

  for (uint32_t s = 0; s < 8; s++) {
    rtsp_relay_from_controller(&a.conn, 100 + s, body, len);
    assert(s_posted_n == 2);
    expect_create(&s_posted[0], s + 1, NULL);
    clear_calls();
  }

  // Another controller finds no room, and takes none of A's.
  rtsp_relay_from_controller(&b.conn, 7, body, len);
  assert(s_posted_n == 0);

  // A's ninth stream replaces its oldest; the others still route both ways.
  rtsp_relay_from_controller(&a.conn, 108, body, len);
  assert(s_posted_n == 2);
  expect_create(&s_posted[0], 9, NULL);
  clear_calls();
  assert(!rtsp_relay_from_source(1, body, len));
  assert(rtsp_relay_from_source(2, body, len));
  assert(rtsp_relay_from_source(9, body, len));
  assert(s_written_n == 2 && s_written[0].stream_id == 101 &&
         s_written[1].stream_id == 108);
  clear_calls();
  rtsp_relay_from_controller(&a.conn, 101, body, len);
  assert(s_posted_n == 1 && s_posted[0].stream_id == 2);
  clear_calls();

  // Forgetting A frees the room for B.
  rtsp_relay_forget(&a.conn);
  rtsp_relay_from_controller(&b.conn, 7, body, len);
  assert(s_posted_n == 2);
  expect_create(&s_posted[0], 10, NULL);
  clear_calls();

  controller_close(&a);
  controller_close(&b);
  printf("PASS: 8 streams at once, then a controller's new stream replaces "
         "its oldest\n");
}

int main(void) {
  srand(1);
  rtsp_relay_init();
  test_sessions_and_routing();
  test_ignored_bodies();
  test_event_socket();
  test_retry();
  test_full_map();
  assert(!mock_locked);
  return 0;
}
