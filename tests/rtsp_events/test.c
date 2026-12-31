// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// The real rtsp_events.c against a sender that answers, or never does. The
// callers of rtsp_events_send_volume() hold a lock the RTSP task waits for, so
// the call itself may touch neither the socket nor its lock.

#include <ctype.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>

#include "mocks.h"
#include "rtsp_events.h"

static int s_failures;
static bool s_no_network; // the caller may not wait for anything
static int s_lock_depth;
static bool s_answers = true;
static bool s_send_fails;
static bool s_no_task;
static void (*s_task)(void *);
static int s_tasks;
static unsigned s_notified;
static jmp_buf s_idle;
static void (*s_at_lock)(void); // happens while the task waits for the socket

static double s_sent[8]; // the levels that went out
static int s_sent_count;

static uint8_t s_reply[128];
static size_t s_reply_len;
static size_t s_reply_pos;

static void fail(const char *what) {
  printf("FAIL: %s\n", what);
  s_failures++;
}
static void expect(const char *what, bool ok) {
  if (!ok) {
    fail(what);
  }
}

size_t test_strlcpy(char *dst, const char *src, size_t size) {
  snprintf(dst, size, "%s", src);
  return strlen(src);
}
char *test_strcasestr(const char *text, const char *find) {
  for (; *text; text++) {
    if (strncasecmp(text, find, strlen(find)) == 0) {
      return (char *)text;
    }
  }
  return NULL;
}
void esp_fill_random(void *buf, size_t len) {
  memset(buf, 7, len);
}
void sodium_memzero(void *p, size_t len) {
  memset(p, 0, len);
}

int xTaskCreate(void (*fn)(void *), const char *name, int stack, void *arg,
                int priority, TaskHandle_t *handle) {
  (void)name;
  (void)stack;
  (void)arg;
  (void)priority;
  if (s_no_task) {
    return 0;
  }
  s_task = fn;
  s_tasks++;
  *handle = &s_tasks;
  return pdPASS;
}
void xTaskNotifyGive(TaskHandle_t task) {
  expect("the notified task is the volume task", task == &s_tasks);
  s_notified++;
}
unsigned ulTaskNotifyTake(int clear, int wait) {
  (void)clear;
  (void)wait;
  if (!s_notified) {
    longjmp(s_idle, 1);
  }
  const unsigned n = s_notified;
  s_notified = 0;
  return n;
}
// Let the volume task run until it has nothing left to do.
static void run_task(void) {
  if (s_task && setjmp(s_idle) == 0) {
    s_task(NULL);
  }
  expect("the idle task holds no socket lock", s_lock_depth == 0);
}

int rtsp_event_client_lock(void) {
  if (s_no_network) {
    fail("the caller waited for the socket lock");
  }
  if (s_at_lock) {
    void (*hook)(void) = s_at_lock;
    s_at_lock = NULL;
    hook();
  }
  expect("the socket lock is taken once", s_lock_depth++ == 0);
  return 3;
}
void rtsp_event_client_unlock(void) {
  s_lock_depth--;
}
bool rtsp_event_client_connected(void) {
  return true;
}

ssize_t test_send(int sock, const void *data, size_t len, int flags) {
  (void)sock;
  (void)data;
  (void)flags;
  if (s_no_network) {
    fail("the caller sent on the socket");
  }
  expect("sending holds the socket lock", s_lock_depth == 1);
  return s_send_fails ? -1 : (ssize_t)len;
}
ssize_t test_recv(int sock, void *data, size_t len, int flags) {
  (void)sock;
  (void)flags;
  if (s_no_network) {
    fail("the caller waited for the answer");
  }
  if (!s_answers || s_reply_pos + len > s_reply_len) {
    return -1; // SO_RCVTIMEO
  }
  memcpy(data, s_reply + s_reply_pos, len);
  s_reply_pos += len;
  return (ssize_t)len;
}

// Every request gets a 200
int crypto_aead_chacha20poly1305_ietf_encrypt(
    unsigned char *c, unsigned long long *clen, const unsigned char *m,
    unsigned long long mlen, const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec, const unsigned char *npub,
    const unsigned char *k) {
  (void)ad;
  (void)adlen;
  (void)nsec;
  (void)npub;
  (void)k;
  memcpy(c, m, mlen);
  memset(c + mlen, 0, 16);
  *clen = mlen + 16;
  static const char ok[] = "RTSP/1.0 200 OK\r\n\r\n";
  s_reply[0] = sizeof(ok) - 1;
  s_reply[1] = 0;
  memcpy(s_reply + 2, ok, sizeof(ok) - 1);
  s_reply_len = 2 + sizeof(ok) - 1 + 16;
  s_reply_pos = 0;
  return 0;
}
int crypto_aead_chacha20poly1305_ietf_decrypt(
    unsigned char *m, unsigned long long *mlen, unsigned char *nsec,
    const unsigned char *c, unsigned long long clen, const unsigned char *ad,
    unsigned long long adlen, const unsigned char *npub,
    const unsigned char *k) {
  (void)nsec;
  (void)ad;
  (void)adlen;
  (void)npub;
  (void)k;
  *mlen = clen - 16;
  memcpy(m, c, clen - 16);
  return 0;
}

size_t bplist_build_group_archive(uint8_t *out, size_t capacity,
                                  const char *group_uuid) {
  return (size_t)snprintf((char *)out, capacity, "%s", group_uuid);
}
size_t bplist_build_media_remote_command(uint8_t *out, size_t capacity,
                                         unsigned int command,
                                         const char *command_id,
                                         const uint8_t *archive,
                                         size_t archive_len) {
  (void)archive;
  (void)archive_len;
  return (size_t)snprintf((char *)out, capacity, "%u %s", command, command_id);
}
size_t bplist_build_volume_command(uint8_t *out, size_t capacity,
                                   double volume) {
  if (s_sent_count < 8) {
    s_sent[s_sent_count] = volume;
  }
  s_sent_count++;
  return (size_t)snprintf((char *)out, capacity, "%f", volume);
}

static void tell(double unit_volume) {
  s_no_network = true;
  rtsp_events_send_volume(unit_volume);
  s_no_network = false;
}
static void cancel(void) {
  s_no_network = true;
  rtsp_events_cancel_volume();
  s_no_network = false;
}
static void session(void) {
  static const hap_session_t keys = {.event_keys_valid = true};
  rtsp_events_setup(&keys, "group");
  rtsp_events_on_client();
  s_answers = true;
  s_send_fails = false;
  s_sent_count = 0;
}
static void expect_sent(const char *what, int count, double last) {
  run_task();
  if (s_sent_count != count || (count && s_sent[count - 1] != last)) {
    printf("FAIL: %s: %d sent, expected %d\n", what, s_sent_count, count);
    s_failures++;
  }
}

static void newer_level(void) {
  tell(0.75);
}
static void new_session(void) {
  rtsp_events_cancel_volume(); // as rtsp_events_setup() does under the lock
}

int main(void) {
  tell(0.5);
  expect("no session, no task", s_tasks == 0);

  session();
  s_no_task = true;
  tell(0.5);
  s_no_task = false;
  expect_sent("no memory for the task", 0, 0);

  tell(0.5);
  expect_sent("a level", 1, 0.5);
  expect("the channel survives an answer", rtsp_events_ready());
  tell(7.0);
  expect_sent("a level over the top", 2, 1.0);

  session();
  tell(0.1);
  tell(0.2);
  tell(0.3);
  expect_sent("only the newest of three", 1, 0.3);
  expect_sent("and only once", 1, 0.3);

  session();
  tell(0.4);
  cancel();
  expect_sent("a withdrawn level", 0, 0);
  tell(0.4);
  session();
  expect_sent("the last session's level", 0, 0);

  // The task has woken up but the socket is busy with another command
  tell(0.25);
  s_at_lock = newer_level;
  expect_sent("replaced while waiting for the socket", 1, 0.75);
  session();
  tell(0.25);
  s_at_lock = new_session;
  expect_sent("withdrawn while waiting for the socket", 0, 0);

  session();
  s_answers = false;
  tell(0.5);
  tell(0.6);
  expect_sent("a sender that never answers", 1, 0.6);
  expect("gives the channel up", !rtsp_events_ready());
  tell(0.7);
  expect_sent("and is told nothing more", 1, 0.6);
  session();
  s_send_fails = true;
  tell(0.5);
  expect_sent("a send that times out", 1, 0.5);
  expect("gives the channel up too", !rtsp_events_ready());
  session();
  tell(0.8);
  expect_sent("the next session works again", 1, 0.8);

  expect("a command still waits for its answer",
         rtsp_events_send_command(RTSP_EVENTS_CMD_NEXT));
  s_answers = false;
  expect("and reports a missing one",
         !rtsp_events_send_command(RTSP_EVENTS_CMD_NEXT));

  session();
  tell(0.5);
  rtsp_events_clear();
  expect_sent("the event port has closed", 0, 0);
  expect("one task for all of it", s_tasks == 1);

  if (s_failures) {
    return 1;
  }
  printf("PASS\n");
  return 0;
}
