// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* Host tests for the offset filter in main/network/ptp_clock.c: SYNCs held
 * up by the network, a master whose clock steps, and when a lock may carry
 * over from one session to the next.  The file is included whole so the
 * tests can feed update_offset() without sockets. */

#include "ptp_clock.c"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#define MASTER_A      0x5c3e1b15cc4d0008ULL
#define MASTER_B      0x0011223344556677ULL
#define TRUE_OFFSET   146894076359526LL /* ns, as seen from an iPhone */
#define MS            1000000LL
#define SYNC_INTERVAL 125 /* ms, 8 Hz */

static int failures;

#define CHECK(cond, ...)                            \
  do {                                              \
    if (!(cond)) {                                  \
      failures++;                                   \
      printf("  FAIL %s:%d: ", __FILE__, __LINE__); \
      printf(__VA_ARGS__);                          \
      printf("\n");                                 \
    }                                               \
  } while (0)

/* ---------- mocks ---------- */

uint32_t mock_now_ms = 1000;
static _Thread_local unsigned critical_depth;
static void (*log_hook)(void);

void mock_enter_critical(portMUX_TYPE *mux) {
  if (pthread_mutex_lock(mux) != 0) {
    abort();
  }
  critical_depth++;
}

void mock_exit_critical(portMUX_TYPE *mux) {
  critical_depth--;
  if (pthread_mutex_unlock(mux) != 0) {
    abort();
  }
}

void mock_log(const char *tag, const char *format, ...) {
  if (critical_depth != 0) {
    fputs("FAIL: logging while the clock-state mux is held\n", stderr);
    abort();
  }
  if (log_hook) {
    void (*hook)(void) = log_hook;
    log_hook = NULL;
    hook();
  }
  if (getenv("PTP_TEST_VERBOSE") == NULL) {
    return;
  }
  va_list args;
  va_start(args, format);
  printf("    [%s] ", tag);
  vprintf(format, args);
  printf("\n");
  va_end(args);
}

BaseType_t task_create_spiram(TaskFunction_t fn, const char *name,
                              uint32_t depth, void *param, int prio,
                              TaskHandle_t *handle, spiram_task_mem_t *mem) {
  (void)fn, (void)name, (void)depth, (void)param, (void)prio, (void)handle;
  (void)mem;
  return 0;
}

void task_free_spiram(spiram_task_mem_t *mem) {
  (void)mem;
}

/* ---------- helpers ---------- */

static void reset(void) {
  ptp_clock_clear();
  ptp.outlier_count = 0;
  mock_now_ms += 60000;
}

/* One SYNC whose trip took delay_ms longer than the fastest possible. */
static void sync_from(uint64_t master, int64_t offset_ns, int delay_ms) {
  mock_now_ms += SYNC_INTERVAL;
  ptp_update_log_t log = {0};
  portENTER_CRITICAL(&ptp_state_mux);
  update_offset(offset_ns - delay_ms * MS, master, mock_now_ms, &log);
  portEXIT_CRITICAL(&ptp_state_mux);
  log_offset_update(&log);
}

/* Typical WiFi: a few ms of queuing on every SYNC, never less than zero. */
static int jitter_ms(int i) {
  static const int pattern[] = {3, 11, 1, 7, 18, 0, 5, 26, 2, 9};
  return pattern[i % 10];
}

static void settle(uint64_t master, int64_t offset_ns, int count) {
  for (int i = 0; i < count; i++) {
    sync_from(master, offset_ns, jitter_ms(i));
  }
}

/* Build complete PTPv2 packets so source/sequence matching is exercised. */
static void make_packet(uint8_t *packet, uint8_t type, uint64_t master,
                        uint16_t port, uint16_t seq, uint64_t timestamp_ns) {
  memset(packet, 0, PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE);
  packet[0] = type;
  packet[1] = 2;
  packet[3] = PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE;
  if (type == PTP_MSG_SYNC) {
    packet[6] = 2; // twoStepFlag
  }
  for (int i = 0; i < 8; i++) {
    packet[20 + i] = (uint8_t)(master >> (56 - 8 * i));
  }
  packet[28] = (uint8_t)(port >> 8);
  packet[29] = (uint8_t)port;
  packet[30] = (uint8_t)(seq >> 8);
  packet[31] = (uint8_t)seq;
  uint64_t seconds = timestamp_ns / 1000000000ULL;
  uint32_t nanos = (uint32_t)(timestamp_ns % 1000000000ULL);
  for (int i = 0; i < 6; i++) {
    packet[34 + i] = (uint8_t)(seconds >> (40 - 8 * i));
  }
  for (int i = 0; i < 4; i++) {
    packet[40 + i] = (uint8_t)(nanos >> (24 - 8 * i));
  }
}

/* A congested network: every SYNC 70-400 ms late.  On the board, runs of 2 s
 * or more whose least delayed SYNC was 52-206 ms late came several times an
 * hour of playback, and single SYNCs up to ~700 ms late. */
static int congested_ms(int i) {
  static const int pattern[] = {70, 180, 95, 260, 120, 310, 85, 220, 150, 400};
  return pattern[i % 10];
}

static int64_t error_ms(int64_t offset_ns) {
  return (ptp_clock_get_offset_ns() - offset_ns) / MS;
}

/* ---------- tests ---------- */

/* The first sample after a reset is taken as it is.  One held up 178 ms (seen
 * on the board while the phone was streaming its opening buffer) used to make
 * every accurate sample after it an outlier. */
static void test_delayed_first_sample(void) {
  printf("delayed first sample\n");
  reset();
  sync_from(MASTER_A, TRUE_OFFSET, 178);
  settle(MASTER_A, TRUE_OFFSET, 8);
  CHECK(llabs(error_ms(TRUE_OFFSET)) <= 30, "offset %lld ms off",
        (long long)error_ms(TRUE_OFFSET));
  CHECK(ptp_clock_is_locked(), "not locked after 1 s of good samples");
}

/* A burst of delayed SYNCs is ignored, and the lock holds. */
static void test_delay_burst_ignored(void) {
  printf("delay burst\n");
  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  int64_t before = ptp_clock_get_offset_ns();
  for (int i = 0; i < OUTLIER_RUN_RESET - 1; i++) {
    sync_from(MASTER_A, TRUE_OFFSET, 80 + jitter_ms(i));
    CHECK(ptp_clock_is_locked(), "lock lost on delayed sample %d", i);
  }
  CHECK(llabs(ptp_clock_get_offset_ns() - before) < MS,
        "offset moved %lld ns on delayed samples",
        (long long)(ptp_clock_get_offset_ns() - before));
  settle(MASTER_A, TRUE_OFFSET, 8);
  CHECK(llabs(error_ms(TRUE_OFFSET)) <= 30, "offset %lld ms off after burst",
        (long long)error_ms(TRUE_OFFSET));
}

/* An iPhone's clock stops while it sleeps, so its offset falls by the time it
 * slept.  The filter follows within a run of samples, without ever reporting
 * itself unlocked -- a playing stream reads an unlocked clock as offset 0. */
static void test_backward_step_followed(void) {
  printf("backward step\n");
  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  int64_t stepped = TRUE_OFFSET - 4445 * MS;
  for (int i = 0; i < OUTLIER_RUN_RESET + 8; i++) {
    sync_from(MASTER_A, stepped, jitter_ms(i));
    CHECK(ptp_clock_is_locked(), "unlocked on sample %d after the step", i);
  }
  CHECK(llabs(error_ms(stepped)) <= 30, "offset %lld ms off after the step",
        (long long)error_ms(stepped));
}

/* The same step measured through congestion.  The SYNC that ends the run can
 * sit hundreds of ms below the least delayed one the filter steps to, and
 * that used to cost the lock at the very moment it was followed. */
static void test_step_through_congestion(void) {
  printf("step through congestion\n");
  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  int64_t stepped = TRUE_OFFSET - 4445 * MS;
  for (int i = 0; i < OUTLIER_RUN_RESET + 8; i++) {
    sync_from(MASTER_A, stepped, congested_ms(i));
    CHECK(ptp_clock_is_locked(), "unlocked on sample %d after the step", i);
  }
  settle(MASTER_A, stepped, 8);
  CHECK(llabs(error_ms(stepped)) <= 30, "offset %lld ms off after the step",
        (long long)error_ms(stepped));
}

/* Congestion is not the master's clock moving.  Following it dropped the
 * estimate by the least delay of the run, and on the board threw the playout
 * error out by up to tens of ms for 10-20 s. */
static void test_congestion_not_followed(void) {
  printf("congestion\n");
  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  int64_t before = ptp_clock_get_offset_ns();
  for (int i = 0; i < 80; i++) {
    sync_from(MASTER_A, TRUE_OFFSET, congested_ms(i));
    CHECK(ptp_clock_is_locked(), "unlocked on congested sample %d", i);
  }
  CHECK(llabs(ptp_clock_get_offset_ns() - before) < MS,
        "offset moved %lld ms in 10 s of congestion",
        (long long)((ptp_clock_get_offset_ns() - before) / MS));
  settle(MASTER_A, TRUE_OFFSET, 8);
  CHECK(llabs(error_ms(TRUE_OFFSET)) <= 30, "offset %lld ms off after it",
        (long long)error_ms(TRUE_OFFSET));
}

/* A fall no larger than congestion can cause is followed once it has lasted
 * long enough that congestion would have cleared. */
static void test_small_step_followed_later(void) {
  printf("small step\n");
  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  int64_t stepped = TRUE_OFFSET - 300 * MS;
  for (int i = 0; i < OUTLIER_RUN_RESET_SMALL + 8; i++) {
    sync_from(MASTER_A, stepped, jitter_ms(i));
    CHECK(ptp_clock_is_locked(), "unlocked on sample %d after the step", i);
  }
  CHECK(llabs(error_ms(stepped)) <= 30, "offset %lld ms off after the step",
        (long long)error_ms(stepped));
}

/* A forward step is taken at once. */
static void test_forward_step_followed(void) {
  printf("forward step\n");
  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  int64_t stepped = TRUE_OFFSET + 2000 * MS;
  sync_from(MASTER_A, stepped, 0);
  CHECK(llabs(error_ms(stepped)) <= 1, "offset %lld ms off after one sample",
        (long long)error_ms(stepped));
  CHECK(ptp_clock_is_locked(), "unlocked by a forward step");
}

/* A long pause re-seeds smoothing without dropping the lock. The accepted
 * sample ends any pre-pause outlier run, so one later delayed SYNC cannot
 * masquerade as the end of that run and move the resumed stream by 600 ms. */
static void test_resume_breaks_outlier_run(void) {
  printf("resume breaks outlier run\n");
  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  for (int i = 0; i < OUTLIER_RUN_RESET - 1; i++) {
    sync_from(MASTER_A, TRUE_OFFSET, 600);
  }
  ptp_clock_notify_resume(30000);
  sync_from(MASTER_A, TRUE_OFFSET, 0);
  int64_t before = ptp_clock_get_offset_ns();
  sync_from(MASTER_A, TRUE_OFFSET, 700);
  CHECK(llabs(ptp_clock_get_offset_ns() - before) < MS,
        "one delayed sample after resume moved offset by %lld ms",
        (long long)((ptp_clock_get_offset_ns() - before) / MS));
  CHECK(ptp_clock_is_locked(), "resume or delayed sample dropped the lock");
}

/* The unfiltered listener can hear multiple masters before the first anchor.
 * A same-sequence FOLLOW_UP from another source must not fabricate a forward
 * clock step or let that step carry over when its master is selected. */
static void test_followup_source_identity(void) {
  printf("FOLLOW_UP source identity\n");
  reset();
  settle(MASTER_B, TRUE_OFFSET, 40);
  int64_t before = ptp_clock_get_offset_ns();
  uint32_t samples = ptp.sample_count;
  uint8_t sync[PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE];
  uint8_t followup[sizeof(sync)];
  make_packet(sync, PTP_MSG_SYNC, MASTER_A, 1, 123, 0);
  process_ptp_message(sync, sizeof(sync), true);
  mock_now_ms += 100;
  make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_B, 1, 123,
              (uint64_t)get_local_time_ns() + TRUE_OFFSET);
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.sample_count == samples && ptp.sample_clock_id == MASTER_B,
        "mismatched clock changed the accepted sample history");
  CHECK(ptp_clock_get_offset_ns() == before,
        "mismatched clock fabricated an offset step");
  ptp_clock_set_master_clock_id(MASTER_B);
  CHECK(ptp_clock_is_locked() && ptp_clock_get_offset_ns() == before,
        "master selection retained a fabricated offset or lost its good lock");

  /* A second port on the same clock is also a different source. Reject it,
   * and a wrong sequence, without consuming the pending valid SYNC. */
  make_packet(sync, PTP_MSG_SYNC, MASTER_B, 1, UINT16_MAX, 0);
  process_ptp_message(sync, sizeof(sync), true);
  uint64_t origin = (uint64_t)get_local_time_ns() + TRUE_OFFSET;
  mock_now_ms += 100;
  make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_B, 2, UINT16_MAX,
              (uint64_t)get_local_time_ns() + TRUE_OFFSET);
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.sample_count == samples && ptp_clock_get_offset_ns() == before,
        "mismatched source port changed the offset");
  make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_B, 1, 0, origin);
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.sample_count == samples, "wrong sequence accepted");
  make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_B, 1, UINT16_MAX, origin);
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.sample_count == samples + 1, "matching FOLLOW_UP rejected");

  /* Sequence wrap is valid; a duplicate FOLLOW_UP is not another sample. */
  make_packet(sync, PTP_MSG_SYNC, MASTER_B, 1, 0, 0);
  process_ptp_message(sync, sizeof(sync), true);
  make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_B, 1, 0,
              (uint64_t)get_local_time_ns() + TRUE_OFFSET);
  process_ptp_message(followup, sizeof(followup), false);
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.sample_count == samples + 2,
        "sequence wrap rejected or duplicate FOLLOW_UP counted");
}

/* A reset or a switch to another master invalidates any pending pair. */
static void test_followup_invalidation(void) {
  printf("FOLLOW_UP invalidation\n");
  reset();
  ptp_clock_set_master_clock_id(MASTER_A);
  settle(MASTER_A, TRUE_OFFSET, 40);
  uint8_t sync[PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE];
  uint8_t followup[sizeof(sync)];
  make_packet(sync, PTP_MSG_SYNC, MASTER_A, 1, 10, 0);
  process_ptp_message(sync, sizeof(sync), true);
  ptp_clock_clear();
  make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_A, 1, 10,
              (uint64_t)get_local_time_ns() + TRUE_OFFSET);
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.sample_count == 0, "clear retained a pending SYNC");

  ptp_clock_set_master_clock_id(MASTER_A);
  settle(MASTER_A, TRUE_OFFSET, 40);
  process_ptp_message(sync, sizeof(sync), true);
  ptp_clock_set_master_clock_id(MASTER_B);
  make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_B, 1, 10,
              (uint64_t)get_local_time_ns() + TRUE_OFFSET);
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.sample_count == 0, "master change retained a pending SYNC");
}

/* Freshness belongs to the SYNC receive time, not a delayed FOLLOW_UP. Test
 * both retention and lock timeout boundaries while the millisecond tick
 * counter wraps between the two packets. */
static void test_followup_does_not_refresh_old_sample(void) {
  printf("FOLLOW_UP sample freshness\n");
  static const uint32_t delays[] = {SESSION_KEEP_MS - 1, SESSION_KEEP_MS,
                                    LOCK_TIMEOUT_MS + 1};
  for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); i++) {
    reset();
    mock_now_ms = UINT32_MAX - 1000 - 40 * SYNC_INTERVAL;
    ptp_clock_set_master_clock_id(MASTER_A);
    settle(MASTER_A, TRUE_OFFSET, 40);
    CHECK(ptp_clock_is_locked(), "failed to lock before freshness test");
    ptp_clock_end_session();
    uint8_t sync[PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE];
    uint8_t followup[sizeof(sync)];
    make_packet(sync, PTP_MSG_SYNC, MASTER_A, 1, 10, 0);
    process_ptp_message(sync, sizeof(sync), true);
    uint64_t origin = (uint64_t)get_local_time_ns() + TRUE_OFFSET;
    mock_now_ms += delays[i];
    make_packet(followup, PTP_MSG_FOLLOW_UP, MASTER_A, 1, 10, origin);
    process_ptp_message(followup, sizeof(followup), false);
    if (delays[i] > LOCK_TIMEOUT_MS) {
      CHECK(!ptp_clock_is_locked(), "late FOLLOW_UP revived an expired lock");
    }
    ptp_clock_set_master_clock_id(MASTER_A);
    CHECK(ptp_clock_is_locked() == (delays[i] < SESSION_KEEP_MS),
          "same-master session with a %u ms old SYNC retained the wrong state",
          (unsigned)delays[i]);
  }
}

/* ESP_LOGI can yield to the PTP task. Once master selection reaches its log,
 * a foreign packet must already be excluded from the lock it decided to keep.
 */
static void foreign_packet_during_master_log(void) {
  uint8_t packet[PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE];
  make_packet(packet, PTP_MSG_SYNC, MASTER_A, 1, 50,
              (uint64_t)get_local_time_ns() + TRUE_OFFSET + 100 * MS);
  packet[6] = 0; // one-step sample
  process_ptp_message(packet, sizeof(packet), true);
}

static void test_master_selection_log_yield(void) {
  printf("master selection log yield\n");
  reset();
  settle(MASTER_B, TRUE_OFFSET, 40);
  int64_t before = ptp_clock_get_offset_ns();
  uint32_t rejected = ptp.rejected_master_count;
  log_hook = foreign_packet_during_master_log;
  ptp_clock_set_master_clock_id(MASTER_B);
  CHECK(log_hook == NULL, "master selection did not reach its log");
  CHECK(ptp.rejected_master_count == rejected + 1,
        "foreign packet was accepted during the master-selection log");
  CHECK(ptp.sample_clock_id == MASTER_B && ptp_clock_is_locked() &&
            ptp_clock_get_offset_ns() == before,
        "master selection retained a mixed clock or fabricated offset");
}

static void *packet_worker(void *unused) {
  (void)unused;
  uint8_t sync[PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE];
  uint8_t followup[sizeof(sync)];
  for (uint16_t i = 0; i < 6000; i++) {
    uint64_t master = i % 2 ? MASTER_A : MASTER_B;
    uint64_t origin = (uint64_t)get_local_time_ns() + TRUE_OFFSET +
                      (master == MASTER_A ? 100 * MS : 0);
    make_packet(sync, PTP_MSG_SYNC, master, 1, i, origin);
    if (i % 3 == 0) {
      sync[6] = 0;
    }
    process_ptp_message(sync, sizeof(sync), true);
    make_packet(followup, PTP_MSG_FOLLOW_UP, master, 1, i, origin);
    process_ptp_message(followup, sizeof(followup), false);
  }
  return NULL;
}

/* Exercise real host mutual exclusion while packets, session transitions and
 * diagnostic/audio getters run concurrently. Mock time stays fixed so this
 * isolates shared clock state from the test clock itself. */
static void test_concurrent_packets_and_sessions(void) {
  printf("concurrent packets and sessions\n");
  reset();
  pthread_t sender;
  int err = pthread_create(&sender, NULL, packet_worker, NULL);
  CHECK(err == 0, "failed to start packet worker: %d", err);
  if (err != 0) {
    return;
  }
  for (unsigned i = 0; i < 6000; i++) {
    if (i % 37 == 0) {
      ptp_clock_clear();
    }
    ptp_clock_set_master_clock_id(i % 2 ? MASTER_A : MASTER_B);
    if (i % 3 == 0) {
      ptp_clock_end_session();
    }
    if (i % 7 == 0) {
      ptp_clock_notify_resume(30000);
    }
    ptp_stats_t stats;
    ptp_clock_get_stats(&stats);
    (void)ptp_clock_get_offset_ns();
    (void)ptp_clock_get_time_ns();
    (void)ptp_clock_is_locked();
    (void)ptp_clock_get_master_clock_id();
    portENTER_CRITICAL(&ptp_state_mux);
    CHECK(ptp.expected_clock_id == 0 || ptp.sample_count == 0 ||
              ptp.sample_clock_id == ptp.expected_clock_id,
          "selected master retained samples from another clock");
    portEXIT_CRITICAL(&ptp_state_mux);
  }
  CHECK(pthread_join(sender, NULL) == 0, "failed to join packet worker");
}

/* The next track from the same phone keeps the lock; anything else starts
 * over. */
static void test_session_handover(void) {
  printf("session handover\n");

  reset();
  ptp_clock_set_master_clock_id(MASTER_A);
  settle(MASTER_A, TRUE_OFFSET, 40);
  ptp_clock_end_session();
  mock_now_ms += 400;
  ptp_clock_set_master_clock_id(MASTER_A);
  CHECK(ptp_clock_is_locked(), "same master, current samples: lock dropped");

  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  ptp_clock_end_session();
  ptp_clock_set_master_clock_id(MASTER_B);
  CHECK(!ptp_clock_is_locked(), "different master: lock kept");

  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  ptp_clock_end_session();
  mock_now_ms += SESSION_KEEP_MS + 100;
  ptp_clock_set_master_clock_id(MASTER_A);
  CHECK(!ptp_clock_is_locked(), "no samples for 2 s: lock kept");

  reset();
  settle(MASTER_A, TRUE_OFFSET, 40);
  ptp_clock_end_session();
  sync_from(MASTER_A, TRUE_OFFSET - 4445 * MS, 0);
  ptp_clock_set_master_clock_id(MASTER_A);
  CHECK(!ptp_clock_is_locked(), "master's clock just moved: lock kept");

  reset();
  settle(MASTER_A, TRUE_OFFSET, 20);
  settle(MASTER_B, TRUE_OFFSET, 20);
  ptp_clock_end_session();
  ptp_clock_set_master_clock_id(MASTER_A);
  CHECK(!ptp_clock_is_locked(), "samples from two masters: lock kept");

  /* Another master on the network keeps sending between the two sessions;
   * the ended session's filter still turns it away. */
  reset();
  ptp_clock_set_master_clock_id(MASTER_A);
  settle(MASTER_A, TRUE_OFFSET, 40);
  ptp_clock_end_session();
  const uint32_t rejected = ptp.rejected_master_count;
  uint8_t followup[PTP_HEADER_SIZE + 10] = {PTP_MSG_FOLLOW_UP};
  for (int i = 0; i < 8; i++) {
    followup[20 + i] = (uint8_t)(MASTER_B >> (56 - 8 * i));
  }
  process_ptp_message(followup, sizeof(followup), false);
  CHECK(ptp.rejected_master_count == rejected + 1,
        "other master's FOLLOW_UP let in between sessions");
  CHECK(ptp.sample_clock_id == MASTER_A,
        "samples marked mixed between sessions");
  mock_now_ms += 400;
  ptp_clock_set_master_clock_id(MASTER_A);
  CHECK(ptp_clock_is_locked(), "other master between sessions: lock dropped");
}

static void test_delay_req_packet(void) {
  const uint8_t id[8] = {0x44, 0xBD, 0x8D, 0xFF, 0xFE, 0xF2, 0x1A, 0x4C};
  uint8_t sync[PTP_HEADER_SIZE] = {0};
  sync[0] = 0x10; // transportSpecific 1, messageType SYNC
  sync[1] = 0x12; // versionPTP copied as-is
  sync[4] = 7;    // domainNumber
  uint8_t pkt[PTP_DELAY_REQ_LEN];
  memset(pkt, 0xAA, sizeof(pkt));
  build_delay_req(pkt, sync, 0x1234, id);
  CHECK(pkt[0] == (0x10 | PTP_MSG_DELAY_REQ), "messageType %02x", pkt[0]);
  CHECK(pkt[1] == 0x12, "versionPTP %02x", pkt[1]);
  CHECK(pkt[2] == 0 && pkt[3] == 44, "messageLength %u",
        (pkt[2] << 8) | pkt[3]);
  CHECK(pkt[4] == 7, "domainNumber %u", pkt[4]);
  CHECK(memcmp(pkt + 20, id, 8) == 0, "clockIdentity not copied");
  CHECK(pkt[30] == 0x12 && pkt[31] == 0x34, "sequenceId");
  CHECK(pkt[32] == 0x01, "controlField %02x", pkt[32]);
  CHECK(pkt[33] == 0x7F, "logMessageInterval %02x", pkt[33]);
  for (int i = 34; i < PTP_DELAY_REQ_LEN; i++) {
    CHECK(pkt[i] == 0, "originTimestamp byte %d not zero", i);
  }
}

static void test_delay_req_lifetime(void) {
  printf("delay exchange lifetime\n");
  reset();
  ptp_clock_set_delay_req_enabled(true);
  ptp_clock_end_session();
  CHECK(ptp.delay_req_enabled, "a stream teardown stopped the delay exchange");
  ptp_clock_clear();
  CHECK(!ptp.delay_req_enabled, "delay exchange left on after disconnect");
}

static void test_delay_req_rate_limit(void) {
  printf("delay request rate limit\n");
  reset();
  ptp_clock_set_delay_req_enabled(true);
  CHECK(delay_req_due(1, 5000), "first SYNC not answered");
  CHECK(!delay_req_due(1, 5999), "same source answered twice in a second");
  CHECK(delay_req_due(2, 5100), "another source held back by the first");
  CHECK(delay_req_due(1, 6000), "source not answered after the interval");
  /* More sources than slots: the longest unused one makes room. */
  CHECK(delay_req_due(3, 6010) && delay_req_due(4, 6020) &&
            delay_req_due(5, 6030),
        "new source not answered");
  CHECK(!delay_req_due(1, 6040), "a recent source was evicted");
  ptp_clock_set_delay_req_enabled(false);
  ptp_clock_set_delay_req_enabled(true);
  CHECK(delay_req_due(1, 6050), "rate limit kept across sessions");
  ptp_clock_set_delay_req_enabled(false);
}

/* A HomePod joining a playing group takes the grandmaster role: the phone the
 * anchor named stops sending SYNCs and no new anchor comes.  A group peer is
 * followed, with no step in the offset, once the anchor's master is silent. */
#define PEER_IP    0x0b01a8c0u              /* 192.168.1.11, network order */
#define STRANGER   0x0c01a8c0u              /* 192.168.1.12 */
#define B_TIMELINE (12345LL * 1000000000LL) /* B's clock vs A's */

static uint16_t packet_seq;

static void sync_packet(uint64_t master, uint32_t ip, int64_t offset_ns,
                        int delay_ms) {
  mock_now_ms += SYNC_INTERVAL;
  uint8_t pkt[PTP_HEADER_SIZE + PTP_TIMESTAMP_SIZE];
  make_packet(pkt, PTP_MSG_SYNC, master, 1, ++packet_seq,
              (uint64_t)(get_local_time_ns() + offset_ns - delay_ms * MS));
  pkt[6] = 0; // one-step
  process_ptp_packet(pkt, sizeof(pkt), true, ip);
}

static void playing_from_a(void) {
  reset();
  uint32_t peers[] = {0x0a01a8c0u, PEER_IP};
  ptp_clock_set_peers(peers, 2);
  ptp_clock_set_master_clock_id(MASTER_A);
  for (int i = 0; i < 40; i++) {
    sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET, jitter_ms(i));
  }
}

static void test_grandmaster_handover(void) {
  printf("grandmaster handover\n");

  playing_from_a();
  CHECK(ptp_clock_is_locked(), "never locked to A");
  /* Both send for a moment: A is still the master. */
  sync_packet(MASTER_B, PEER_IP, TRUE_OFFSET + B_TIMELINE, 0);
  CHECK(ptp_clock_get_master_clock_id() == MASTER_A,
        "followed a peer while the anchor's master was sending");

  /* A falls silent; B carries on. */
  mock_now_ms += HANDOVER_SILENT_MS;
  bool held = true;
  int64_t worst = 0;
  for (int i = 0; i < 80; i++) {
    sync_packet(MASTER_B, PEER_IP, TRUE_OFFSET + B_TIMELINE, jitter_ms(i));
    held = held && ptp_clock_is_locked();
    int64_t err = llabs(error_ms(TRUE_OFFSET));
    if (err > worst) {
      worst = err;
    }
  }
  CHECK(ptp_clock_get_master_clock_id() == MASTER_B, "did not follow B");
  CHECK(held, "lock dropped during the handover");
  CHECK(worst <= 3, "offset moved %lld ms across the handover",
        (long long)worst);
  int64_t rebase = ptp_clock_anchor_rebase_ns(MASTER_B);
  CHECK(llabs(rebase - B_TIMELINE) < 3 * MS,
        "anchor naming B not moved into A's timeline: %lld ns off",
        (long long)(rebase - B_TIMELINE));
  CHECK(ptp_clock_anchor_rebase_ns(MASTER_A) == 0, "rebase for another clock");

  /* The next anchor names B: the lock and the timeline both stay. */
  ptp_clock_set_master_clock_id(MASTER_B);
  CHECK(ptp_clock_is_locked() && ptp_clock_anchor_rebase_ns(MASTER_B) == rebase,
        "anchor naming the followed master dropped its state");
  ptp_clock_end_session();
  mock_now_ms += 400;
  ptp_clock_set_master_clock_id(MASTER_B);
  CHECK(ptp_clock_is_locked() && ptp_clock_anchor_rebase_ns(MASTER_B) == rebase,
        "next track from the group dropped the handover");

  /* A new master already on the anchor's timeline needs no rebase. */
  playing_from_a();
  mock_now_ms += HANDOVER_SILENT_MS;
  for (int i = 0; i < 20; i++) {
    sync_packet(MASTER_B, PEER_IP, TRUE_OFFSET, jitter_ms(i));
  }
  CHECK(ptp_clock_get_master_clock_id() == MASTER_B && ptp_clock_is_locked() &&
            ptp_clock_anchor_rebase_ns(MASTER_B) == 0 &&
            ptp.sample_clock_id == MASTER_B &&
            llabs(error_ms(TRUE_OFFSET)) <= 3,
        "same-timeline handover: master/lock/rebase/samples wrong");

  /* A clock outside the group is never followed. */
  playing_from_a();
  mock_now_ms += HANDOVER_SILENT_MS;
  for (int i = 0; i < 60; i++) {
    sync_packet(MASTER_B, STRANGER, TRUE_OFFSET + B_TIMELINE, 0);
  }
  CHECK(ptp_clock_get_master_clock_id() == MASTER_A && !ptp_clock_is_locked(),
        "followed a clock that is not a group peer");

  /* Nor without a peer list. */
  playing_from_a();
  ptp_clock_set_peers(NULL, 0);
  mock_now_ms += HANDOVER_SILENT_MS;
  for (int i = 0; i < 20; i++) {
    sync_packet(MASTER_B, PEER_IP, TRUE_OFFSET + B_TIMELINE, 0);
  }
  CHECK(ptp_clock_get_master_clock_id() == MASTER_A,
        "followed a peer with no SETPEERS");

  /* An anchor in B's own timeline arriving mid-measurement starts over. */
  playing_from_a();
  mock_now_ms += HANDOVER_SILENT_MS;
  for (int i = 0; i < 3; i++) {
    sync_packet(MASTER_B, PEER_IP, TRUE_OFFSET + B_TIMELINE, 0);
  }
  ptp_clock_set_master_clock_id(MASTER_B);
  CHECK(!ptp_clock_is_locked() && ptp_clock_anchor_rebase_ns(MASTER_B) == 0,
        "anchor in B's timeline kept a half-measured handover");
  for (int i = 0; i < 20; i++) {
    sync_packet(MASTER_B, PEER_IP, TRUE_OFFSET + B_TIMELINE, jitter_ms(i));
  }
  CHECK(ptp_clock_is_locked() &&
            llabs(error_ms(TRUE_OFFSET + B_TIMELINE)) <= 30,
        "did not lock to B directly after starting over");

  /* The connection's end forgets the group. */
  ptp_clock_clear();
  CHECK(ptp.peer_count == 0, "peers kept past ptp_clock_clear()");
}

/* Seen on a SqueezeAmp: 0.44 s after SETPEERS (a HomePod joining), the
 * SYNCs under the anchor's clock identity jumped 1847 s forward -- the new
 * master's own clock -- and no new anchor came.
 * The offset must carry on in the anchor's timeline, and the next anchor (in
 * the new one) be moved into it. */
static void test_timeline_jump(void) {
  printf("same master's timeline jump\n");
  const int64_t jump = 1847202LL * MS;

  playing_from_a();
  bool held = true;
  int64_t worst = 0;
  for (int i = 0; i < 40; i++) {
    sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET + jump, jitter_ms(i));
    held = held && ptp_clock_is_locked();
    int64_t err = llabs(error_ms(TRUE_OFFSET));
    if (err > worst) {
      worst = err;
    }
  }
  CHECK(held, "lock dropped across the jump");
  CHECK(worst <= 3, "offset moved %lld ms with the master's timeline",
        (long long)worst);
  int64_t rebase = ptp_clock_anchor_rebase_ns(MASTER_A);
  CHECK(llabs(rebase - jump) < 3 * MS, "anchor not moved: %lld ns off",
        (long long)(rebase - jump));

  /* The next anchor names the same clock: lock and rebase stay. */
  ptp_clock_end_session();
  mock_now_ms += 400;
  ptp_clock_set_master_clock_id(MASTER_A);
  CHECK(ptp_clock_is_locked() && ptp_clock_anchor_rebase_ns(MASTER_A) == rebase,
        "next anchor dropped the rebase");

  /* One stray sample far out is not a jump. */
  playing_from_a();
  sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET + jump, 0);
  for (int i = 0; i < 20; i++) {
    sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET, jitter_ms(i));
  }
  CHECK(ptp_clock_anchor_rebase_ns(MASTER_A) == 0 &&
            llabs(error_ms(TRUE_OFFSET)) <= 3 && ptp_clock_is_locked(),
        "a single stray sample rebased the clock");

  /* Old and new timelines interleaved during the change: the old samples
   * feed the filter, the new ones are measured, and the measurement holds. */
  playing_from_a();
  held = true;
  worst = 0;
  for (int i = 0; i < 40; i++) {
    int64_t timeline = (i < 12 && i % 2) ? 0 : jump;
    sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET + timeline, jitter_ms(i));
    held = held && ptp_clock_is_locked();
    int64_t err = llabs(error_ms(TRUE_OFFSET));
    if (err > worst) {
      worst = err;
    }
  }
  CHECK(held && worst <= 3 &&
            llabs(ptp_clock_anchor_rebase_ns(MASTER_A) - jump) < 3 * MS,
        "interleaved timelines: held=%d worst=%lld ms rebase off %lld ns", held,
        (long long)worst,
        (long long)(ptp_clock_anchor_rebase_ns(MASTER_A) - jump));

  /* A few SYNCs held up 60-200 ms while the HomePod joins (the board threw
   * out two whole measurements over one or two of these). */
  playing_from_a();
  static const int late[] = {2, 180, 5, 0, 9, 120, 3, 1};
  for (int i = 0; i < 8; i++) {
    sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET + jump, late[i]);
  }
  CHECK(llabs(ptp_clock_anchor_rebase_ns(MASTER_A) - jump) < 3 * MS,
        "two late SYNCs dropped the first measurement");

  /* A jump that never settles is not held forever: the lock runs out as if
   * the master had gone quiet, and the clock then follows the old way. */
  playing_from_a();
  bool dropped = false;
  uint32_t start = mock_now_ms;
  for (int i = 0; i < 60 && !dropped; i++) {
    sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET + jump, (i % 8) * 100);
    dropped = !ptp_clock_is_locked();
  }
  CHECK(ptp_clock_anchor_rebase_ns(MASTER_A) == 0,
        "rebased on samples that never agreed");
  CHECK(dropped && mock_now_ms - start <= LOCK_TIMEOUT_MS + 2 * SYNC_INTERVAL,
        "unsettled jump held the lock for %u ms",
        (unsigned)(mock_now_ms - start));

  /* Nor are delays under a second: those still go to the filter. */
  playing_from_a();
  for (int i = 0; i < 20; i++) {
    sync_packet(MASTER_A, 0x0a01a8c0u, TRUE_OFFSET, congested_ms(i));
  }
  CHECK(ptp_clock_anchor_rebase_ns(MASTER_A) == 0,
        "congestion taken for a timeline jump");
}

int main(void) {
  test_delay_req_packet();
  test_delay_req_lifetime();
  test_delay_req_rate_limit();
  test_delayed_first_sample();
  test_delay_burst_ignored();
  test_backward_step_followed();
  test_step_through_congestion();
  test_congestion_not_followed();
  test_small_step_followed_later();
  test_forward_step_followed();
  test_resume_breaks_outlier_run();
  test_followup_source_identity();
  test_followup_invalidation();
  test_followup_does_not_refresh_old_sample();
  test_master_selection_log_yield();
  test_concurrent_packets_and_sessions();
  test_session_handover();
  test_grandmaster_handover();
  test_timeline_jump();
  if (failures) {
    printf("%d check(s) failed\n", failures);
    return 1;
  }
  printf("all passed\n");
  return 0;
}
