// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* Host tests for audio_declick.c: edges are smoothed, everything else is
 * bit-exact. */

#include "audio_declick.c"

#include <stdio.h>
#include <stdlib.h>

#define CH    2
#define BLOCK 352
#define RATE  44100.0

static int failures;
#define CHECK(cond, ...)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      failures++;                                                              \
      printf("  FAIL %s:%d: ", __FILE__, __LINE__);                            \
      printf(__VA_ARGS__);                                                     \
      printf("\n");                                                            \
    }                                                                          \
  } while (0)

static double s_phase;
static void sine(int16_t *pcm, size_t frames, double hz, double amp) {
  for (size_t k = 0; k < frames; k++) {
    const int16_t v = (int16_t)lround(amp * sin(s_phase));
    pcm[k * CH] = v;
    pcm[k * CH + 1] = (int16_t)-v;
    s_phase += 2.0 * M_PI * hz / RATE;
  }
}

/* Largest frame-to-frame step across a sequence of blocks. */
static int32_t max_step(const int16_t *pcm, size_t frames, int16_t *prev) {
  int32_t worst = 0;
  for (size_t k = 0; k < frames; k++) {
    for (int c = 0; c < CH; c++) {
      int32_t d = (int32_t)pcm[k * CH + c] - prev[c];
      if (d < 0) {
        d = -d;
      }
      if (d > worst) {
        worst = d;
      }
      prev[c] = pcm[k * CH + c];
    }
  }
  return worst;
}

static void test_passthrough_after_fade_in(void) {
  printf("passthrough after fade-in\n");
  audio_declick_t d;
  audio_declick_reset(&d);
  s_phase = 0.3;
  int16_t in[BLOCK * CH], out[BLOCK * CH];
  for (int b = 0; b < 40; b++) {
    sine(in, BLOCK, 997.0, 28000.0);
    memcpy(out, in, sizeof(in));
    audio_declick_process(&d, out, BLOCK, CH, true);
    if (b >= 1) {
      CHECK(memcmp(in, out, sizeof(in)) == 0, "block %d altered", b);
    }
  }
}

static void test_start_mid_block(void) {
  printf("start mid-block, full-scale sine\n");
  audio_declick_t d;
  audio_declick_reset(&d);
  int16_t out[BLOCK * CH];
  int16_t prev[CH] = {0, 0};
  /* Two silent blocks, then the stream starts 100 frames into a block at the
   * peak of a full-scale sine. */
  for (int b = 0; b < 2; b++) {
    memset(out, 0, sizeof(out));
    audio_declick_process(&d, out, BLOCK, CH, false);
    CHECK(max_step(out, BLOCK, prev) == 0, "silence not silent");
  }
  memset(out, 0, sizeof(out));
  s_phase = M_PI / 2.0;
  sine(&out[100 * CH], BLOCK - 100, 1000.0, 32000.0);
  int16_t raw_prev[CH] = {0, 0};
  int16_t raw[BLOCK * CH];
  memcpy(raw, out, sizeof(out));
  const int32_t raw_step = max_step(raw, BLOCK, raw_prev);
  audio_declick_process(&d, out, BLOCK, CH, true);
  const int32_t step = max_step(out, BLOCK, prev);
  /* A 1 kHz full-scale sine moves at most ~4560 per frame by itself. */
  printf("  edge step without: %d, with: %d\n", raw_step, step);
  CHECK(raw_step >= 30000, "test signal has no edge (%d)", raw_step);
  CHECK(step <= 4600, "start edge not smoothed (%d)", step);
  CHECK(abs(out[100 * CH]) < 50, "first frame not faded (%d)", out[100 * CH]);
  CHECK(out[99 * CH] == 0, "silence before the start altered");
}

static void test_stop_decays(void) {
  printf("stop on a loud frame decays smoothly\n");
  audio_declick_t d;
  audio_declick_reset(&d);
  int16_t out[BLOCK * CH];
  int16_t prev[CH] = {0, 0};
  for (int b = 0; b < 3; b++) {
    for (size_t k = 0; k < BLOCK; k++) {
      out[k * CH] = 20000;
      out[k * CH + 1] = -20000;
    }
    audio_declick_process(&d, out, BLOCK, CH, true);
    (void)max_step(out, BLOCK, prev);
  }
  CHECK(prev[0] == 20000, "steady level altered (%d)", prev[0]);
  memset(out, 0, sizeof(out));
  audio_declick_process(&d, out, BLOCK, CH, false);
  const int32_t step = max_step(out, BLOCK, prev);
  printf("  stop step without: 20000, with: %d\n", step);
  CHECK(step <= 130, "stop edge not smoothed (%d)", step);
  CHECK(out[(AUDIO_DECLICK_FRAMES - 1) * CH] == 0 ||
            abs(out[(AUDIO_DECLICK_FRAMES - 1) * CH]) < 5,
        "tail too long");
  for (size_t k = AUDIO_DECLICK_FRAMES; k < BLOCK; k++) {
    CHECK(out[k * CH] == 0 && out[k * CH + 1] == 0, "not silent after tail");
  }
  for (size_t k = 1; k < AUDIO_DECLICK_FRAMES; k++) {
    CHECK(out[k * CH] <= out[(k - 1) * CH], "tail not monotonic at %zu", k);
  }
  /* The next silent block stays silent. */
  memset(out, 0, sizeof(out));
  audio_declick_process(&d, out, BLOCK, CH, false);
  CHECK(max_step(out, BLOCK, prev) == 0, "silence after tail not silent");
}

static void test_stop_partway(void) {
  printf("stop partway through a block keeps the audio before it\n");
  audio_declick_t d;
  audio_declick_reset(&d);
  int16_t out[BLOCK * CH];
  s_phase = 0.0;
  for (int b = 0; b < 3; b++) {
    sine(out, BLOCK, 440.0, 25000.0);
    audio_declick_process(&d, out, BLOCK, CH, true);
  }
  int16_t raw[BLOCK * CH];
  sine(raw, 200, 440.0, 25000.0);
  memset(&raw[200 * CH], 0, (BLOCK - 200) * CH * sizeof(int16_t));
  memcpy(out, raw, sizeof(out));
  audio_declick_process(&d, out, BLOCK, CH, false);
  CHECK(memcmp(out, raw, 200 * CH * sizeof(int16_t)) == 0,
        "audio before the stop altered");
  int16_t prev[CH] = {out[199 * CH], out[199 * CH + 1]};
  const int32_t step = max_step(&out[200 * CH], BLOCK - 200, prev);
  printf("  partway stop step: %d (from %d)\n", step, raw[199 * CH]);
  CHECK(step <= 400, "partway stop not smoothed (%d)", step);
}

static void test_edges_across_small_blocks(void) {
  printf("fades span block boundaries\n");
  audio_declick_t d;
  audio_declick_reset(&d);
  int16_t prev[CH] = {0, 0};
  int16_t out[64 * CH];
  int32_t worst = 0;
  s_phase = 1.0;
  for (int b = 0; b < 30; b++) {
    const bool audible = b >= 3 && b < 15;
    if (audible) {
      sine(out, 64, 200.0, 30000.0);
    } else {
      memset(out, 0, sizeof(out));
    }
    audio_declick_process(&d, out, 64, CH, audible);
    const int32_t s = max_step(out, 64, prev);
    if (s > worst) {
      worst = s;
    }
  }
  /* A 200 Hz sine at 30000 moves ~855 per frame by itself. */
  printf("  worst step: %d\n", worst);
  CHECK(worst <= 900, "edge leaked across blocks (%d)", worst);
  CHECK(prev[0] == 0 && prev[1] == 0, "did not end silent");
}

static void test_restart_inside_tail(void) {
  printf("restart inside the tail stays bounded\n");
  audio_declick_t d;
  audio_declick_reset(&d);
  int16_t out[BLOCK * CH];
  for (int b = 0; b < 3; b++) {
    for (size_t k = 0; k < BLOCK; k++) {
      out[k * CH] = 32767;
      out[k * CH + 1] = -32768;
    }
    audio_declick_process(&d, out, BLOCK, CH, true);
  }
  int16_t prev[CH] = {32767, -32768};
  memset(out, 0, 50 * CH * sizeof(int16_t));
  for (size_t k = 50; k < BLOCK; k++) {
    out[k * CH] = 32767;
    out[k * CH + 1] = -32768;
  }
  /* Same block reported silent for 50 frames would be a different call; here
   * the stream stops for one short block and comes straight back. */
  int16_t gap[16 * CH];
  memset(gap, 0, sizeof(gap));
  audio_declick_process(&d, gap, 16, CH, false);
  int32_t s1 = max_step(gap, 16, prev);
  audio_declick_process(&d, out, BLOCK, CH, true);
  int32_t s2 = max_step(out, BLOCK, prev);
  printf("  steps: %d, %d\n", s1, s2);
  CHECK(s1 <= 600 && s2 <= 600, "restart inside the tail clicked");
}

int main(void) {
  test_passthrough_after_fade_in();
  test_start_mid_block();
  test_stop_decays();
  test_stop_partway();
  test_edges_across_small_blocks();
  test_restart_inside_tail();
  if (failures) {
    printf("%d failure(s)\n", failures);
    return 1;
  }
  printf("all de-click tests passed\n");
  return 0;
}
