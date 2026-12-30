// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdbool.h>
#include <stdint.h>

/* How many one-second samples the sparkline can draw. Sixty is a minute, which
 * is longer than anyone stares at it and short enough that a dropout heard a
 * moment ago is still on the line. */
#define UTIL_HISTORY 60

typedef struct {
  int cpu_pm;        /* share of the core that is not idle, per mille */
  int cpu_peak_pm;   /* highest of the last few samples, per mille */
  int cpu_avg_pm;    /* mean of the last few samples, per mille */
  uint32_t ram_free;    /* internal RAM free now, bytes */
  uint32_t ram_largest; /* largest free internal block, bytes */
  uint32_t ram_min;     /* lowest internal RAM free since boot, bytes */
  uint32_t psram_free;
  uint32_t psram_min;
  uint32_t uptime_s;
  int pipe_blocks; /* decoded blocks waiting to play */
  int pipe_capacity;
  /* Samples per block: 1024 for AAC, 352 for the realtime ALAC path.  The
   * capacity above is derived from it, so pipe_blocks/pipe_capacity is only
   * comparable within one spf. */
  int pipe_spf;

  /* Die temperature from the on-chip sensor, degC.  Sampled every few seconds:
   * the sensor is a register read, but the point of it is the trending, not
   * the milliseconds.  NAN until the first read. */
  float temp_c;

  /* The longest stretch inside this second during which the idle task never got
   * to run at all. Work spread thinly over the second leaves this small; one
   * continuous block — a flash write, a long critical section, a preempting
   * busy loop — collapses into a single big number, which is what tells a stall
   * apart from ordinary load. `stall_at_ms` is when that block began, so it can
   * be lined up against the other logs. */
  uint32_t stall_ms;
  uint32_t stall_at_ms;
  uint16_t stalls; /* idle gaps over UTIL_STALL_US in the window */

  /* The same minute as CPU, oldest first, so the page can plot what happened
   * before a dropout and not only what is happening now. */
  int16_t hist[UTIL_HISTORY];       /* CPU, per mille */
  int16_t hist_pipe[UTIL_HISTORY];  /* pool occupancy, per mille of capacity */
  uint16_t hist_ram[UTIL_HISTORY];  /* internal RAM free, kilobytes */
  int8_t hist_temp[UTIL_HISTORY];   /* die temperature, degC.  Held at the
                                     * previous value between sensor reads, so
                                     * the line steps every five seconds. */
  int hist_count;
} util_sample_t;

/* Starts the one-second sampler and registers the idle hook it measures with.
 * Call once, after the audio receiver exists so the first sample can see the
 * playout pool; safe to call twice. */
void util_stats_start(void);

/* Latest sample, plus the sparkline history appended to `hist` when it is not
 * NULL. Returns false before the first sample. */
bool util_stats_get(util_sample_t *out);
int util_stats_history(int16_t *out, int max);

/* Logs a line every UTIL_LOG_PERIOD_S while enabled. On by default: a dropout
 * is only diagnosable if the numbers before it were already being recorded. */
void util_stats_set_log(bool on);
bool util_stats_log_enabled(void);

/* Which way the CPU share is measured. Pass counting (the default) sees every
 * idle pass and reads the same numbers the log has always shown, but it keeps the
 * idle task from ever parking the core. Beats let the core sleep and only notice a
 * whole 10 ms beat in which the idle task did not run at all, which under-reads a
 * busy second. Switch to beats when the device is idle and power matters more than
 * resolution. */
void util_stats_set_beat(bool on);
bool util_stats_beat_enabled(void);
