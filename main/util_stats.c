// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* Runtime load counters: how much of the core is left, how much of each heap is
 * left, how full the playout pool is — once a second, into a ring the log and
 * /api/status both read.
 *
 * Why not FreeRTOS run-time stats: CONFIG_FREERTOS_GENERATE_RUN_TIME_STATS is not
 * set, and switching it on rebuilds the whole tree.
 *
 * Two ways to measure, and the idle task decides which one. Counting idle passes
 * needs a hook that returns false on every pass, which stops
 * esp_vApplicationIdleHook() from ever reaching esp_cpu_wait_for_intr(): the core
 * then spins flat out, ~780k passes a second, paying a hook dispatch for each, and
 * it does so hardest when nothing is playing. The cheaper way is a beat: leave the
 * hook returning true so the core parks in WFI, and have a 10 ms timer ask whether
 * the idle task ran since the last beat. Idle share becomes idle beats over beats;
 * the core sleeps, and the price is that everything is resolved to 10 ms.
 *
 * Reading the hart's cycle counter instead was tried and does not work on this
 * part: `cycle` keeps advancing while the core is in WFI (measured 999-1000
 * permille busy through a parked window), so executed cycles cannot separate sleep
 * from work. Pass counting stays as the fallback for a part or a build where beats
 * stop arriving. Both answer the only question a dropout raises: was the core
 * saturated at that moment or not. */

#include "util_stats.h"

#include <math.h>

#include "driver/temperature_sensor.h"

#include <string.h>

#include "audio/audio_receiver.h"
#include "esp_freertos_hooks.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "sdkconfig.h"

static const char *TAG = "util";

/* Internal RAM only: PSRAM is plentiful and never the reason a dropout happens,
 * while this pool is what lwIP, the I2S DMA and every task stack share. */
#define UTIL_DRAM_CAPS (MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)

#define UTIL_PERIOD_US 1000000
#define UTIL_LOG_PERIOD_S 1
/* peak/avg are taken over this many samples, i.e. the last few seconds: a
 * one-second sample alone hides the spike that caused the glitch. */
#define UTIL_WINDOW_SAMPLES 5

/* One timestamp per this many idle loops. Reading the clock on every loop would
 * cost a couple of per cent of the core on its own. 64 loops of a 240 MHz core
 * are only ~90 us, so the clock (microseconds) cannot resolve a single loop —
 * the per-loop cost is therefore kept in nanoseconds and multiplied back up by
 * the iteration count, which keeps the sub-microsecond part alive. */
#define IDLE_SAMPLE_EVERY 64
/* A gap longer than this is the CPU having been busy, not one loop's cost, so it
 * must not be learned as such. */
#define IDLE_GAP_MAX_US 4000
/* Everything the idle task missed for at least this long counts as a stall: with
 * HZ=100 a tick is 10 ms, so this is two whole ticks without an idle pass —
 * longer than any ordinary scheduling round trip and short enough to catch a
 * single flash write. */
#define IDLE_STALL_US 20000

/* Idle passes cost more than they measure. esp_vApplicationIdleHook() only calls
 * esp_cpu_wait_for_intr() when every registered hook returned true
 * (components/esp_system/freertos_hooks.c), so a hook that must see every pass
 * keeps the core out of WFI: one pass per ~1.3 us, some 780k a second, each paying
 * xPortGetCoreID(), eight hook slots and an indirect call before the counter is
 * even touched. The beat below is the way around it: the hook returns true, the
 * core sleeps, and a timer asks once per beat whether the idle task ran.
 *
 * Ten milliseconds is the resolution that costs nothing: a beat is one tick of the
 * same 100 Hz the scheduler already runs at, so a second is 100 beats and the busy
 * share lands in whole percent. The 20-80 ms blocks the old probe was built to
 * catch still show up, as two to eight consecutive busy beats. */
#define UTIL_BEAT_US 10000
/* A parked core wakes on every interrupt, so an idle second should always see
 * nearly a full set of beats. Fewer than this means the timer is not running and
 * the measurement has to fall back to counting passes. */
#define UTIL_BEAT_MIN_PER_WINDOW 50
/* Two busy beats in a row are 20 ms during which the idle task never ran — the
 * same threshold IDLE_STALL_US uses, so `stalls` keeps its meaning. */
#define UTIL_RUN_MIN_BEATS 2

typedef enum {
  UTIL_MODE_BEAT = 0, /* beat the timer, ask whether idle ran; the core sleeps */
  UTIL_MODE_SPIN,     /* count idle passes; the core never sleeps */
} util_mode_t;

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

static volatile uint32_t s_idle_iters;
static volatile int64_t s_idle_mark_us;
static volatile int64_t s_idle_gap_min_us;
static volatile int64_t s_stall_max_us;    /* worst gap of the window */
static volatile int64_t s_stall_at_us;     /* when that gap began */
static volatile uint16_t s_stall_count;    /* gaps over IDLE_STALL_US */

static int64_t s_window_start_us;
static int64_t s_loop_ns; /* learned cost of one idle loop, spin mode only */

static volatile util_mode_t s_mode = UTIL_MODE_SPIN;
static int s_windows; /* windows sampled since boot */
/* Beat mode: the hook only reports that the idle task ran, and the beat asks. */
static volatile bool s_idle_seen;
static uint16_t s_beats;
static uint16_t s_idle_beats;

/* Beat mode cannot see an idle gap, so it watches for the opposite: consecutive
 * beats in which the idle task never ran. The run is deliberately kept across
 * window edges, otherwise a stall longer than a second would report only its last
 * second. */
static uint16_t s_run_beats;
static uint16_t s_best_beats;
static uint32_t s_run_start_ms;
static uint32_t s_best_at_ms;
static uint16_t s_run_events; /* runs that reached UTIL_RUN_MIN_BEATS */
static esp_timer_handle_t s_beat_timer;

static util_sample_t s_latest;

/* Die temperature.  Its own sensor, enabled once, read on every fifth pass so
 * the arithmetic runs at 0.2 Hz rather than 1 Hz. */
static temperature_sensor_handle_t s_tsens;
static float s_temp_c = 0.0f;
static int s_temp_tick;
static bool s_have_sample;
static int16_t s_hist[UTIL_HISTORY];
static int16_t s_hist_pipe[UTIL_HISTORY];
static uint16_t s_hist_ram[UTIL_HISTORY];
static int8_t s_hist_temp[UTIL_HISTORY];
static int s_hist_head; /* next slot to write */
static int s_hist_count;

static bool s_started;
static bool s_log_on = true;
static esp_timer_handle_t s_timer;

/* Runs from the esp_timer task, like util_sample(), so the two never race. */
static void util_beat_cb(void *arg) {
  (void)arg;
  if (s_mode != UTIL_MODE_BEAT) {
    return;
  }
  if (s_beats < 0xFFFF) {
    s_beats++;
  }
  if (s_idle_seen) {
    /* The idle task ran in this beat: the core had time it could not use. */
    s_idle_seen = false;
    if (s_idle_beats < 0xFFFF) {
      s_idle_beats++;
    }
    s_run_beats = 0;
    return;
  }
  if (s_run_beats == 0) {
    s_run_start_ms = (uint32_t)(esp_timer_get_time() / 1000);
  }
  if (s_run_beats < 0xFFFF) {
    s_run_beats++;
  }
  /* The same 20 ms threshold the gap probe used, so `stalls` keeps its meaning. */
  if (s_run_beats == UTIL_RUN_MIN_BEATS && s_run_events < 0xFFFF) {
    s_run_events++;
  }
  if (s_run_beats > s_best_beats) {
    s_best_beats = s_run_beats;
    s_best_at_ms = s_run_start_ms;
  }
}

/* Runs in the idle task, so it must stay this short. Returning true is what lets
 * the idle task reach esp_cpu_wait_for_intr() and park the core; returning false
 * asks for a call on every pass instead, which is the fallback's measurement. */
static bool util_idle_hook(void) {
  if (s_mode == UTIL_MODE_BEAT) {
    s_idle_seen = true;
    return true;
  }
  const uint32_t n = s_idle_iters + 1;
  s_idle_iters = n;
  if ((n & (IDLE_SAMPLE_EVERY - 1)) != 0) {
    return false;
  }
  const int64_t now = esp_timer_get_time();
  const int64_t gap = now - s_idle_mark_us;
  const bool had_mark = s_idle_mark_us != 0;
  s_idle_mark_us = now;
  /* Before the first sample the mark is zero and the gap is the whole uptime;
   * the ceiling rejects that as well as any busy stretch. */
  if (gap > 0 && gap <= IDLE_GAP_MAX_US &&
      (s_idle_gap_min_us == 0 || gap < s_idle_gap_min_us)) {
    s_idle_gap_min_us = gap;
  }
  /* The same gap, read the other way round: the longest one in the window and
   * where it started. No ceiling here — the point is to catch the big ones. */
  if (had_mark && gap > s_stall_max_us) {
    s_stall_max_us = gap;
    s_stall_at_us = now - gap;
  }
  if (had_mark && gap >= IDLE_STALL_US && s_stall_count < 0xFFFF) {
    s_stall_count++;
  }
  return false;
}

static void util_sample(void) {
  const int64_t now = esp_timer_get_time();
  const util_mode_t mode = s_mode; /* what measured this window */
  const uint16_t beats = s_beats;
  const uint16_t idle_beats = s_idle_beats;
  s_beats = 0;
  s_idle_beats = 0;
  s_windows++;

  portENTER_CRITICAL(&s_mux);
  const uint32_t iters = s_idle_iters;
  s_idle_iters = 0;
  const int64_t gap_min = s_idle_gap_min_us;
  s_idle_gap_min_us = 0;
  const int64_t stall_us = s_stall_max_us;
  const int64_t stall_at_us = s_stall_at_us;
  const uint16_t stall_n = s_stall_count;
  s_stall_max_us = 0;
  s_stall_at_us = 0;
  s_stall_count = 0;
  portEXIT_CRITICAL(&s_mux);

  int64_t window_us = now - s_window_start_us;
  s_window_start_us = now;
  if (window_us < UTIL_PERIOD_US / 2 || window_us > UTIL_PERIOD_US * 4) {
    /* A late or early timer says nothing about load; start the window over
     * rather than divide by a length that did not happen. */
    window_us = UTIL_PERIOD_US;
  }

  if (gap_min > 0) {
    /* Nanoseconds per loop, not gap/64 truncated to whole microseconds: the
     * difference between 1.0 and 1.4 us is a quarter of the core's time. */
    const int64_t loop_ns = gap_min * 1000 / IDLE_SAMPLE_EVERY;
    if (loop_ns > 0) {
      s_loop_ns = s_loop_ns == 0 ? loop_ns : (s_loop_ns * 3 + loop_ns) / 4;
    }
  }

  int cpu_pm = 0;
  bool measured = false;
  if (mode == UTIL_MODE_BEAT) {
    if (beats >= UTIL_BEAT_MIN_PER_WINDOW) {
      measured = true;
      /* Idle beats are whole beats, so the busy share lands in whole percent. */
      cpu_pm = 1000 - (int)idle_beats * 1000 / (int)beats;
      if (cpu_pm < 0) {
        cpu_pm = 0;
      } else if (cpu_pm > 1000) {
        cpu_pm = 1000;
      }
    } else if (s_windows > 1) {
      /* Beats missing means the timer, not the core, is in trouble; the pass
       * counter does not need it. One switch, once, and it is never revisited.
       * The first windows are exempt: the beat timer is started a moment after
       * the window it lands in, so that one always looks short. */
      s_mode = UTIL_MODE_SPIN;
      s_idle_mark_us = 0;
      s_idle_gap_min_us = 0;
      ESP_LOGW(TAG, "only %u beats arrived in a second: counting idle passes",
               (unsigned)beats);
    }
  } else if (s_loop_ns > 0) {
    measured = true;
    int64_t idle_ns = (int64_t)iters * s_loop_ns;
    const int64_t window_ns = window_us * 1000;
    if (idle_ns > window_ns) {
      idle_ns = window_ns;
    }
    cpu_pm = (int)((window_ns - idle_ns) * 1000 / window_ns);
    if (cpu_pm < 0) {
      cpu_pm = 0;
    } else if (cpu_pm > 1000) {
      cpu_pm = 1000;
    }
  }

  /* Beat mode cannot see an idle gap, so the same three numbers come from the
   * busy-beat run instead. The run itself survives the window edge — only its
   * record is per window. */
  uint32_t out_stall_ms = (uint32_t)((stall_us + 999) / 1000);
  uint32_t out_stall_at = (uint32_t)(stall_at_us / 1000);
  uint16_t out_stalls = stall_n;
  if (mode == UTIL_MODE_BEAT) {
    out_stall_ms = (uint32_t)s_best_beats * (UTIL_BEAT_US / 1000);
    out_stall_at = s_best_at_ms;
    out_stalls = s_run_events;
    s_best_beats = 0;
    s_run_events = 0;
  }

  if (s_tsens && (s_temp_tick++ % 5) == 0) {
    float c;
    if (temperature_sensor_get_celsius(s_tsens, &c) == ESP_OK) {
      s_temp_c = c;
    }
  }

  util_sample_t out;
  memset(&out, 0, sizeof(out));
  out.temp_c = s_tsens ? s_temp_c : NAN;
  out.cpu_pm = cpu_pm;
  out.ram_free = (uint32_t)heap_caps_get_free_size(UTIL_DRAM_CAPS);
  out.ram_largest = (uint32_t)heap_caps_get_largest_free_block(UTIL_DRAM_CAPS);
  out.ram_min = (uint32_t)heap_caps_get_minimum_free_size(UTIL_DRAM_CAPS);
  out.psram_free = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
  out.psram_min = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM);
  out.uptime_s = (uint32_t)(now / 1000000);
  out.stall_ms = out_stall_ms;
  out.stall_at_ms = out_stall_at;
  out.stalls = out_stalls;

  audio_diag_t diag;
  if (audio_receiver_get_diag(&diag)) {
    out.pipe_blocks = diag.buffered_blocks;
    out.pipe_capacity = diag.capacity;
    out.pipe_spf = diag.spf;
  }

  /* One slot per second for all three lines, written together so they stay
   * aligned: a pool sample plotted against the wrong second's CPU would be
   * worse than no line at all. Nothing is written before the loop cost is
   * known, because the first window would be recorded as pure work and leave a
   * false spike on the graph for a whole minute. */
  if (measured) {
    const int pipe_pm = out.pipe_capacity > 0
                            ? out.pipe_blocks * 1000 / out.pipe_capacity
                            : 0;
    uint32_t kb = out.ram_free / 1024;
    if (kb > 0xFFFF) {
      kb = 0xFFFF;
    }
    s_hist[s_hist_head] = (int16_t)cpu_pm;
    s_hist_pipe[s_hist_head] = (int16_t)pipe_pm;
    s_hist_ram[s_hist_head] = (uint16_t)kb;
    /* Whole degrees: the sensor resolves a quarter of one and the plot does not
       need more than a degree.  Clamped to the int8 range so a bad reading can
       never wrap into a cold-looking number. */
    {
      float t = s_tsens ? s_temp_c : 0.0f;
      s_hist_temp[s_hist_head] = (int8_t)(t < -40.0f ? -40.0f
                                          : t > 120.0f ? 120.0f
                                                       : (int)lroundf(t));
    }
    s_hist_head = (s_hist_head + 1) % UTIL_HISTORY;
    if (s_hist_count < UTIL_HISTORY) {
      s_hist_count++;
    }
  }

  int peak = cpu_pm;
  int sum = 0;
  int n = 0;
  for (int i = 0; i < UTIL_WINDOW_SAMPLES && i < s_hist_count; i++) {
    const int idx = (s_hist_head - 1 - i + UTIL_HISTORY * 2) % UTIL_HISTORY;
    const int v = s_hist[idx];
    if (v > peak) {
      peak = v;
    }
    sum += v;
    n++;
  }
  out.cpu_peak_pm = peak;
  out.cpu_avg_pm = n > 0 ? sum / n : cpu_pm;

  /* Oldest first, so the page can index it straight into x = i * width / n. */
  out.hist_count = s_hist_count;
  for (int i = 0; i < s_hist_count; i++) {
    const int idx =
        (s_hist_head - s_hist_count + i + UTIL_HISTORY * 2) % UTIL_HISTORY;
    out.hist[i] = s_hist[idx];
    out.hist_pipe[i] = s_hist_pipe[idx];
    out.hist_ram[i] = s_hist_ram[idx];
    out.hist_temp[i] = s_hist_temp[idx];
  }

  s_latest = out;
  s_have_sample = true;

  static unsigned log_skip;
  /* A window with no measurement in it has nothing to report; printing it would
   * only put a zero next to a second that was never counted. */
  if (s_log_on && measured && ++log_skip >= UTIL_LOG_PERIOD_S) {
    log_skip = 0;
    /* One line a second, greppable after the fact: cpu is the share of the core
     * that was not idle in the last second, peak the worst of the last few, and
     * ram the internal pool with its largest block and its low-water mark.
     * beats is idle beats over total beats, so the raw measurement behind cpu is
     * in the record too; loop is the learned cost of one idle pass and is only
     * kept up in the fallback, where the whole estimate hangs off it. */
    ESP_LOGI(TAG,
             "cpu=%d peak=%d beats=%u/%u loop=%ldns ram=%lu/%lu min=%lu psram=%lu "
             "pipe=%d/%d stall=%lums@%lums n=%u mode=%s spf=%d soc=%.1fC",
             (cpu_pm + 5) / 10, (peak + 5) / 10, (unsigned)idle_beats,
             (unsigned)beats, (long)s_loop_ns, (unsigned long)out.ram_free,
             (unsigned long)out.ram_largest, (unsigned long)out.ram_min,
             (unsigned long)out.psram_free, out.pipe_blocks, out.pipe_capacity,
             (unsigned long)out.stall_ms, (unsigned long)out.stall_at_ms,
             (unsigned)out.stalls,
             mode == UTIL_MODE_BEAT ? "beat" : "spin", out.pipe_spf,
             (double)out.temp_c);
  }
}

static void util_timer_cb(void *arg) {
  (void)arg;
  util_sample();
}

void util_stats_start(void) {
  if (s_started) {
    return;
  }
  s_started = true;
  s_window_start_us = esp_timer_get_time();

  if (esp_register_freertos_idle_hook_for_cpu(util_idle_hook, 0) != ESP_OK) {
    ESP_LOGW(TAG, "no idle hook: CPU share will not be measured");
  }

  /* The die temperature is the one datum the firmware otherwise has no way to
   * report, and this board has no margin to spare, so it is worth its few
   * hundred bytes. */
  const temperature_sensor_config_t tsens_cfg =
      TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
  if (temperature_sensor_install(&tsens_cfg, &s_tsens) == ESP_OK &&
      temperature_sensor_enable(s_tsens) == ESP_OK) {
    ESP_LOGI(TAG, "die temperature sensor enabled");
  } else {
    s_tsens = NULL;
    ESP_LOGW(TAG, "no die temperature sensor");
  }

  /* The beat is what makes beat mode possible: without it the sampler still has
   * its one-second timer, and the fallback measures on its own. */
  const esp_timer_create_args_t beat_args = {
      .callback = util_beat_cb,
      .name = "util_beat",
      .skip_unhandled_events = true,
  };
  if (esp_timer_create(&beat_args, &s_beat_timer) != ESP_OK ||
      esp_timer_start_periodic(s_beat_timer, UTIL_BEAT_US) != ESP_OK) {
    s_beat_timer = NULL; /* beat mode becomes unavailable; passes still work */
    ESP_LOGW(TAG, "no beat timer: only pass counting is available");
  }

  const esp_timer_create_args_t args = {
      .callback = util_timer_cb,
      .name = "util",
      .skip_unhandled_events = true,
  };
  if (esp_timer_create(&args, &s_timer) != ESP_OK ||
      esp_timer_start_periodic(s_timer, UTIL_PERIOD_US) != ESP_OK) {
    ESP_LOGW(TAG, "no sampler timer: only /api/status polling will update");
    return;
  }
  ESP_LOGI(TAG, "sampling every %d ms", UTIL_PERIOD_US / 1000);
}

bool util_stats_get(util_sample_t *out) {
  if (!out || !s_have_sample) {
    return false;
  }
  *out = s_latest;
  return true;
}

int util_stats_history(int16_t *out, int max) {
  if (!out || max <= 0) {
    return 0;
  }
  const int n = s_hist_count < max ? s_hist_count : max;
  for (int i = 0; i < n; i++) {
    const int idx = (s_hist_head - n + i + UTIL_HISTORY * 2) % UTIL_HISTORY;
    out[i] = s_hist[idx];
  }
  return n;
}

void util_stats_set_log(bool on) {
  s_log_on = on;
}

/* Beat mode trades resolution for the core's sleep: it can only tell that a beat
 * went by without the idle task running at all, so a busy second reads lower than
 * the pass counter would say. Counting passes reads the same numbers every earlier
 * log line did, at the price of a core that never parks. Both are useful, so the
 * choice is the caller's. */
void util_stats_set_beat(bool on) {
  const util_mode_t want = on ? UTIL_MODE_BEAT : UTIL_MODE_SPIN;
  if (s_mode == want || (on && s_beat_timer == NULL)) {
    return;
  }
  /* Nothing counted under one mode means anything under the other. */
  s_beats = 0;
  s_idle_beats = 0;
  s_run_beats = 0;
  s_idle_seen = false;
  s_idle_mark_us = 0;
  s_idle_gap_min_us = 0;
  s_stall_max_us = 0;
  s_stall_at_us = 0;
  s_stall_count = 0;
  s_idle_iters = 0;
  s_mode = want;
  /* The window that is already half over cannot hold a full set of beats, and a
   * short one would immediately look like a dead timer. Start counting again. */
  s_windows = 0;
  ESP_LOGI(TAG, "measuring %s",
           on ? "beats, so the core sleeps in idle"
              : "idle passes, so the core spins in idle");
}

bool util_stats_beat_enabled(void) {
  return s_mode == UTIL_MODE_BEAT;
}

bool util_stats_log_enabled(void) {
  return s_log_on;
}
