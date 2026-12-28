// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "audio_sweep.h"

#include "audio_output.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "playback_events.h"
#include <math.h>
#include <string.h>

#ifdef CONFIG_DAC_TAS58XX
#include "dac_tas58xx.h"
#endif

#ifdef CONFIG_SOFTWARE_EQ
#include "audio_eq.h"
#endif

#ifdef CONFIG_BT_A2DP_ENABLE
#include "a2dp_sink.h"
#endif

#define TAG "audio_sweep"

#define SWEEP_MIN_FREQ_HZ   10.0f
#define SWEEP_MAX_FREQ_HZ   20000.0f
#define SWEEP_MIN_DUR_S     0.5f
#define SWEEP_MAX_DUR_S     10.0f
#define SWEEP_MIN_DBFS      (-40.0f)
#define SWEEP_MAX_DBFS      (-1.0f)
#define SWEEP_MAX_SIL_MS    2000U
#define SWEEP_FADE_IN_MS    20U
#define SWEEP_FADE_OUT_MS   10U
#define SWEEP_CLEANUP_STACK 3072
#define SWEEP_MAX_AMPS      2

static const double kTwoPi = 6.28318530717958647692;

typedef struct {
  bool active;
  bool stopping;
  bool cleanup_pending;
  uint32_t rate_hz;
  int prev_source_rate;
  float f_start_hz;
  float f_end_hz;
  float duration_s;
  float level_dbfs;
  audio_sweep_channel_t channel;
  int8_t target_amp;
  uint32_t pre_silence_ms;
  uint32_t post_silence_ms;

  // Derived sample-domain state (owned by playback_task while active)
  uint32_t pre_frames;
  uint32_t sweep_frames;
  uint32_t post_frames;
  uint32_t total_frames;
  uint32_t fade_in_frames;
  uint32_t fade_out_frames;
  float inv_fade_in;
  float inv_fade_out;
  uint32_t cursor;
  float amp;
  double omega; // instantaneous rad/sample
  double ratio; // per-sample frequency multiplier: (f2/f1)^(1/N)
  double phase; // wrapped to [0, 2*pi) for fast, accurate sinf()
  bool drive_left;
  bool drive_right;

  // Saved per-output mute state for bi-amp / mono-mix isolation (TAS58xx
  // RAM-only)
  bool mutes_saved;
  int muted_amp_count;
  bool prev_mute[SWEEP_MAX_AMPS][2];
} sweep_state_t;

static sweep_state_t s_sweep;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

static float clampf(float v, float lo, float hi) {
  if (v < lo) {
    return lo;
  }
  if (v > hi) {
    return hi;
  }
  return v;
}

void audio_sweep_default_config(audio_sweep_config_t *cfg) {
  if (!cfg) {
    return;
  }
  cfg->f_start_hz = 20.0f;
  cfg->f_end_hz = 20000.0f;
  cfg->duration_s = 3.0f;
  cfg->level_dbfs = -12.0f;
  cfg->channel = AUDIO_SWEEP_CH_BOTH;
  cfg->pre_silence_ms = 400;
  cfg->post_silence_ms = 400;
  cfg->isolate_output = true;
  cfg->amp = -1;
}

static void restore_mutes(bool saved, int amp_count,
                          const bool prev[SWEEP_MAX_AMPS][2]) {
  if (!saved) {
    return;
  }
#ifdef CONFIG_DAC_TAS58XX
  if (amp_count > 0) {
    for (int dev = 0; dev < amp_count && dev < SWEEP_MAX_AMPS; dev++) {
      dac_tas58xx_set_ch_mute(dev, 0, prev[dev][0]);
      dac_tas58xx_set_ch_mute(dev, 1, prev[dev][1]);
    }
    return;
  }
#endif
#ifdef CONFIG_SOFTWARE_EQ
  audio_eq_set_temp_mute(0, false);
  audio_eq_set_temp_mute(1, false);
#else
  (void)amp_count;
  (void)prev;
#endif
}

static bool apply_isolation_mutes(audio_sweep_channel_t ch, int8_t target_amp,
                                  int *out_amp_count,
                                  bool prev[SWEEP_MAX_AMPS][2]) {
  *out_amp_count = 0;
  if (ch == AUDIO_SWEEP_CH_BOTH && target_amp < 0) {
    return false;
  }
#ifdef CONFIG_DAC_TAS58XX
  int dev_count = dac_tas58xx_get_device_count();
  if (dev_count >= 1) {
    if (dev_count > SWEEP_MAX_AMPS) {
      dev_count = SWEEP_MAX_AMPS;
    }
    if (target_amp >= 0 && target_amp < dev_count) {
      for (int dev = 0; dev < dev_count; dev++) {
        prev[dev][0] = dac_tas58xx_get_ch_mute(dev, 0);
        prev[dev][1] = dac_tas58xx_get_ch_mute(dev, 1);
        if (dev != target_amp) {
          dac_tas58xx_set_ch_mute(dev, 0, true);
          dac_tas58xx_set_ch_mute(dev, 1, true);
        } else if (ch != AUDIO_SWEEP_CH_BOTH && !dac_tas58xx_is_pbtl(dev)) {
          dac_tas58xx_set_ch_mute(dev, 0, ch != AUDIO_SWEEP_CH_LEFT);
          dac_tas58xx_set_ch_mute(dev, 1, ch != AUDIO_SWEEP_CH_RIGHT);
        } else {
          dac_tas58xx_set_ch_mute(dev, 0, false);
          dac_tas58xx_set_ch_mute(dev, 1, false);
        }
      }
      *out_amp_count = dev_count;
      return true;
    }
    if (ch == AUDIO_SWEEP_CH_BOTH || dac_tas58xx_is_pbtl(0)) {
      return false;
    }
    for (int dev = 0; dev < dev_count; dev++) {
      prev[dev][0] = dac_tas58xx_get_ch_mute(dev, 0);
      prev[dev][1] = dac_tas58xx_get_ch_mute(dev, 1);
      if (dev == 0) {
        dac_tas58xx_set_ch_mute(dev, 0, ch != AUDIO_SWEEP_CH_LEFT);
        dac_tas58xx_set_ch_mute(dev, 1, ch != AUDIO_SWEEP_CH_RIGHT);
      } else {
        // Mute secondary amplifier(s) during single-channel isolation sweeps.
        dac_tas58xx_set_ch_mute(dev, 0, true);
        dac_tas58xx_set_ch_mute(dev, 1, true);
      }
    }
    *out_amp_count = dev_count;
    return true;
  }
#endif
#ifdef CONFIG_SOFTWARE_EQ
  // Separate volatile mute mask so mono-mix software EQ isolates the target
  // output without touching persisted user mute state or NVS/flash.
  if (ch != AUDIO_SWEEP_CH_BOTH && audio_output_uses_software_eq()) {
    audio_eq_set_temp_mute(0, ch != AUDIO_SWEEP_CH_LEFT);
    audio_eq_set_temp_mute(1, ch != AUDIO_SWEEP_CH_RIGHT);
    return true;
  }
#endif
  (void)prev;
  return false;
}

static void sweep_finish_cleanup(void) {
  bool mutes_saved = false;
  int amp_count = 0;
  bool prev_mute[SWEEP_MAX_AMPS][2] = {{false, false}, {false, false}};
  int prev_source_rate = 0;
  bool was_active = false;

  taskENTER_CRITICAL(&s_mux);
  if (s_sweep.active || s_sweep.stopping || s_sweep.cleanup_pending) {
    was_active = true;
    mutes_saved = s_sweep.mutes_saved;
    amp_count = s_sweep.muted_amp_count;
    memcpy(prev_mute, s_sweep.prev_mute, sizeof(prev_mute));
    prev_source_rate = s_sweep.prev_source_rate;
    s_sweep.mutes_saved = false;
    s_sweep.muted_amp_count = 0;
    s_sweep.prev_source_rate = 0;
    s_sweep.active = false;
    s_sweep.stopping = false;
    s_sweep.cleanup_pending = false;
  }
  taskEXIT_CRITICAL(&s_mux);

  if (!was_active) {
    return;
  }

  audio_output_set_source(NULL);
  if (prev_source_rate > 0) {
    audio_output_set_source_rate(prev_source_rate);
  }
  restore_mutes(mutes_saved, amp_count, prev_mute);
  playback_events_emit(PLAYBACK_SOURCE_SWEEP, PLAYBACK_EVENT_DISCONNECTED,
                       NULL);
  ESP_LOGI(TAG, "Sweep finished");
}

static void sweep_cleanup_task(void *arg) {
  (void)arg;
  sweep_finish_cleanup();
  vTaskDelete(NULL);
}

// Pull callback invoked by audio_output's playback_task. Must not block on I2C.
static size_t audio_sweep_read(int16_t *buffer, size_t samples) {
  if (!s_sweep.active || s_sweep.stopping) {
    return 0;
  }

  const uint32_t total = s_sweep.total_frames;
  uint32_t pos = s_sweep.cursor;
  if (pos >= total) {
    audio_output_set_source(NULL);
    s_sweep.stopping = true;
    if (xTaskCreate(sweep_cleanup_task, "sweep_done", SWEEP_CLEANUP_STACK, NULL,
                    4, NULL) != pdPASS) {
      s_sweep.cleanup_pending = true;
      ESP_LOGW(TAG, "Could not spawn sweep cleanup task; deferring cleanup");
    }
    return 0;
  }

  const uint32_t pre = s_sweep.pre_frames;
  const uint32_t sw_end = pre + s_sweep.sweep_frames;
  const uint32_t sw_len = s_sweep.sweep_frames;
  const uint32_t fin = s_sweep.fade_in_frames;
  const uint32_t fout = s_sweep.fade_out_frames;
  const float inv_fin = s_sweep.inv_fade_in;
  const float inv_fout = s_sweep.inv_fade_out;
  const float amp = s_sweep.amp;
  const double ratio = s_sweep.ratio;
  double omega = s_sweep.omega;
  double phase = s_sweep.phase;
  const bool drive_l = s_sweep.drive_left;
  const bool drive_r = s_sweep.drive_right;

  size_t n = samples;
  if (pos + n > total) {
    n = total - pos;
  }

  for (size_t i = 0; i < n; i++, pos++) {
    int16_t s = 0;
    if (pos >= pre && pos < sw_end) {
      const uint32_t k = pos - pre;
      float env = 1.0f;
      if (k < fin) {
        const float t = (float)k * inv_fin;
        env = t * t * (3.0f - 2.0f * t);
      } else if (k + fout >= sw_len) {
        const float t = (float)(sw_len - 1U - k) * inv_fout;
        env = t * t * (3.0f - 2.0f * t);
      }
      const float v = sinf((float)phase) * amp * env;
      if (v >= 32767.0f) {
        s = 32767;
      } else if (v <= -32768.0f) {
        s = -32768;
      } else {
        s = (int16_t)lrintf(v);
      }
      phase += omega;
      if (phase >= kTwoPi) {
        phase -= kTwoPi;
      }
      omega *= ratio;
    }
    if (drive_l) {
      buffer[i * 2] = s;
    } else {
      buffer[i * 2] = 0;
    }
    if (drive_r) {
      buffer[i * 2 + 1] = s;
    } else {
      buffer[i * 2 + 1] = 0;
    }
  }

  s_sweep.omega = omega;
  s_sweep.phase = phase;
  s_sweep.cursor = pos;
  return n;
}

static void fill_status_locked(audio_sweep_status_t *out) {
  out->active = s_sweep.active && !s_sweep.stopping;
  out->rate_hz = s_sweep.rate_hz;
  out->f_start_hz = s_sweep.f_start_hz;
  out->f_end_hz = s_sweep.f_end_hz;
  out->duration_s = s_sweep.duration_s;
  out->level_dbfs = s_sweep.level_dbfs;
  out->channel = s_sweep.channel;
  out->amp = s_sweep.target_amp;
  out->pre_silence_ms = s_sweep.pre_silence_ms;
  out->post_silence_ms = s_sweep.post_silence_ms;
  out->total_ms = s_sweep.rate_hz > 0
                      ? (uint32_t)(((uint64_t)s_sweep.total_frames * 1000ULL) /
                                   s_sweep.rate_hz)
                      : 0;
  out->elapsed_ms =
      s_sweep.rate_hz > 0
          ? (uint32_t)(((uint64_t)s_sweep.cursor * 1000ULL) / s_sweep.rate_hz)
          : 0;
}

esp_err_t audio_sweep_start(const audio_sweep_config_t *cfg,
                            audio_sweep_status_t *out_status) {
  if (!cfg) {
    return ESP_ERR_INVALID_ARG;
  }

  if (s_sweep.cleanup_pending) {
    sweep_finish_cleanup();
  }

  if (playback_events_any_playing()) {
    return ESP_ERR_INVALID_STATE;
  }

#ifdef CONFIG_BT_A2DP_ENABLE
  // When Bluetooth A2DP is connected it owns the I2S output directly.
  if (bt_a2dp_sink_is_connected()) {
    return ESP_ERR_INVALID_STATE;
  }
#endif

  const uint32_t rate = audio_output_get_sample_rate();
  if (rate == 0) {
    return ESP_ERR_INVALID_STATE;
  }

  const float max_hz = fminf(SWEEP_MAX_FREQ_HZ, (float)rate * 0.49f);
  const float f1 = clampf(cfg->f_start_hz, SWEEP_MIN_FREQ_HZ, max_hz / 1.2f);
  const float f2 = clampf(cfg->f_end_hz, f1 * 1.2f, max_hz);
  const float dur = clampf(cfg->duration_s, SWEEP_MIN_DUR_S, SWEEP_MAX_DUR_S);
  const float level = clampf(cfg->level_dbfs, SWEEP_MIN_DBFS, SWEEP_MAX_DBFS);
  const uint32_t pre_ms = cfg->pre_silence_ms > SWEEP_MAX_SIL_MS
                              ? SWEEP_MAX_SIL_MS
                              : cfg->pre_silence_ms;
  const uint32_t post_ms = cfg->post_silence_ms > SWEEP_MAX_SIL_MS
                               ? SWEEP_MAX_SIL_MS
                               : cfg->post_silence_ms;
  const audio_sweep_channel_t ch = (cfg->channel <= AUDIO_SWEEP_CH_RIGHT)
                                       ? cfg->channel
                                       : AUDIO_SWEEP_CH_BOTH;
  int8_t target_amp = -1;
  if (cfg->amp >= 0 && cfg->amp < SWEEP_MAX_AMPS) {
    target_amp = cfg->amp;
  }

  taskENTER_CRITICAL(&s_mux);
  if (s_sweep.active || s_sweep.stopping) {
    taskEXIT_CRITICAL(&s_mux);
    return ESP_ERR_INVALID_STATE;
  }
  s_sweep.active = true;
  s_sweep.stopping = false;
  taskEXIT_CRITICAL(&s_mux);

  bool prev_mute[SWEEP_MAX_AMPS][2] = {{false, false}, {false, false}};
  int amp_count = 0;
  bool mutes_saved = false;
  if (cfg->isolate_output) {
    mutes_saved = apply_isolation_mutes(ch, target_amp, &amp_count, prev_mute);
  }

  // Match source_rate to the hardware output rate so playback_task bypasses
  // resampling and emits exact Farina sweep phase; restored on cleanup.
  const int prev_source_rate = audio_output_get_source_rate();
  audio_output_set_source_rate((int)rate);

  const uint32_t pre_frames = (uint32_t)(((uint64_t)pre_ms * rate) / 1000ULL);
  const uint32_t sweep_frames = (uint32_t)llround((double)dur * (double)rate);
  const uint32_t post_frames = (uint32_t)(((uint64_t)post_ms * rate) / 1000ULL);
  const double actual_dur = (double)sweep_frames / (double)rate;
  const double omega0 = kTwoPi * (double)f1 / (double)rate;
  const double ratio = pow((double)f2 / (double)f1, 1.0 / (double)sweep_frames);
  uint32_t fade_in = (uint32_t)(((uint64_t)SWEEP_FADE_IN_MS * rate) / 1000ULL);
  uint32_t fade_out =
      (uint32_t)(((uint64_t)SWEEP_FADE_OUT_MS * rate) / 1000ULL);
  if (fade_in > sweep_frames / 4U) {
    fade_in = sweep_frames / 4U;
  }
  if (fade_out > sweep_frames / 4U) {
    fade_out = sweep_frames / 4U;
  }

  // When hardware/EQ output muting isolates the target output, drive both I2S
  // channels equally so a mono-mixed bi-amp DSP does not lose 6 dB on (L+0)/2.
  const bool drive_both = mutes_saved || ch == AUDIO_SWEEP_CH_BOTH;

  taskENTER_CRITICAL(&s_mux);
  s_sweep.rate_hz = rate;
  s_sweep.f_start_hz = f1;
  s_sweep.f_end_hz = f2;
  s_sweep.duration_s = (float)actual_dur;
  s_sweep.level_dbfs = level;
  s_sweep.channel = ch;
  s_sweep.target_amp = target_amp;
  s_sweep.pre_silence_ms = pre_ms;
  s_sweep.post_silence_ms = post_ms;
  s_sweep.pre_frames = pre_frames;
  s_sweep.sweep_frames = sweep_frames;
  s_sweep.post_frames = post_frames;
  s_sweep.total_frames = pre_frames + sweep_frames + post_frames;
  s_sweep.fade_in_frames = fade_in;
  s_sweep.fade_out_frames = fade_out;
  s_sweep.inv_fade_in = fade_in > 0 ? 1.0f / (float)fade_in : 0.0f;
  s_sweep.inv_fade_out = fade_out > 0 ? 1.0f / (float)fade_out : 0.0f;
  s_sweep.cursor = 0;
  s_sweep.amp = powf(10.0f, level / 20.0f) * 32767.0f;
  s_sweep.omega = omega0;
  s_sweep.ratio = ratio;
  s_sweep.phase = 0.0;
  s_sweep.drive_left = drive_both || ch == AUDIO_SWEEP_CH_LEFT;
  s_sweep.drive_right = drive_both || ch == AUDIO_SWEEP_CH_RIGHT;
  s_sweep.mutes_saved = mutes_saved;
  s_sweep.muted_amp_count = amp_count;
  memcpy(s_sweep.prev_mute, prev_mute, sizeof(prev_mute));
  s_sweep.prev_source_rate = prev_source_rate;
  if (out_status) {
    fill_status_locked(out_status);
  }
  taskEXIT_CRITICAL(&s_mux);

  // Wake DAC/amp and tell status strip before attaching the source.
  playback_events_emit(PLAYBACK_SOURCE_SWEEP, PLAYBACK_EVENT_PLAYING, NULL);
  audio_output_set_source(audio_sweep_read);

  ESP_LOGI(
      TAG,
      "Sweep started: %.1f..%.1f Hz, %.2f s, %.1f dBFS, ch=%d, rate=%" PRIu32
      " Hz (isolated=%d)",
      (double)f1, (double)f2, actual_dur, (double)level, (int)ch, rate,
      mutes_saved ? 1 : 0);
  return ESP_OK;
}

void audio_sweep_stop(void) {
  sweep_finish_cleanup();
}

bool audio_sweep_is_active(void) {
  taskENTER_CRITICAL(&s_mux);
  const bool active = s_sweep.active && !s_sweep.stopping;
  taskEXIT_CRITICAL(&s_mux);
  return active;
}

void audio_sweep_get_status(audio_sweep_status_t *out_status) {
  if (!out_status) {
    return;
  }
  if (s_sweep.cleanup_pending) {
    sweep_finish_cleanup();
  }
  taskENTER_CRITICAL(&s_mux);
  fill_status_locked(out_status);
  taskEXIT_CRITICAL(&s_mux);
}
