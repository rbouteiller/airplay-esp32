// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

/**
 * @file audio_sweep.h
 * @brief Built-in Farina exponential (logarithmic) sine sweep generator.
 *
 * Plays a phase-continuous log-swept sine through the normal audio_output
 * pipeline (including active EQ, crossover, volume and delay) so the room
 * calibration web UI can measure the speaker's acoustic response without
 * requiring an external audio feed or hardware loopback.
 */

typedef enum {
  AUDIO_SWEEP_CH_BOTH = 0,
  AUDIO_SWEEP_CH_LEFT = 1,
  AUDIO_SWEEP_CH_RIGHT = 2,
} audio_sweep_channel_t;

typedef struct {
  float f_start_hz; /**< Start frequency in Hz (default 20) */
  float f_end_hz;   /**< End frequency in Hz (default 20000) */
  float duration_s; /**< Active sweep duration in seconds (0.5..10) */
  float level_dbfs; /**< Peak level in dBFS (-40..-1, default -12) */
  audio_sweep_channel_t channel; /**< Target output channel(s) */
  uint32_t pre_silence_ms;       /**< Lead-in silence in ms (default 400) */
  uint32_t post_silence_ms;      /**< Lead-out silence in ms (default 400) */
  /**
   * When channel is LEFT or RIGHT, temporarily mute the opposite amplifier/EQ
   * output so a summed mono-mix bi-amp speaker isolates one driver at a time.
   * Previous mute states are restored automatically on finish or stop.
   */
  bool isolate_output;
  /** Target amplifier index on multi-amp boards (-1 = all amps, 0 = Amp 1, 1 =
   * Amp 2). */
  int8_t amp;
} audio_sweep_config_t;

typedef struct {
  bool active;
  uint32_t rate_hz;
  float f_start_hz;
  float f_end_hz;
  float duration_s;
  float level_dbfs;
  audio_sweep_channel_t channel;
  int8_t amp;
  uint32_t pre_silence_ms;
  uint32_t post_silence_ms;
  uint32_t total_ms;
  uint32_t elapsed_ms;
} audio_sweep_status_t;

/** Populate a sweep config with safe defaults. */
void audio_sweep_default_config(audio_sweep_config_t *cfg);

/**
 * Start a non-blocking exponential sine sweep.
 *
 * Returns ESP_ERR_INVALID_STATE if another audio source or sweep is already
 * active, or ESP_ERR_INVALID_ARG if the parameters are out of range.
 * On success, @p out_status (if non-NULL) receives the clamped parameters and
 * actual output sample rate.
 */
esp_err_t audio_sweep_start(const audio_sweep_config_t *cfg,
                            audio_sweep_status_t *out_status);

/** Abort an in-progress sweep and restore output state. Safe when idle. */
void audio_sweep_stop(void);

/** True while a sweep is actively rendering. */
bool audio_sweep_is_active(void);

/** Snapshot of the current or most recent sweep parameters and progress. */
void audio_sweep_get_status(audio_sweep_status_t *out_status);
