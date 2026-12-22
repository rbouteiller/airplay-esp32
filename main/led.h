// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
  LED_OFF,
  LED_STEADY,
  LED_BLINK_SLOW,   // 100ms on, 2500ms off (standby)
  LED_BLINK_MEDIUM, // 500ms on/off (paused)
  LED_BLINK_FAST,   // 250ms on/off
  LED_VU,           // Audio visualization
} led_mode_t;

/**
 * Initialize LED subsystem and register for RTSP events.
 */
void led_init(void);

/**
 * Feed audio samples for VU meter mode.
 * Call this from the audio path when playing.
 */
void led_audio_feed(const int16_t *pcm, size_t stereo_samples);

/**
 * The same, for audio already in 32-bit I2S words (CONFIG_I2S_32BIT_OUTPUT).
 */
void led_audio_feed_q31(const int32_t *pcm, size_t stereo_samples);

/**
 * Set error state (e.g., speaker fault, decode failure).
 * Clears automatically on next playback state change.
 */
void led_set_error(bool error);

/**
 * Set LED brightness (0–255). Persists to NVS and takes effect immediately.
 */
esp_err_t led_set_brightness(uint8_t brightness);

/**
 * Get current LED brightness (0–255).
 */
uint8_t led_get_brightness(void);

/** Level weighting applied ahead of the VU detector. */
typedef enum {
  LED_VU_WEIGHT_FLAT = 0, // the standard VU: flat 35 Hz - 15 kHz, bass-heavy on music
  LED_VU_WEIGHT_K = 1,    // ITU-R BS.1770 K-weighting: +4 dB above 2 kHz, -2 dB at 40 Hz
  LED_VU_WEIGHT_A = 2,    // IEC 61672 A-weighting: -19 dB at 100 Hz, bright and mid-forward
  LED_VU_WEIGHT_COUNT = 3,
} led_vu_weight_t;

/**
 * Set the VU meter scale.  @p floor_db10 and @p ceil_db10 are the weighted
 * average levels (tenths of dBFS) that map to dark and to full brightness; the
 * meter is a straight dB VU in between, with fixed 300 ms ballistics
 * (IEC 60268-17).  @p weight is a led_vu_weight_t.  Persists to NVS.
 */
esp_err_t led_set_vu_params(int floor_db10, int ceil_db10, int weight);

/** Read back the active VU scale. */
void led_get_vu_params(int *floor_db10, int *ceil_db10, int *weight);

/** What the meter is showing right now: bar position 0..1 and the dBFS that
 *  produced it, after weighting.  For reading the scale back over the API. */
void led_get_meter(float *norm, float *db);
