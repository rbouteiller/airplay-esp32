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

/** Full-scale ceiling of the meter, in tenths of dBFS.  Fixed on purpose: the
 *  bar has to top out at digital full scale, and a movable ceiling only let it
 *  claim a level the program never reached. */
#define LED_VU_CEIL_DB10 0

/** How the bar moves.  Presets rather than free numbers: only these three have
 *  a defined meaning, and any other combination is a meter nobody can read. */
typedef enum {
  LED_VU_BALLISTICS_VU = 0,   // IEC 60268-17 moving coil: 300 ms to 99 %, symmetric, 1.1 % overshoot
  LED_VU_BALLISTICS_PPM = 1,  // EBU Type II: peak reading, ~5 ms rise, 13.3 dB/s fall
  LED_VU_BALLISTICS_FAST = 2, // peak reading, no movement in either direction
  LED_VU_BALLISTICS_COUNT = 3,
} led_vu_ballistics_t;

/**
 * Set the meter scale and movement.  @p floor_db10 is the level (tenths of
 * dBFS) that maps to dark; full brightness is always LED_VU_CEIL_DB10.  The law
 * in between is a straight dB VU.  @p weight is a led_vu_weight_t and only
 * applies to LED_VU_BALLISTICS_VU - the peak presets read the signal flat, so
 * the stored preference is kept but not applied.  @p ballistics is a
 * led_vu_ballistics_t.  Persists to NVS.
 */
esp_err_t led_set_vu_params(int floor_db10, int weight, int ballistics);

/** Read back the active scale: floor, the weighting preference in force when the
 *  movement is VU, and the movement itself. */
void led_get_vu_params(int *floor_db10, int *weight, int *ballistics);

/** What the meter is showing right now: bar position 0..1 and the dBFS that
 *  produced it, after weighting.  For reading the scale back over the API. */
void led_get_meter(float *norm, float *db);

/** Per-state colour, 0x00RRGGBB.  LED_COLOR_UNSET means the slot was never
 *  stored and the compile-time default is in force; a stored 0 means the state
 *  is meant to stay dark. */
#define LED_COLOR_UNSET 0xFFFFFFFFu

typedef enum {
  LED_COLOR_STANDBY = 0,
  LED_COLOR_PLAYING = 1, // the meter's own colour while audio is running
  LED_COLOR_PAUSED = 2,
  LED_COLOR_COUNT = 3,
} led_color_slot_t;

/** The colour a state currently resolves to, plus whether that came from the
 *  default rather than from storage. */
uint32_t led_get_state_color(int slot, bool *from_default);

/** Set one state's colour, or LED_COLOR_UNSET to go back to the default.  The
 *  board repaints whatever state it is in at once.  Persists to NVS; rejected
 *  values are anything wider than 0x00RRGGBB. */
esp_err_t led_set_state_color(int slot, uint32_t rgb);
