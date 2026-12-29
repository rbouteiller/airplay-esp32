// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * Start/stop de-click for the rendered AirPlay stream.
 *
 * The scheduler cuts the music dead on a pause, a skip or a seek and starts
 * the next audio wherever the anchor lands, usually mid-waveform.  Either edge
 * is a step from full amplitude to digital zero, or back, and a step is a
 * click whatever its size: every pause, skip and seek ticked, louder the
 * louder the music.
 *
 * This smooths both edges over AUDIO_DECLICK_FRAMES (~5.8 ms at 44.1 kHz):
 *  - audible -> silent: the last frame played decays to zero along a raised
 *    cosine, written over the silence that follows it;
 *  - silent -> audible: the first audio fades in along the same curve,
 *    starting at the first non-zero frame, wherever in the block it is.
 * Audio in between passes through bit-exact.
 *
 * Pure C, no ESP-IDF dependencies, so the host tests can drive it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUDIO_DECLICK_FRAMES       256U
#define AUDIO_DECLICK_MAX_CHANNELS 2U

typedef struct {
  /* Last frame emitted while the stream was audible. */
  int16_t last[AUDIO_DECLICK_MAX_CHANNELS];
  /* Whether the previous block was audible. */
  bool audible;
  /* Fade-in: armed on silent -> audible, it starts at the first non-zero
   * frame; `fade_in_pos` counts the frames of the ramp already applied. */
  bool fade_in_armed;
  bool fade_in_active;
  uint32_t fade_in_pos;
  /* Fade-out tail: the frame the audio stopped on, decaying to zero. */
  bool tail_active;
  uint32_t tail_pos;
  int16_t tail_from[AUDIO_DECLICK_MAX_CHANNELS];
} audio_declick_t;

/** Forget all state: the next audible block fades in, nothing decays. */
void audio_declick_reset(audio_declick_t *d);

/**
 * Process one rendered block in place.
 * @param audible  the block is live stream output (the scheduler is PLAYING);
 *                 false for the silence rendered while paused, waiting or
 *                 prerolling.
 */
void audio_declick_process(audio_declick_t *d, int16_t *pcm, size_t frames,
                           uint8_t channels, bool audible);
