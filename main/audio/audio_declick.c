// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "audio_declick.h"

#include <math.h>
#include <string.h>

/* Raised-cosine gain, Q15: s_curve[i] rises from 0 at i = 0 to 32768 at
 * i = AUDIO_DECLICK_FRAMES.  Zero slope at both ends, so neither the start
 * nor the end of a ramp is itself a corner. */
static int32_t s_curve[AUDIO_DECLICK_FRAMES + 1U];
static bool s_curve_ready;

static void curve_init(void) {
  if (s_curve_ready) {
    return;
  }
  const double pi = 3.14159265358979323846;
  for (uint32_t i = 0; i <= AUDIO_DECLICK_FRAMES; i++) {
    const double x = (double)i / (double)AUDIO_DECLICK_FRAMES;
    s_curve[i] = (int32_t)lround(32768.0 * 0.5 * (1.0 - cos(pi * x)));
  }
  s_curve_ready = true;
}

static inline int16_t sat16(int32_t v) {
  if (v > INT16_MAX) {
    return INT16_MAX;
  }
  if (v < INT16_MIN) {
    return INT16_MIN;
  }
  return (int16_t)v;
}

void audio_declick_reset(audio_declick_t *d) {
  if (!d) {
    return;
  }
  memset(d, 0, sizeof(*d));
  curve_init();
}

static bool frame_is_zero(const int16_t *frame, uint8_t channels) {
  for (uint8_t c = 0; c < channels; c++) {
    if (frame[c] != 0) {
      return false;
    }
  }
  return true;
}

/* Add the decaying tail onto frames [from, frames). */
static void apply_tail(audio_declick_t *d, int16_t *pcm, size_t from,
                       size_t frames, uint8_t channels) {
  for (size_t k = from; k < frames && d->tail_active; k++) {
    d->tail_pos++;
    /* Gain falls from just under 1 to exactly 0 at tail_pos == FRAMES. */
    const int32_t gain = s_curve[AUDIO_DECLICK_FRAMES - d->tail_pos];
    for (uint8_t c = 0; c < channels; c++) {
      const int32_t tail = ((int32_t)d->tail_from[c] * gain) >> 15;
      pcm[k * channels + c] = sat16((int32_t)pcm[k * channels + c] + tail);
    }
    if (d->tail_pos >= AUDIO_DECLICK_FRAMES) {
      d->tail_active = false;
    }
  }
}

/* Fade frames [from, frames) in, starting the ramp at the first non-zero
 * frame if it has not started yet. */
static void apply_fade_in(audio_declick_t *d, int16_t *pcm, size_t from,
                          size_t frames, uint8_t channels) {
  size_t k = from;
  if (d->fade_in_armed) {
    while (k < frames && frame_is_zero(&pcm[k * channels], channels)) {
      k++;
    }
    if (k == frames) {
      return; /* still silent: stay armed */
    }
    d->fade_in_armed = false;
    d->fade_in_active = true;
    d->fade_in_pos = 0;
  }
  for (; k < frames && d->fade_in_active; k++) {
    d->fade_in_pos++;
    const int32_t gain = s_curve[d->fade_in_pos];
    for (uint8_t c = 0; c < channels; c++) {
      pcm[k * channels + c] =
          (int16_t)(((int32_t)pcm[k * channels + c] * gain) >> 15);
    }
    if (d->fade_in_pos >= AUDIO_DECLICK_FRAMES) {
      d->fade_in_active = false;
    }
  }
}

void audio_declick_process(audio_declick_t *d, int16_t *pcm, size_t frames,
                           uint8_t channels, bool audible) {
  if (!d || !pcm || frames == 0U || channels == 0U ||
      channels > AUDIO_DECLICK_MAX_CHANNELS) {
    return;
  }
  curve_init();

  if (!audible) {
    size_t tail_start = 0;
    if (d->audible) {
      /* The stream just stopped.  It may have stopped partway through this
       * block, after some real audio: decay from the last non-zero frame of
       * the block if there is one, else from the last frame played before
       * it.  A fade-in still under way stops where it is; the tail starts
       * from the value actually emitted, so there is no step either way. */
      d->fade_in_armed = false;
      d->fade_in_active = false;
      const int16_t *from = d->last;
      for (size_t k = frames; k-- > 0;) {
        if (!frame_is_zero(&pcm[k * channels], channels)) {
          from = &pcm[k * channels];
          tail_start = k + 1U;
          break;
        }
      }
      bool any = false;
      for (uint8_t c = 0; c < channels; c++) {
        d->tail_from[c] = from[c];
        any = any || from[c] != 0;
      }
      d->tail_active = any;
      d->tail_pos = 0;
    }
    d->audible = false;
    apply_tail(d, pcm, tail_start, frames, channels);
    return;
  }

  if (!d->audible) {
    /* Silent -> audible: whatever comes first is faded in. */
    d->fade_in_armed = true;
    d->fade_in_active = false;
    d->fade_in_pos = 0;
  }
  d->audible = true;

  if (d->fade_in_armed || d->fade_in_active) {
    apply_fade_in(d, pcm, 0, frames, channels);
  }
  /* A restart inside the decay of the previous stop: the new audio fades in
   * underneath the tail, which still runs to zero. */
  apply_tail(d, pcm, 0, frames, channels);

  for (uint8_t c = 0; c < channels; c++) {
    d->last[c] = pcm[(frames - 1U) * channels + c];
  }
}
