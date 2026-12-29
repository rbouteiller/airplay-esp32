// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#include "freertos/FreeRTOS.h"

/**
 * Priority of the playback task in every output backend.
 *
 * It MUST outrank every audio source task (realtime UDP receiver = 8,
 * control receiver = 7, buffered TCP reader = 5) because the source tasks
 * are pinned to the same core.  A source task that outranks playback starves
 * it during a receive burst; the DMA ring (~46 ms) then runs dry and
 * auto_clear emits silence, so wall-clock advances while no audio is
 * consumed and the playout position slips permanently late.  That was the
 * mechanism behind the realtime-stream drift in issue #122 — the buffered
 * path was unaffected only because its reader task sits at priority 5.
 *
 * Playback cannot starve the sources in return: it blocks on the DMA write
 * for all but a few hundred microseconds of each ~8 ms frame period.
 */
#define AUDIO_PLAYBACK_TASK_PRIORITY 9

/**
 * Output channel mode. LEFT/RIGHT route the chosen source channel to both
 * speakers; MONO plays the (L+R)/2 downmix on both speakers; STEREO (default)
 * plays the normal left/right mix.
 */
typedef enum {
  AUDIO_CHANNEL_STEREO = 0,
  AUDIO_CHANNEL_LEFT,
  AUDIO_CHANNEL_RIGHT,
  AUDIO_CHANNEL_MONO,
} audio_channel_mode_t;

/**
 * Initialize the audio output backend (I2S / SPDIF / USB UAC).
 */
esp_err_t audio_output_init(void);

/**
 * Start the audio playback task.
 */
void audio_output_start(void);

/**
 * Flush output buffers (clears stale audio on pause/seek).
 */
void audio_output_flush(void);

/**
 * Stop the AirPlay playback task (for yielding I2S to another source)
 */
void audio_output_stop(void);

/**
 * Write raw PCM data to the I2S output.
 * Can be used by any audio source (BT A2DP, etc.) when the AirPlay
 * playback task is stopped.
 *
 * @param data   PCM data buffer (interleaved stereo, in I2S words: 16-bit,
 *               or 32-bit with the board config's i2s.bits 32)
 * @param bytes  Number of bytes to write
 * @param wait   Maximum ticks to wait for I2S DMA space
 * @return ESP_OK on success
 */
esp_err_t audio_output_write(const void *data, size_t bytes, TickType_t wait);

/**
 * Write PCM through the same processing AirPlay gets (channel mode, software
 * EQ, software volume) before it reaches I2S. For the USB and Bluetooth
 * sinks, which run while the AirPlay playback task is idle.
 *
 * Partial frames are carried over to the next call, so @p bytes need not be
 * a multiple of the frame size.
 *
 * @param data        PCM data (interleaved stereo, 16-bit)
 * @param bytes       Number of bytes to write
 * @param volume_q15  Software volume, 0..32768; ignored on DACs that control
 *                    volume themselves
 * @param wait        Maximum ticks to wait for I2S DMA space
 */
esp_err_t audio_output_write_pcm(const void *data, size_t bytes,
                                 int32_t volume_q15, TickType_t wait);

/**
 * Change the I2S sample rate (e.g. when BT negotiates 48 kHz)
 *
 * @param rate  Sample rate in Hz (e.g. 44100, 48000)
 */
void audio_output_set_sample_rate(uint32_t rate);

/**
 * Current hardware output sample rate in Hz (e.g. 44100 or 48000).
 */
uint32_t audio_output_get_sample_rate(void);

/**
 * Current source sample rate in Hz (configured via
 * audio_output_set_source_rate).
 */
int audio_output_get_source_rate(void);

/**
 * True when the software EQ runs in the active output pipeline.
 */
bool audio_output_uses_software_eq(void);

/**
 * Notify the output of the source sample rate (from AirPlay ANNOUNCE).
 * The resampler is re-initialized if the rate changes.
 */
void audio_output_set_source_rate(int rate);

/**
 * The modelled depth ahead of the playback task's next block, in
 * microseconds: the steady-state average of what
 * audio_output_get_pipeline_us() measures, worked out from the DMA ring's
 * size and the output rate.  For logs, and for backends without a
 * measurement.
 */
uint32_t audio_output_get_hardware_latency_us(void);

/**
 * Sample the live output pipeline delay: how long from now until the first
 * frame the playback task renders next reaches the end of the DMA ring.
 *
 * Unlike audio_output_get_hardware_latency_us(), a fixed model, this is
 * measured from the driver's buffer queue (audio_output_cursor.h) plus what
 * the task holds back for its next write.  The measurement is what makes the
 * timing engine's error signal honest:
 *
 *   - it is unaffected by when the playback task happens to be scheduled,
 *     removing the one-sided "late read" noise the model suffers from;
 *   - after a writer stall it reports how little is left in the ring, so the
 *     engine sees the real lateness of the content it is about to submit.
 *
 * @param now_us      out: esp_timer_get_time() sampled with the queue depth.
 * @param pipeline_us out: queue depth in microseconds at the output rate.
 * @return false if the backend has no completion cursor, or cannot tell for
 *         the moment (after a Bluetooth or USB sink wrote to the ring), in
 *         which case the caller should fall back to the modelled latency.
 */
bool audio_output_get_pipeline_us(int64_t *now_us, uint32_t *pipeline_us);

/**
 * Local monotonic time (ns) at which the first sample of the NEXT backend
 * write will be heard: the live queue depth from
 * audio_output_get_pipeline_us() (interpolated between DMA completions, so
 * it does not step by a descriptor), plus the post-ring latency of
 * audio_output_get_latency().  Falls back to the modelled depth for a
 * backend without a completion cursor.
 */
int64_t audio_output_get_next_playout_time_ns(int64_t now_us);

struct audio_latency;

/**
 * The post-ring latency and its parts (audio_latency.h): FIFO, resampler,
 * common output delay, DAC and user trim, at the current output rate.
 */
void audio_output_get_latency(struct audio_latency *latency);

/**
 * Backend facts for the latency model; weak defaults in
 * audio_output_common.c.  The rate the output runs at, the frames that sit in
 * a hardware FIFO after the completion cursor counts them as sent, and the
 * delay common to every output (the per-output delay's shared part).
 */
uint32_t audio_output_get_rate(void);
uint32_t audio_output_get_fifo_frames(void);
uint32_t audio_output_get_common_delay_us(void);

/**
 * Render callback used by a playback task to pull the next block of PCM.
 *
 * @param buffer  destination, interleaved stereo int16.
 * @param samples capacity in frames.
 * @return frames written; 0 means "nothing due yet", and the backend emits
 *         silence for that slice.
 */
typedef size_t (*audio_output_source_fn)(int16_t *buffer, size_t samples);

/**
 * Redirect the playback task away from the AirPlay receiver.
 *
 * The three backends share one playback task and one DMA ring, so a second
 * scheduler (currently only Sendspin) cannot simply write alongside it.  It
 * installs itself here instead and the task pulls from it exactly as it does
 * from audio_receiver_read().  Passing NULL restores the AirPlay receiver.
 *
 * Callers must have stopped the other source first: this only picks which
 * renderer is asked for samples, it does not arbitrate ownership.
 */
void audio_output_set_source(audio_output_source_fn source);

/**
 * Pull the next block from whichever source is installed.  Backends call
 * this instead of audio_receiver_read() so the redirection above applies
 * uniformly to I2S, S/PDIF and USB.
 */
size_t audio_output_read_source(int16_t *buffer, size_t samples);

/**
 * Number of output-underrun episodes since boot: the DMA clocked out
 * descriptors the playback task never filled, so that much output time was
 * emitted as silence and lost from the playout position.  Non-zero values
 * mean the playback task is being starved.
 */
uint32_t audio_output_get_underruns(void);

/**
 * How close the playback task came to starving the DAC since the last call.
 *  - min_queue_us: the least audio left in the DMA ring when the task came
 *    back to refill it.  Near zero means the next stall is an underrun.
 *  - max_gap_us: the longest the task spent away from the ring between two
 *    writes (rendering, processing, or preempted by another task).
 * Each call starts a new window.  Playback task only.  Returns false for a
 * backend that does not measure this.
 */
typedef struct {
  uint32_t min_queue_us;
  uint32_t max_gap_us;
} audio_output_health_t;
bool audio_output_take_health(audio_output_health_t *health);

/**
 * Cycle the output channel mode: STEREO -> LEFT -> RIGHT -> MONO -> STEREO.
 * The new mode is persisted to NVS.
 * @return the new mode after cycling.
 */
audio_channel_mode_t audio_output_cycle_channel_mode(void);

/**
 * Set the output channel mode directly and persist it to NVS.
 */
void audio_output_set_channel_mode(audio_channel_mode_t mode);

/**
 * Get the current output channel mode.
 */
audio_channel_mode_t audio_output_get_channel_mode(void);

/**
 * True when the DAC configuration already fixes the per-output routing, in
 * which case the mode is forced to STEREO and set/cycle are ignored.
 */
bool audio_output_channel_mode_locked(void);

/**
 * True when a DSP flow makes the channel selection instead of the software
 * downmix. The outputs are then crossover ways rather than left and right, so
 * STEREO means the (L+R)/2 mix and only LEFT and RIGHT pick a single channel.
 */
bool audio_output_channel_mode_in_dsp(void);

/**
 * Whether one output can be delayed on its own (audio_delay.h): only where
 * each I2S slot feeds one output, not bridged, beside a second amplifier, or
 * with a DSP routing ahead of it that the software side cannot take over.
 */
bool audio_output_delay_supported(void);
/** An output's delay in microseconds, 0 for none. */
uint32_t audio_output_get_delay_us(int ch);
/** Set and save an output's delay, clamped to AUDIO_DELAY_MAX_US. */
esp_err_t audio_output_set_delay_us(int ch, uint32_t us);
