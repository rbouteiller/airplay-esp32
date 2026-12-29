// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "audio_output.h"
#include "playback_control.h"

#include "audio_delay.h"
#include "audio_output_cursor.h"
#include "audio_output_spdif.h"
#include "board_config.h"
#include "audio_resample.h"
#include "dac.h"
#include "led.h"
#include "settings.h"
#include "driver/i2s_std.h"
#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_check.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "audio_receiver.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#ifdef CONFIG_DAC_TAS58XX
#include "dac_tas58xx.h"
#endif
#ifdef CONFIG_DAC_TAS57XX
#include "dac_tas57xx.h"
#endif
#ifdef CONFIG_AUDIO_EQ
#include "audio_eq.h"
#endif
#ifdef CONFIG_SOFTWARE_EQ_AB
#include "eq_ab.h"
#endif

#define TAG           "audio_output"
#define OUTPUT_RATE   CONFIG_OUTPUT_SAMPLE_RATE_HZ
#define FRAME_SAMPLES 352

// DMA ring-buffer configuration.  Total DMA latency (in samples) is
//   I2S_DMA_DESC_NUM × I2S_DMA_FRAME_NUM
// which at OUTPUT_RATE gives the hardware pipeline delay in µs.
// Keep these in sync with the i2s_chan_config_t initialisation below.
// The ESP32-S3 has the internal RAM for a deeper ring: 12 x 256 frames is
// ~70 ms at 44.1 kHz instead of ~46 ms, more margin before a stall of the
// playback task (a Wi-Fi burst, a flash write) empties it and the DAC clicks.
// The timing model reads the live depth, so sync is unaffected.
#if CONFIG_IDF_TARGET_ESP32S3
#define I2S_DMA_DESC_NUM 12
#else
#define I2S_DMA_DESC_NUM 8
#endif
#define I2S_DMA_FRAME_NUM 256

// Sample words on the I2S line, by the board config's "i2s.bits". 16-bit
// words are made in place in the source's buffer; 32-bit ones carry the EQ
// and the volume to the DAC unrounded, the only rounding being into the word
// itself. Set once, at init.
static bool s_wide;
#define OUT_WORD_BITS \
  (s_wide ? I2S_DATA_BIT_WIDTH_32BIT : I2S_DATA_BIT_WIDTH_16BIT)
#define OUT_WORD_SIZE   (s_wide ? sizeof(int32_t) : sizeof(int16_t))
#define OUT_FRAME_BYTES (2 * OUT_WORD_SIZE)

// The board plays S/PDIF instead (board config "output"): every entry point
// below hands over to audio_output_spdif.c. Set once, at init.
static bool s_spdif;

// The DAC does the volume itself, so the samples go out at full scale.
static bool s_dac_volume;

// The software EQ runs on this board (audio_eq_role()).
static bool s_eq;

static bool dac_is(board_dac_type_t type) {
  return board_config_get()->dac.type == type;
}

/* Max output frames after resampling one input frame */
#define MAX_RESAMPLE_FRAMES \
  ((size_t)((FRAME_SAMPLES + 2) * ((double)OUTPUT_RATE / 44100) + 16))

#if CONFIG_FREERTOS_UNICORE
#define PLAYBACK_CORE 0
#else
#define PLAYBACK_CORE 1
#endif

static i2s_chan_handle_t tx_handle;
// OUTPUT_RATE is only the boot/idle rate: the clock is retuned to follow
// whichever source is active, so AirPlay and UAC each run native.
static volatile uint32_t s_output_rate = OUTPUT_RATE;
static volatile uint32_t s_pending_output_rate = 0;
static volatile bool flush_requested = false;
static volatile bool playback_running = false;
static TaskHandle_t playback_task_handle = NULL;
static volatile int source_rate = 44100;
static volatile bool resample_reinit_needed = false;
static volatile audio_channel_mode_t channel_mode = AUDIO_CHANNEL_STEREO;
/* A bridged amplifier plays the left frame on both bridges, so stereo would
 * drop the right channel: stereo is played as the L+R sum. A saved or chosen
 * stereo still reads back as stereo; left and right still pick one side. Not
 * while the DSP mixes (apply_channel_mode() stands aside then), which on a
 * TAS57xx is HybridFlow 4: the fallback for a board with no HF4 base. */
static bool s_bridged_sum = false;

/* What is queued ahead of the next write, read from the driver's own buffer
 * queue (audio_output_cursor.h).  The playback task hands the driver whole
 * descriptors only, through s_stage, which is what keeps the cursor exact;
 * the frames waiting there are part of the depth too. */
#define DESC_BYTES ((size_t)I2S_DMA_FRAME_NUM * OUT_FRAME_BYTES)
static output_cursor_t s_cursor;
static output_stage_t s_stage;

static bool IRAM_ATTR audio_output_on_sent(i2s_chan_handle_t handle,
                                           i2s_event_data_t *event,
                                           void *user_ctx) {
  (void)handle;
  (void)event;
  (void)user_ctx;
  output_cursor_on_sent(&s_cursor, esp_timer_get_time());
  return false;
}

static bool IRAM_ATTR audio_output_on_send_q_ovf(i2s_chan_handle_t handle,
                                                 i2s_event_data_t *event,
                                                 void *user_ctx) {
  (void)handle;
  (void)event;
  (void)user_ctx;
  output_cursor_on_overflow(&s_cursor);
  return false;
}

/* Starvation margin, measured on every refill (playback task only). */
static uint32_t s_health_min_queued = UINT32_MAX; /* frames */
static uint32_t s_health_max_gap_us;
static int64_t s_health_last_write_us;

static inline void health_before_write(void) {
  int64_t at_us = 0;
  uint32_t queued = 0;
  if (output_cursor_depth(&s_cursor, s_output_rate, esp_timer_get_time, &at_us,
                          &queued) &&
      queued < s_health_min_queued) {
    s_health_min_queued = queued;
  }
  const int64_t now = esp_timer_get_time();
  if (s_health_last_write_us > 0) {
    const int64_t gap = now - s_health_last_write_us;
    if (gap > 0 && (uint64_t)gap > s_health_max_gap_us) {
      s_health_max_gap_us =
          gap > (int64_t)UINT32_MAX ? UINT32_MAX : (uint32_t)gap;
    }
  }
}

static inline void health_after_write(void) {
  s_health_last_write_us = esp_timer_get_time();
}

/* The playback task's only way to the driver: whole descriptors. */
static bool write_descs(void *ctx, const void *data, size_t bytes) {
  (void)ctx;
  size_t written = 0;
  health_before_write();
  const esp_err_t err =
      i2s_channel_write(tx_handle, data, bytes, &written, portMAX_DELAY);
  health_after_write();
  if (err == ESP_OK && written == bytes) {
    output_cursor_wrote(&s_cursor, (uint32_t)(written / OUT_FRAME_BYTES));
    return true;
  }
  output_cursor_lost_track(&s_cursor);
  return false;
}

/* The cursor is reset first, while the DMA is still stopped, so no EOF can
 * land between the reset and the enable. */
static esp_err_t channel_enable(void) {
  output_cursor_reset(&s_cursor, esp_timer_get_time());
  return i2s_channel_enable(tx_handle);
}

/* A bi-amp hybrid flow drives one output per crossover way, so there is no
 * left and right to pick from downstream — the DSP's input mixer makes the
 * selection instead, and the software downmix has to stand aside. */
bool audio_output_channel_mode_in_dsp(void) {
#ifdef CONFIG_DAC_TAS57XX
  /* A bridged amp on HybridFlow 4 sums the two in its own mixer, so the feed
   * stays stereo for whatever else is on it. */
  if (dac_is(BOARD_DAC_TAS57XX)) {
    return dac_tas57xx_has_input_mix() || dac_tas57xx_mixes_to_mono();
  }
#endif
  return false;
}

static void push_channel_mode_to_dsp(audio_channel_mode_t mode) {
#ifdef CONFIG_DAC_TAS57XX
  if (!dac_is(BOARD_DAC_TAS57XX)) {
    return;
  }
  dac_tas57xx_set_input_source(mode == AUDIO_CHANNEL_LEFT ? TAS57XX_INPUT_LEFT
                               : mode == AUDIO_CHANNEL_RIGHT
                                   ? TAS57XX_INPUT_RIGHT
                                   : TAS57XX_INPUT_MIX);
#else
  (void)mode;
#endif
}

// Ramp toward the target gain instead of applying volume changes
// instantly.  An abrupt gain step mid-waveform is a discontinuity scaled
// by the signal's current amplitude — the classic volume "zipper" click,
// audible on every step of the sender's volume slider.  Approach the
// target exponentially, stepping once per stereo frame so both channels
// always carry the same gain; the /256 divisor gives a ~3 ms time constant
// and a worst-case per-frame gain step of ~0.4%, with a minimum step of 1
// so the ramp always completes.
// The ramp state is shared by every source: they never play at once, and a
// hand-over simply glides from one source's volume to the other's.
static int32_t volume_cur_q15 = -1;

// The volume (Q15) for the next frame. Full scale where the DAC does the
// volume.
static inline int32_t volume_step(int32_t target) {
  if (s_dac_volume) {
    return 32768;
  }
  if (volume_cur_q15 < 0) {
    // First call: no audio has played yet, jump silently.
    volume_cur_q15 = target;
  } else if (volume_cur_q15 != target) {
    int32_t diff = target - volume_cur_q15;
    int32_t step = diff / 256;
    if (step == 0) {
      step = diff > 0 ? 1 : -1;
    }
    volume_cur_q15 += step;
  }
  return volume_cur_q15;
}

static void apply_volume(int16_t *buf, size_t frames, int32_t target) {
  if (s_dac_volume) {
    return;
  }
  for (size_t i = 0; i < frames * 2; i += 2) {
    const int32_t gain = volume_step(target);
    buf[i] = (int16_t)(((int32_t)buf[i] * gain) >> 15);
    buf[i + 1] = (int16_t)(((int32_t)buf[i + 1] * gain) >> 15);
  }
}

#ifdef CONFIG_AUDIO_EQ
static inline int16_t to_pcm16(float v) {
  if (v >= 32767.0f) {
    return 32767;
  }
  if (v <= -32768.0f) {
    return -32768;
  }
  /* Round to nearest: offset into positive range, where truncation is
   * floor. */
  return (int16_t)((int32_t)(v + 32768.5f) - 32768);
}

// The EQ's output may run past full scale, as it does for a boost on a
// loud track. Rounding only after the volume means it clips only where the
// volume leaves it past full scale, so turning down cures it.
static void eq_volume_to_pcm16(const float *eq, size_t frames, int32_t target,
                               int16_t *pcm) {
  for (size_t i = 0; i < frames * 2; i += 2) {
    const float gain = (float)volume_step(target) * (1.0f / 32768.0f);
    pcm[i] = to_pcm16(eq[i] * gain);
    pcm[i + 1] = to_pcm16(eq[i + 1] * gain);
  }
}
#endif

// A 16-bit sample times a Q15 volume is a 31-bit product, which a 32-bit
// word holds exactly: without the EQ, the volume costs no precision at all.
static void volume_to_words(const int16_t *pcm, size_t frames, int32_t target,
                            int32_t *words) {
  for (size_t i = 0; i < frames * 2; i += 2) {
    const int32_t gain = volume_step(target);
    words[i] = (int32_t)pcm[i] * gain * 2;
    words[i + 1] = (int32_t)pcm[i + 1] * gain * 2;
  }
}

#ifdef CONFIG_AUDIO_EQ
// Truncating is an error of 2^-31 of full scale, far below what a float
// resolves, so only the range needs care.
static inline int32_t to_word(float v) {
  if (v >= 2147483648.0f) {
    return INT32_MAX;
  }
  if (v <= -2147483648.0f) {
    return INT32_MIN;
  }
  return (int32_t)v;
}

// The EQ's output may run past full scale. It meets the volume first, so it
// clips only where the volume leaves it past full scale.
static void eq_volume_to_words(const float *eq, size_t frames, int32_t target,
                               int32_t *words) {
  for (size_t i = 0; i < frames * 2; i += 2) {
    // int16 scale to a 32-bit word is x65536, and Q15 is /32768.
    const float gain = (float)volume_step(target) * 2.0f;
    words[i] = to_word(eq[i] * gain);
    words[i + 1] = to_word(eq[i + 1] * gain);
  }
}
#endif

// Where process_pcm() leaves its output. 32-bit words need a buffer of their
// own, and the EQ one to hand its unrounded output over in, at either word
// size.
typedef struct {
  int32_t *words;
  float *eq;
} out_bufs_t;

static bool out_bufs_alloc(out_bufs_t *bufs, size_t frames) {
  bufs->words = NULL;
  bufs->eq = NULL;
  if (s_wide) {
    bufs->words = malloc(frames * 2 * sizeof(int32_t));
    if (bufs->words == NULL) {
      return false;
    }
  }
  if (s_eq) {
    bufs->eq = malloc(frames * 2 * sizeof(float));
    if (bufs->eq == NULL) {
      free(bufs->words);
      bufs->words = NULL;
      return false;
    }
  }
  return true;
}

static void out_bufs_free(out_bufs_t *bufs) {
  free(bufs->words);
  free(bufs->eq);
  bufs->words = NULL;
  bufs->eq = NULL;
}

// Apply the selected channel mode to an interleaved stereo buffer (L,R,...).
// LEFT/RIGHT route the chosen source channel to BOTH outputs so the selected
// track is heard from both speakers; MONO plays the (L+R)/2 downmix on both
// outputs; STEREO leaves the buffer untouched.
static void apply_channel_mode(int16_t *buf, size_t frames) {
  if (audio_output_channel_mode_in_dsp()) {
    return;
  }
  audio_channel_mode_t mode = channel_mode;
  if (mode == AUDIO_CHANNEL_STEREO && s_bridged_sum) {
    mode = AUDIO_CHANNEL_MONO;
  }
  if (mode == AUDIO_CHANNEL_STEREO) {
    return;
  }
  if (mode == AUDIO_CHANNEL_MONO) {
    for (size_t i = 0; i < frames; i++) {
      int16_t m = (int16_t)(((int32_t)buf[i * 2] + buf[i * 2 + 1]) / 2);
      buf[i * 2] = m;
      buf[i * 2 + 1] = m;
    }
    return;
  }
  size_t src = (mode == AUDIO_CHANNEL_RIGHT) ? 1 : 0;
  for (size_t i = 0; i < frames; i++) {
    int16_t s = buf[i * 2 + src];
    buf[i * 2] = s;
    buf[i * 2 + 1] = s;
  }
}

static bool delay_layout_ok(bool now);

// The delay runs on the words as they leave, so it holds one output back
// whatever made them: routing, EQ and volume have all been applied.
static const void *delayed(void *words, size_t frames) {
  audio_delay_process(words, frames, s_wide, delay_layout_ok(true));
  return words;
}

// Everything a source's PCM goes through on its way to I2S. The EQ runs
// ahead of the volume so its filters see full-resolution samples. Returns
// the words for I2S, @p frames of them: @p buf itself, made over in place,
// with 16-bit words, else @p bufs->words.
static const void *process_pcm(int16_t *buf, size_t frames, int32_t volume_q15,
                               const out_bufs_t *bufs) {
  // out_bufs_alloc() made words for a wide output and eq for the EQ, and a
  // caller whose allocation failed never gets here.
  const bool wide = s_wide && bufs->words != NULL;
  apply_channel_mode(buf, frames);
#ifdef CONFIG_AUDIO_EQ
  if (s_eq && bufs->eq != NULL &&
      audio_eq_process_float(buf, bufs->eq, frames)) {
    if (wide) {
      eq_volume_to_words(bufs->eq, frames, volume_q15, bufs->words);
      return delayed(bufs->words, frames);
    }
    eq_volume_to_pcm16(bufs->eq, frames, volume_q15, buf);
    return delayed(buf, frames);
  }
#endif
  if (wide) {
    volume_to_words(buf, frames, volume_q15, bufs->words);
    return delayed(bufs->words, frames);
  }
  apply_volume(buf, frames, volume_q15);
  return delayed(buf, frames);
}

// The VU meter reads the words as they leave, so it follows the volume.
static void feed_led(const void *words, size_t frames) {
  if (s_wide) {
    led_audio_feed_q31(words, frames);
  } else {
    led_audio_feed(words, frames);
  }
}

static void playback_task(void *arg) {
  int16_t *pcm = malloc((size_t)(FRAME_SAMPLES + 1) * 2 * sizeof(int16_t));
  int16_t *resample_buf = malloc(MAX_RESAMPLE_FRAMES * 2 * sizeof(int16_t));
  // Raw output words, 16- or 32-bit by board: the stage treats them as bytes.
  void *stage_buf = malloc(DESC_BYTES);
  out_bufs_t out;
  const bool out_ok = out_bufs_alloc(&out, MAX_RESAMPLE_FRAMES);
  if (!pcm || !resample_buf || !stage_buf || !out_ok) {
    ESP_LOGE(TAG, "Failed to allocate buffers");
    free(pcm);
    playback_task_handle = NULL;
    free(resample_buf);
    free(stage_buf);
    out_bufs_free(&out);
    vTaskDelete(NULL);
    return;
  }
  output_stage_init(&s_stage, stage_buf, DESC_BYTES);

  while (playback_running) {
    // Retuning touches the I2S channel, so it has to happen here between
    // writes rather than in the caller's context.
    uint32_t pending = s_pending_output_rate;
    if (pending != 0) {
      s_pending_output_rate = 0;
      audio_output_set_sample_rate(pending);
      resample_reinit_needed = true;
    }
    if (resample_reinit_needed) {
      resample_reinit_needed = false;
      audio_resample_init((uint32_t)source_rate, s_output_rate, 2);
    }
    if (flush_requested) {
      flush_requested = false;
      audio_resample_reset();
      audio_delay_reset();
      // The DMA ring is left running.  Stopping the channel to discard its
      // few milliseconds also stops the bit clock, and an amplifier that
      // mutes on a clock loss (the MAX98357A) pops when it comes back, once
      // per flush: a seek flushes twice within 50 ms, which crackles.  The
      // ring holds silence by now anyway, since the render went quiet at the
      // pause, and the output cursor stays continuous, which is what the
      // depth model expects.
    }
    if (!output_cursor_known(&s_cursor)) {
      // A Bluetooth or USB sink left the driver part-way through a buffer.
      // Nothing can be scheduled until the ring runs out (at most DESC_NUM
      // descriptors), which tells the cursor where the queue stands.
      vTaskDelay(1);
      continue;
    }
    if (output_cursor_ring_drained(&s_cursor)) {
      // Everything written has played.  A block rendered now could land in
      // either of two descriptors, depending on whether it is written before
      // the next EOF; a descriptor of silence first settles it.
      output_stage_pad(&s_stage, write_descs, NULL);
    }
    size_t samples = audio_output_read_source(pcm, FRAME_SAMPLES + 1);
    if (samples > 0) {
      int16_t *play_buf = pcm;
      size_t play_samples = samples;
      if (audio_resample_is_active()) {
        play_samples = audio_resample_process(pcm, samples, resample_buf,
                                              MAX_RESAMPLE_FRAMES);
        play_buf = resample_buf;
      }
      const void *words = process_pcm(play_buf, play_samples,
                                      playback_control_get_volume_q15(), &out);
      feed_led(words, play_samples);
      output_stage_push(&s_stage, words, play_samples * OUT_FRAME_BYTES,
                        write_descs, NULL);
      taskYIELD();
    } else {
      // Receiver underflow — output a frame of silence.  Block on the DMA
      // write (portMAX_DELAY) so the write itself paces the loop, instead of a
      // short timeout plus vTaskDelay(1) which produced jittery silence.
      // Through the same processing, like the USB and Bluetooth underruns, so
      // EQ tails and volume ramps carry on rather than freeze until the next
      // audio arrives.
      memset(pcm, 0, (size_t)FRAME_SAMPLES * 2 * sizeof(int16_t));
      const void *words = process_pcm(pcm, FRAME_SAMPLES,
                                      playback_control_get_volume_q15(), &out);
      feed_led(words, FRAME_SAMPLES);
      output_stage_push(&s_stage, words,
                        (size_t)FRAME_SAMPLES * OUT_FRAME_BYTES, write_descs,
                        NULL);
    }
  }

  // Leave the driver on a descriptor boundary, so a writer that follows
  // knows where its first frame lands.
  if (output_stage_bytes(&s_stage) > 0) {
    output_stage_pad(&s_stage, write_descs, NULL);
  }
  free(pcm);
  free(resample_buf);
  free(stage_buf);
  out_bufs_free(&out);
  playback_task_handle = NULL;
  vTaskDelete(NULL);
}

esp_err_t audio_output_init(void) {
  const board_config_t *board = board_config_get();
  s_dac_volume = dac_controls_volume();
  if (board->output == BOARD_OUTPUT_SPDIF) {
    s_spdif = true;
    return spdif_output_init(board->spdif.dout);
  }
  s_wide = board->i2s.bits == 32;
#ifdef CONFIG_AUDIO_EQ
  s_eq = audio_eq_role() != AUDIO_EQ_ROLE_OFF;
#endif
  /* A bridged amplifier plays only the left I2S channel, so a board wired
   * that way starts on the sum rather than on half of the music. */
  if (board->dac.pbtl) {
    channel_mode = AUDIO_CHANNEL_MONO;
  }
  s_bridged_sum = board->dac.pbtl;

  uint8_t saved_mode;
  if (settings_get_channel_mode(&saved_mode) == ESP_OK &&
      saved_mode <= AUDIO_CHANNEL_MONO) {
    channel_mode = (audio_channel_mode_t)saved_mode;
    ESP_LOGI(TAG, "Loaded channel mode: %d", saved_mode);
  }

  /* Two TAS58xx amps' wiring fixes the routing. A bridged TAS57xx that is
   * not mixing in its DSP (no HybridFlow 4 base) still plays the left frame
   * alone, second amp or not, so it keeps the sum: a sub is mono anyway. */
  if (audio_output_channel_mode_locked() && !dac_is(BOARD_DAC_TAS57XX)) {
    s_bridged_sum = false;
  }
  if (channel_mode != AUDIO_CHANNEL_STEREO &&
      audio_output_channel_mode_locked()) {
    ESP_LOGI(TAG, "Dual DAC output: ignoring saved channel mode");
    // Not persisted: the preference is only meaningless while two amps are
    // fitted, so keep it for if the board is ever reconfigured.
    channel_mode = AUDIO_CHANNEL_STEREO;
  }
  push_channel_mode_to_dsp(channel_mode);

  i2s_chan_config_t chan_cfg =
      I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
  chan_cfg.dma_desc_num = I2S_DMA_DESC_NUM;
  chan_cfg.dma_frame_num = I2S_DMA_FRAME_NUM;
  // Zero each DMA descriptor after it is sent.  Without this, a writer
  // stall longer than the DMA ring (~46 ms — e.g. an NVS/flash write
  // disabling the cache, or a CPU burst from the web server) makes the
  // hardware REPLAY the stale ring contents in a loop: a loud stutter, then
  // a second discontinuity on recovery.  With auto_clear an underrun
  // degrades to plain silence.
  chan_cfg.auto_clear = true;

  ESP_RETURN_ON_ERROR(i2s_new_channel(&chan_cfg, &tx_handle, NULL), TAG,
                      "channel create failed");

  i2s_std_config_t std_cfg = {
      .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(OUTPUT_RATE),
      .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(OUT_WORD_BITS,
                                                      I2S_SLOT_MODE_STEREO),
      .gpio_cfg =
          {
              .mclk = board->i2s.mclk,
              .bclk = board->i2s.bck,
              .ws = board->i2s.ws,
              .dout = board->i2s.dout,
              .din = I2S_GPIO_UNUSED,
          },
  };
  // A DAC module powered from GPIOs: capped at ~20 mA.
  if (board->i2s.gnd >= 0) {
    gpio_reset_pin(board->i2s.gnd);
    gpio_set_direction(board->i2s.gnd, GPIO_MODE_OUTPUT);
    gpio_set_level(board->i2s.gnd, 0);
  }
  if (board->i2s.vcc >= 0) {
    gpio_reset_pin(board->i2s.vcc);
    gpio_set_direction(board->i2s.vcc, GPIO_MODE_OUTPUT);
    gpio_set_level(board->i2s.vcc, 1);
  }

  ESP_RETURN_ON_ERROR(i2s_channel_init_std_mode(tx_handle, &std_cfg), TAG,
                      "std mode init failed");

  // The cursor counts in whole descriptors of I2S_DMA_FRAME_NUM frames; the
  // driver would only change that to meet a cache line, which these sizes
  // already do.
  i2s_chan_info_t info;
  if (i2s_channel_get_info(tx_handle, &info) == ESP_OK &&
      info.total_dma_buf_size != I2S_DMA_DESC_NUM * DESC_BYTES) {
    ESP_LOGE(TAG,
             "DMA ring is %" PRIu32 " bytes, expected %u: output timing "
             "will be off",
             (uint32_t)info.total_dma_buf_size,
             (unsigned)(I2S_DMA_DESC_NUM * DESC_BYTES));
  }

  // The EOF interrupt's two callbacks drive the output cursor the timing
  // engine reads (see audio_output_get_pipeline_us).
  output_cursor_init(&s_cursor, I2S_DMA_DESC_NUM, I2S_DMA_FRAME_NUM);
  const i2s_event_callbacks_t callbacks = {
      .on_recv = NULL,
      .on_recv_q_ovf = NULL,
      .on_sent = audio_output_on_sent,
      .on_send_q_ovf = audio_output_on_send_q_ovf,
  };
  ESP_RETURN_ON_ERROR(
      i2s_channel_register_event_callback(tx_handle, &callbacks, NULL), TAG,
      "event callback registration failed");
  ESP_RETURN_ON_ERROR(channel_enable(), TAG, "channel enable failed");
  ESP_LOGI(TAG,
           "I2S initialized: Rate=%u, %u-bit words, DMA_Desc=%d, "
           "DMA_Frame=%d",
           (unsigned int)OUTPUT_RATE, (unsigned int)(OUT_WORD_SIZE * 8),
           I2S_DMA_DESC_NUM, I2S_DMA_FRAME_NUM);

  // MCLK/BCLK/LRCK are now running. Some codecs need this edge to finish their
  // clock setup; amplifiers that manage power from board RTSP events can ignore
  // the hook.
  dac_on_i2s_started(OUTPUT_RATE);

  audio_resample_init(44100, OUTPUT_RATE, 2);

  audio_delay_set_rate(s_output_rate);
  uint16_t delay_us[AUDIO_DELAY_CHANNELS];
  if (settings_get_output_delay_us(delay_us) == ESP_OK) {
    for (int ch = 0; ch < AUDIO_DELAY_CHANNELS; ch++) {
      audio_delay_set_us(ch, delay_us[ch]);
    }
    ESP_LOGI(TAG, "Loaded output delays: %u / %u us", (unsigned)delay_us[0],
             (unsigned)delay_us[1]);
  }
#ifdef CONFIG_SOFTWARE_EQ_AB
  /* A delay makes the software side take a summed routing over, and the
   * routing was decided at the amplifier's init, before the delays were
   * known. Otherwise it waits for a rate or chain change, which a stream at
   * the idle rate never makes, and the delay stays refused. */
  if (audio_eq_role() == AUDIO_EQ_ROLE_AB) {
    eq_ab_refresh_routing();
  }
#endif

  return ESP_OK;
}

void audio_output_start(void) {
  if (s_spdif) {
    spdif_output_start();
    return;
  }
  if (playback_task_handle != NULL) {
    return; // already running
  }
  playback_running = true;
  output_cursor_writer_started(&s_cursor);
  audio_delay_reset();
  s_health_last_write_us = 0;
  s_health_min_queued = UINT32_MAX;
  s_health_max_gap_us = 0;
  xTaskCreatePinnedToCore(playback_task, "audio_play", 5120, NULL,
                          AUDIO_PLAYBACK_TASK_PRIORITY, &playback_task_handle,
                          PLAYBACK_CORE);
}

void audio_output_stop(void) {
  if (s_spdif || playback_task_handle == NULL) {
    return;
  }
  playback_running = false;
  // Wait for task to exit cleanly
  int timeout = 40;
  while (playback_task_handle != NULL && timeout-- > 0) {
    vTaskDelay(pdMS_TO_TICKS(50));
  }
  if (playback_task_handle != NULL) {
    ESP_LOGW(TAG, "Playback task did not exit within timeout");
  } else {
    ESP_LOGI(TAG, "Playback task stopped");
  }
#ifdef CONFIG_AUDIO_EQ
  // The task stops mid-stream, so whatever writes next must not play the
  // tails it left in the filters.
  if (s_eq) {
    audio_eq_reset();
  }
#endif
  audio_delay_reset();
}

// The two writers below hand the driver whatever size they have, so the
// cursor cannot follow them; it finds its place again once they stop.
esp_err_t audio_output_write(const void *data, size_t bytes, TickType_t wait) {
  if (s_spdif) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  size_t written = 0;
  const esp_err_t err =
      i2s_channel_write(tx_handle, data, bytes, &written, wait);
  output_cursor_lost_track(&s_cursor);
  return err;
}

#define PCM_FRAME_BYTES (2 * sizeof(int16_t))
// The USB and Bluetooth sinks hand over at most 512 bytes at a time, so this
// takes a whole item plus a carried partial frame in two passes at most.
#define PCM_STAGE_FRAMES 128

// Processing needs whole frames, but a byte ring buffer can hand them over
// split at its wrap point, so a partial frame waits here for the rest. Only
// one such source plays at a time, so static state is enough. Cleared on
// flush: a source that drops its buffer must not leave half a frame behind
// to knock every later frame out of alignment.
static uint8_t pcm_carry[PCM_FRAME_BYTES];
static size_t pcm_carry_len;

esp_err_t audio_output_write_pcm(const void *data, size_t bytes,
                                 int32_t volume_q15, TickType_t wait) {
  if (s_spdif) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  static int16_t stage[PCM_STAGE_FRAMES * 2];
  static out_bufs_t out;
  static bool out_ready;
  if (!out_ready) {
    out_ready = out_bufs_alloc(&out, PCM_STAGE_FRAMES);
    if (!out_ready) {
      return ESP_ERR_NO_MEM;
    }
  }

  const uint8_t *src = data;
  esp_err_t err = ESP_OK;
  while (bytes > 0) {
    size_t have = pcm_carry_len;
    uint8_t *dst = (uint8_t *)stage;
    memcpy(dst, pcm_carry, have);
    size_t take = sizeof(stage) - have;
    if (take > bytes) {
      take = bytes;
    }
    memcpy(dst + have, src, take);
    src += take;
    bytes -= take;
    have += take;

    size_t frames = have / PCM_FRAME_BYTES;
    pcm_carry_len = have - frames * PCM_FRAME_BYTES;
    memcpy(pcm_carry, dst + frames * PCM_FRAME_BYTES, pcm_carry_len);
    if (frames == 0) {
      continue;
    }

    const void *words = process_pcm(stage, frames, volume_q15, &out);
    feed_led(words, frames);
    size_t written = 0;
    err = i2s_channel_write(tx_handle, words, frames * OUT_FRAME_BYTES,
                            &written, wait);
    output_cursor_lost_track(&s_cursor);
    if (err != ESP_OK) {
      break;
    }
  }
  return err;
}

void audio_output_set_sample_rate(uint32_t rate) {
  // Only safe to call when no writer task is actively using I2S
  // (AirPlay playback task must be stopped, BT calls this before
  // the I2S writer task starts consuming data)
  if (s_spdif) {
    return;
  }
  ESP_LOGI(TAG, "Setting sample rate to %" PRIu32 " Hz", rate);
  // An amplifier that loses its clocks while playing pops, so it is quieted
  // first; dac_on_i2s_started() below brings it back.
  dac_on_i2s_stopping();
  i2s_channel_disable(tx_handle);
  i2s_std_clk_config_t clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(rate);
  i2s_channel_reconfig_std_clock(tx_handle, &clk_cfg);
  s_output_rate = rate;
#ifdef CONFIG_AUDIO_EQ
  // Corners are relative to the clock, so follow it. The stream breaks here
  // anyway, and this is where Bluetooth hands the output back without having
  // rung its tails out, so start the filters from rest.
  if (s_eq) {
    audio_eq_set_rate(rate);
    audio_eq_reset();
  }
#endif
  audio_delay_set_rate(rate);
  channel_enable();
  dac_on_i2s_started(rate);
}

void audio_output_flush(void) {
  if (s_spdif) {
    spdif_output_flush();
    return;
  }
  flush_requested = true;
  pcm_carry_len = 0;
}

void audio_output_set_source_rate(int rate) {
  if (s_spdif) {
    spdif_output_set_source_rate(rate);
    return;
  }
  if (rate <= 0) {
    return;
  }
  if (rate != source_rate) {
    source_rate = rate;
    resample_reinit_needed = true;
  }
  // Prefer retuning the clock over resampling: the sinc converter costs more
  // CPU than an ESP32 has spare beside AAC decode.
  if ((uint32_t)rate != s_output_rate) {
    s_pending_output_rate = (uint32_t)rate;
  }
}

uint32_t audio_output_get_sample_rate(void) {
  return s_output_rate;
}

int audio_output_get_source_rate(void) {
  if (s_spdif) {
    return spdif_output_get_source_rate();
  }
  return source_rate;
}

bool audio_output_uses_software_eq(void) {
#ifdef CONFIG_AUDIO_EQ
  return !s_spdif && s_eq;
#else
  return false;
#endif
}

uint32_t audio_output_get_hardware_latency_us(void) {
  if (s_spdif) {
    return spdif_output_get_hardware_latency_us();
  }
  // A model of the depth audio_output_get_pipeline_us() measures, for where
  // there is no measurement.  The playback task blocks until an EOF frees a
  // buffer, so right after it writes the ring is full: N descriptors ahead,
  // less the moments since that EOF.  Up to a descriptor more waits in the
  // stage for the next write, half of one on average:
  //   (DESC_NUM + 0.5) x FRAME_NUM == (2*DESC_NUM + 1) x FRAME_NUM / 2
  return (uint32_t)((((uint64_t)(2 * I2S_DMA_DESC_NUM + 1) * I2S_DMA_FRAME_NUM *
                      1000000ULL) /
                     2) /
                    s_output_rate);
}

bool audio_output_get_pipeline_us(int64_t *now_us, uint32_t *pipeline_us) {
  if (s_spdif) {
    return spdif_output_get_pipeline_us(now_us, pipeline_us);
  }
  const uint32_t rate = s_output_rate;
  int64_t sampled_us = 0;
  uint32_t frames = 0;
  const bool known = output_cursor_depth(&s_cursor, rate, esp_timer_get_time,
                                         &sampled_us, &frames);
  if (now_us) {
    *now_us = sampled_us;
  }
  if (!known) {
    return false;
  }
  frames += (uint32_t)(output_stage_bytes(&s_stage) / OUT_FRAME_BYTES);
  if (pipeline_us) {
    *pipeline_us = (uint32_t)(((uint64_t)frames * 1000000ULL) / rate);
  }
  return true;
}

uint32_t audio_output_get_underruns(void) {
  if (s_spdif) {
    return spdif_output_get_underruns();
  }
  return output_cursor_underruns(&s_cursor);
}

uint32_t audio_output_get_rate(void) {
  return s_output_rate;
}

// The output cursor counts a descriptor as played when the DMA has handed
// its last word to the I2S TX FIFO (out-EOF, in its reset mode), and the FIFO
// is kept full behind it, so its 64 x 32-bit entries are still to go out.
// ESP32 TRM v5.9 §22.1 and Table 22.4-1: in 16-bit stereo (TX_FIFO_MOD 0)
// one entry holds a whole frame, in 32-bit one sample.  The ESP32-S3 and C5
// TRMs (§28.4, §35.4) give the same 64-entry FIFO and fill it a channel
// sample per entry (§35.9.1), which makes it 32 frames at either width.
uint32_t audio_output_get_fifo_frames(void) {
  if (s_spdif) {
    return spdif_output_get_fifo_frames();
  }
#if defined(CONFIG_IDF_TARGET_ESP32) || defined(CONFIG_IDF_TARGET_ESP32S2)
  return OUT_WORD_SIZE == sizeof(int16_t) ? 64U : 32U;
#else
  return 32U;
#endif
}

// A delay on both outputs holds the whole stream back by the smaller one.
uint32_t audio_output_get_common_delay_us(void) {
  if (s_spdif || !audio_delay_active() || !delay_layout_ok(true)) {
    return 0;
  }
  const uint32_t a = audio_delay_get_us(0);
  const uint32_t b = audio_delay_get_us(1);
  const uint32_t us = a < b ? a : b;
  // Whole samples, as audio_delay.c rounds them.
  const uint32_t rate = s_output_rate;
  const uint32_t samples =
      (uint32_t)(((uint64_t)us * rate + 500000U) / 1000000U);
  return (uint32_t)(((uint64_t)samples * 1000000U + rate / 2U) / rate);
}

bool audio_output_take_health(audio_output_health_t *health) {
  if (!health || s_spdif) {
    return false;
  }
  const uint32_t rate = s_output_rate ? s_output_rate : OUTPUT_RATE;
  health->min_queue_us =
      s_health_min_queued == UINT32_MAX
          ? 0U
          : (uint32_t)(((uint64_t)s_health_min_queued * 1000000ULL) / rate);
  health->max_gap_us = s_health_max_gap_us;
  s_health_min_queued = UINT32_MAX;
  s_health_max_gap_us = 0;
  return true;
}

/* With two amplifiers the DAC configuration already fixes the routing, so a
 * channel selection on top of that would only mute a speaker. */
bool audio_output_channel_mode_locked(void) {
  if (s_spdif) {
    return true; /* S/PDIF carries the stereo pair as it is */
  }
#ifdef CONFIG_DAC_TAS58XX
  if (dac_is(BOARD_DAC_TAS58XX) && dac_tas58xx_get_device_count() > 1) {
    return true;
  }
#endif
#ifdef CONFIG_DAC_TAS57XX
  if (dac_is(BOARD_DAC_TAS57XX) && dac_tas57xx_get_device_count() > 1) {
    return true;
  }
  /* HybridFlow 4's mix is fixed at L+R: there is nothing left to choose. */
  if (dac_is(BOARD_DAC_TAS57XX) && dac_tas57xx_mixes_to_mono()) {
    return true;
  }
#endif
  return false;
}

audio_channel_mode_t audio_output_cycle_channel_mode(void) {
  if (audio_output_channel_mode_locked()) {
    return channel_mode;
  }
  audio_channel_mode_t next;
  switch (channel_mode) {
  case AUDIO_CHANNEL_STEREO:
    next = AUDIO_CHANNEL_LEFT;
    break;
  case AUDIO_CHANNEL_LEFT:
    next = AUDIO_CHANNEL_RIGHT;
    break;
  case AUDIO_CHANNEL_RIGHT:
    next = AUDIO_CHANNEL_MONO;
    break;
  default:
    next = AUDIO_CHANNEL_STEREO;
    break;
  }
  audio_output_set_channel_mode(next);
  return next;
}

void audio_output_set_channel_mode(audio_channel_mode_t mode) {
  if (audio_output_channel_mode_locked()) {
    return;
  }
  if (mode > AUDIO_CHANNEL_MONO) {
    mode = AUDIO_CHANNEL_STEREO;
  }
  channel_mode = mode;
  settings_set_channel_mode((uint8_t)mode);
  push_channel_mode_to_dsp(mode);
  ESP_LOGI(TAG, "Channel mode: %s",
           mode == AUDIO_CHANNEL_LEFT    ? "LEFT only"
           : mode == AUDIO_CHANNEL_RIGHT ? "RIGHT only"
           : mode == AUDIO_CHANNEL_MONO  ? "MONO (L+R)"
                                         : "STEREO");
}

audio_channel_mode_t audio_output_get_channel_mode(void) {
  return channel_mode;
}

_Static_assert(AUDIO_DELAY_CHANNELS == SETTINGS_DELAY_OUTPUTS,
               "one saved delay per output");
_Static_assert(AUDIO_DELAY_MAX_US <= UINT16_MAX, "delays are saved as u16");

/* Whether a delay on an I2S slot reaches that output alone. @p now: as the
 * routing is at this moment, or as it would be once a delay is set (which on a
 * TAS58xx makes the software side take a summed routing over). */
static bool delay_layout_ok(bool now) {
  if (s_spdif || audio_output_channel_mode_in_dsp()) {
    return false;
  }
#ifdef CONFIG_DAC_TAS58XX
  if (!dac_is(BOARD_DAC_TAS58XX)) {
    (void)now;
    return true;
  }
  /* Bridged, or a second amplifier on the same slots: one slot feeds more
   * than one output. */
  if (dac_tas58xx_get_device_count() != 1 || dac_tas58xx_is_pbtl(0)) {
    return false;
  }
  /* The chip routes ahead of its EQ, so a summed routing would spread the
   * delayed slot over both outputs, unless the software side routes. */
  if (dac_tas58xx_get_mix(0) != TAS58XX_MIX_STEREO) {
#ifdef CONFIG_SOFTWARE_EQ_AB
    if (audio_eq_role() == AUDIO_EQ_ROLE_AB) {
      return now ? dac_tas58xx_get_soft_routing(0)
                 : dac_tas58xx_can_soft_route(0);
    }
    return false;
#else
    (void)now;
    return false;
#endif
  }
#endif
  (void)now;
  return true;
}

bool audio_output_delay_supported(void) {
  return delay_layout_ok(false);
}

uint32_t audio_output_get_delay_us(int ch) {
  return audio_delay_get_us(ch);
}

esp_err_t audio_output_set_delay_us(int ch, uint32_t us) {
  if (ch < 0 || ch >= AUDIO_DELAY_CHANNELS) {
    return ESP_ERR_INVALID_ARG;
  }
  if (s_spdif) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  audio_delay_set_us(ch, us);
#ifdef CONFIG_SOFTWARE_EQ_AB
  /* With a delay set the software side has to do the routing. */
  if (audio_eq_role() == AUDIO_EQ_ROLE_AB) {
    eq_ab_refresh_routing();
  }
#endif
  uint16_t saved[AUDIO_DELAY_CHANNELS];
  for (int c = 0; c < AUDIO_DELAY_CHANNELS; c++) {
    saved[c] = (uint16_t)audio_delay_get_us(c);
  }
  return settings_set_output_delay_us(saved);
}
