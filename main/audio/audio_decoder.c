// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#include "audio_decoder.h"

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"

#include "alac_magic_cookie.h"
#include "decoder/impl/esp_aac_dec.h"
#include "decoder/impl/esp_alac_dec.h"
#include "esp_audio_dec.h"

#define ADTS_HEADER_LEN       7
#define MAX_FALLBACK_CHANNELS 2

typedef enum {
  AUDIO_DECODER_NONE = 0,
  AUDIO_DECODER_PCM,
  AUDIO_DECODER_ALAC,
  AUDIO_DECODER_AAC
} audio_decoder_kind_t;

struct audio_decoder {
  audio_decoder_kind_t kind;
  audio_format_t format;
  void *alac_decoder;
  void *aac_decoder;
  uint8_t alac_magic_cookie[ALAC_MAGIC_COOKIE_SIZE];
  // ALAC emits one PCM sample per (bit_depth / 8) bytes, so a 24-bit frame
  // needs half again the room of the int16 PCM buffer the pipeline offers.
  // Decode into this scratch and fold down to int16 afterwards.
  uint8_t *alac_scratch;
  size_t alac_scratch_bytes;
  uint8_t *aac_frame_buffer;
  size_t aac_frame_buffer_size;
};

static const char *TAG = "audio_dec";

// Whole frame of 32-bit samples in PSRAM; falls back to internal DRAM when the
// SPIRAM heap is exhausted.
static bool alac_scratch_reserve(audio_decoder_t *decoder, size_t bytes) {
  if (decoder->alac_scratch) {
    heap_caps_free(decoder->alac_scratch);
    decoder->alac_scratch = NULL;
    decoder->alac_scratch_bytes = 0;
  }

  uint8_t *scratch = heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM);
  if (!scratch) {
    scratch = heap_caps_malloc(bytes, MALLOC_CAP_8BIT);
  }
  if (!scratch) {
    ESP_LOGE(TAG, "ALAC scratch alloc failed: %u B", (unsigned)bytes);
    return false;
  }

  decoder->alac_scratch = scratch;
  decoder->alac_scratch_bytes = bytes;
  return true;
}

static void alac_log_decode_error(esp_audio_err_t err,
                                  const esp_audio_dec_out_frame_t *frame,
                                  const esp_audio_dec_info_t *info) {
  static int64_t s_last_us;
  const int64_t now_us = esp_timer_get_time();
  if (now_us - s_last_us < 2000000) {
    return;
  }
  s_last_us = now_us;
  ESP_LOGW(TAG,
           "ALAC decode failed: err=%d needed=%u have=%u bits=%u ch=%u frame=%u",
           (int)err, (unsigned)frame->needed_size, (unsigned)frame->len,
           (unsigned)info->bits_per_sample, (unsigned)info->channel,
           (unsigned)info->frame_size);
}

static void alac_log_first_frame(size_t bytes_per_sample,
                                 const esp_audio_dec_out_frame_t *frame,
                                 const esp_audio_dec_info_t *info,
                                 const uint8_t *pcm, size_t pcm_len) {
  static bool s_logged;
  if (s_logged) {
    return;
  }
  s_logged = true;
  ESP_LOGI(TAG,
           "ALAC decoded: %u B, %u B/sample, bits=%u ch=%u frame=%u",
           (unsigned)frame->decoded_size, (unsigned)bytes_per_sample,
           (unsigned)info->bits_per_sample, (unsigned)info->channel,
           (unsigned)info->frame_size);

  // Byte order of the decoded PCM is not documented anywhere; dump enough of
  // the first frame to tell big-endian from little-endian offline.
  char hex[3 * 32 + 1];
  const size_t dump = pcm_len < 32 ? pcm_len : 32;
  size_t pos = 0;
  for (size_t i = 0; i < dump; i++) {
    static const char digits[] = "0123456789abcdef";
    hex[pos++] = digits[pcm[i] >> 4];
    hex[pos++] = digits[pcm[i] & 0x0F];
  }
  hex[pos] = '\0';
  ESP_LOGI(TAG, "ALAC pcm head: %s", hex);
}

// Reopen the AAC decoder to reset its internal state after a corrupt frame.
// The codec's state machine can get stuck after certain errors (e.g. error 20)
// and will continue failing every subsequent frame until it is recreated.
static void aac_decoder_reset(audio_decoder_t *decoder) {
  if (decoder->aac_decoder) {
    esp_aac_dec_close(decoder->aac_decoder);
    decoder->aac_decoder = NULL;
  }

  esp_aac_dec_cfg_t aac_cfg = ESP_AAC_DEC_CONFIG_DEFAULT();
  aac_cfg.sample_rate = decoder->format.sample_rate;
  aac_cfg.channel = decoder->format.channels;
  aac_cfg.bits_per_sample =
      decoder->format.bits_per_sample ? decoder->format.bits_per_sample : 16;
  aac_cfg.no_adts_header = false;
  aac_cfg.aac_plus_enable = false;

  esp_audio_err_t err =
      esp_aac_dec_open(&aac_cfg, sizeof(aac_cfg), &decoder->aac_decoder);
  if (err != ESP_AUDIO_ERR_OK) {
    ESP_LOGE(TAG, "AAC decoder reset failed: %d", err);
    decoder->aac_decoder = NULL;
  } else {
    ESP_LOGW(TAG, "AAC decoder reset OK");
  }
}

static bool codec_is_alac(const char *codec) {
  if (!codec) {
    return false;
  }
  return strcmp(codec, "AppleLossless") == 0 || strcmp(codec, "ALAC") == 0;
}

static bool codec_is_aac(const char *codec) {
  if (!codec) {
    return false;
  }
  return strstr(codec, "AAC") != NULL || strstr(codec, "aac") != NULL ||
         strstr(codec, "mpeg4-generic") != NULL;
}

static bool aac_has_adts_header(const uint8_t *data, size_t len) {
  return len >= 2 && data[0] == 0xFF && (data[1] & 0xF0) == 0xF0;
}

static void build_adts_header(uint8_t *header, size_t frame_len,
                              int sample_rate, int channels) {
  (void)sample_rate;
  (void)channels;

  int profile = 2;
  int freq_idx = 4;
  int chan_cfg = 2;
  int packet_len = (int)(frame_len + ADTS_HEADER_LEN);

  header[0] = 0xFF;
  header[1] = 0xF1;
  header[2] = ((profile - 1) << 6) + (freq_idx << 2) + (chan_cfg >> 2);
  header[3] = ((chan_cfg & 3) << 6) + (packet_len >> 11);
  header[4] = (packet_len & 0x7FF) >> 3;
  header[5] = ((packet_len & 7) << 5) + 0x1F;
  header[6] = 0xFC;
}

audio_decoder_t *audio_decoder_create(const audio_decoder_config_t *config) {
  if (!config) {
    return NULL;
  }

  audio_decoder_t *decoder = calloc(1, sizeof(*decoder));
  if (!decoder) {
    return NULL;
  }

  decoder->format = config->format;

  if (codec_is_alac(config->format.codec)) {
    decoder->kind = AUDIO_DECODER_ALAC;
    build_alac_magic_cookie(decoder->alac_magic_cookie, &config->format);

    esp_alac_dec_cfg_t alac_cfg = {.codec_spec_info =
                                       decoder->alac_magic_cookie,
                                   .spec_info_len = ALAC_MAGIC_COOKIE_SIZE};

    esp_audio_err_t err =
        esp_alac_dec_open(&alac_cfg, sizeof(alac_cfg), &decoder->alac_decoder);
    if (err != ESP_AUDIO_ERR_OK) {
      ESP_LOGE(TAG, "Failed to open ALAC decoder: %d", err);
      decoder->alac_decoder = NULL;
      decoder->kind = AUDIO_DECODER_NONE;
    }
  } else if (codec_is_aac(config->format.codec)) {
    decoder->kind = AUDIO_DECODER_AAC;

    esp_aac_dec_cfg_t aac_cfg = ESP_AAC_DEC_CONFIG_DEFAULT();
    aac_cfg.sample_rate = config->format.sample_rate;
    aac_cfg.channel = config->format.channels;
    aac_cfg.bits_per_sample =
        config->format.bits_per_sample ? config->format.bits_per_sample : 16;
    aac_cfg.no_adts_header = false;
    aac_cfg.aac_plus_enable = false;

    esp_audio_err_t err =
        esp_aac_dec_open(&aac_cfg, sizeof(aac_cfg), &decoder->aac_decoder);
    if (err != ESP_AUDIO_ERR_OK) {
      ESP_LOGE(TAG, "Failed to open AAC decoder: %d", err);
      decoder->aac_decoder = NULL;
      decoder->kind = AUDIO_DECODER_NONE;
    }
  } else if (strcmp(config->format.codec, "L16") == 0 ||
             strcmp(config->format.codec, "PCM") == 0) {
    decoder->kind = AUDIO_DECODER_PCM;
  } else {
    decoder->kind = AUDIO_DECODER_NONE;
  }

  return decoder;
}

void audio_decoder_destroy(audio_decoder_t *decoder) {
  if (!decoder) {
    return;
  }

  if (decoder->alac_decoder) {
    esp_alac_dec_close(decoder->alac_decoder);
    decoder->alac_decoder = NULL;
  }

  if (decoder->aac_decoder) {
    esp_aac_dec_close(decoder->aac_decoder);
    decoder->aac_decoder = NULL;
  }

  if (decoder->alac_scratch) {
    heap_caps_free(decoder->alac_scratch);
    decoder->alac_scratch = NULL;
    decoder->alac_scratch_bytes = 0;
  }

  if (decoder->aac_frame_buffer) {
    free(decoder->aac_frame_buffer);
    decoder->aac_frame_buffer = NULL;
    decoder->aac_frame_buffer_size = 0;
  }

  free(decoder);
}

int audio_decoder_decode(audio_decoder_t *decoder, const uint8_t *input,
                         size_t input_len, int16_t *output,
                         size_t output_capacity_samples,
                         audio_decode_info_t *info) {
  if (!decoder || !input || !output || output_capacity_samples == 0) {
    return -1;
  }

  int channels = decoder->format.channels;
  if (channels <= 0) {
    channels = MAX_FALLBACK_CHANNELS;
  }

  if (decoder->kind == AUDIO_DECODER_PCM) {
    size_t decoded_samples = input_len / (channels * sizeof(int16_t));
    if (decoded_samples > output_capacity_samples) {
      decoded_samples = output_capacity_samples;
    }

    const int16_t *src = (const int16_t *)input;
    for (size_t i = 0; i < decoded_samples * channels; i++) {
      output[i] = ntohs(src[i]);
    }

    if (info) {
      info->channels = channels;
    }
    return (int)decoded_samples;
  }

  if (decoder->kind == AUDIO_DECODER_ALAC) {
    if (!decoder->alac_decoder) {
      return -1;
    }

    const int alac_channels =
        channels > 0
            ? channels
            : (decoder->format.channels > 0 ? decoder->format.channels
                                            : MAX_FALLBACK_CHANNELS);
    const size_t scratch_want = (size_t)output_capacity_samples *
                                (size_t)alac_channels * sizeof(uint32_t);
    if (decoder->alac_scratch_bytes < scratch_want &&
        !alac_scratch_reserve(decoder, scratch_want)) {
      return -1;
    }

    esp_audio_dec_in_raw_t raw = {.buffer = (uint8_t *)input,
                                  .len = (uint32_t)input_len,
                                  .consumed = 0,
                                  .frame_recover = ESP_AUDIO_DEC_RECOVERY_NONE};
    esp_audio_dec_out_frame_t frame = {.buffer = decoder->alac_scratch,
                                       .len = (uint32_t)decoder->alac_scratch_bytes,
                                       .decoded_size = 0};
    esp_audio_dec_info_t dec_info = {0};

    esp_audio_err_t err =
        esp_alac_dec_decode(decoder->alac_decoder, &raw, &frame, &dec_info);
    if (err != ESP_AUDIO_ERR_OK) {
      alac_log_decode_error(err, &frame, &dec_info);
      return -1;
    }

    int dec_channels = dec_info.channel > 0 ? dec_info.channel : alac_channels;
    if (dec_channels <= 0) {
      dec_channels = MAX_FALLBACK_CHANNELS;
    }

    // ALAC frames carry no header, so the sample width only exists in the magic
    // cookie the decoder was opened with.  dec_info.frame_size comes back as 0
    // for this codec, so the bit depth is the only reliable source here.
    const size_t bit_depth =
        dec_info.bits_per_sample > 0
            ? dec_info.bits_per_sample
            : (decoder->alac_magic_cookie[5] > 0
                   ? decoder->alac_magic_cookie[5]
                   : 16U);
    size_t bytes_per_sample =
        bit_depth > 16U ? (bit_depth + 7U) / 8U : sizeof(int16_t);
    if (bytes_per_sample > sizeof(uint32_t)) {
      bytes_per_sample = sizeof(uint32_t);
    }
    // `esp_alac_dec` returns frame_size = 0, so there is no frame count to
    // cross-check against.  What can still be checked is that the byte count
    // is a whole number of interleaved samples: if it is not, the width read
    // from the cookie disagrees with what the codec wrote, and folding it on
    // would only produce noise.
    const size_t stride = bytes_per_sample * (size_t)dec_channels;
    if (stride == 0U || frame.decoded_size % stride != 0U) {
      ESP_LOGW(TAG,
               "ALAC width mismatch: wrote %u B, %u B/sample, %d ch "
               "(bits=%u)",
               (unsigned)frame.decoded_size, (unsigned)bytes_per_sample,
               dec_channels, (unsigned)bit_depth);
      return -1;
    }

    // Never read past what the codec wrote, and never write past the caller's
    // int16 buffer.
    size_t sample_count = frame.decoded_size / bytes_per_sample;
    const size_t output_capacity_total =
        output_capacity_samples * (size_t)dec_channels;
    if (sample_count > output_capacity_total) {
      sample_count = output_capacity_total;
    }

    // The codec writes native little-endian PCM: before this scratch existed the
    // int16 slot was handed straight to esp_alac_dec_decode() and played as is,
    // so byte 0 is the LSB.  The int16 view is therefore the *top* two bytes of
    // each sample: 16-bit drops through untouched, 24/32-bit lose the low bytes.
    const uint8_t *src = decoder->alac_scratch;
    switch (bytes_per_sample) {
      case 2:
        memcpy(output, src, sample_count * sizeof(int16_t));
        break;
      case 3:
        for (size_t i = 0; i < sample_count; i++) {
          output[i] = (int16_t)(((uint16_t)src[3 * i + 1] << 8) | src[3 * i + 2]);
        }
        break;
      case 4:
        for (size_t i = 0; i < sample_count; i++) {
          output[i] = (int16_t)(((uint16_t)src[4 * i + 2] << 8) | src[4 * i + 3]);
        }
        break;
      default:
        alac_log_decode_error(ESP_AUDIO_ERR_FAIL, &frame, &dec_info);
        return -1;
    }

    alac_log_first_frame(bytes_per_sample, &frame, &dec_info, src,
                         frame.decoded_size);

    size_t decoded_samples = sample_count / (size_t)dec_channels;
    if (decoded_samples > output_capacity_samples) {
      decoded_samples = output_capacity_samples;
    }

    if (info) {
      info->channels = dec_channels;
    }
    return (int)decoded_samples;
  }

  if (decoder->kind == AUDIO_DECODER_AAC) {
    if (!decoder->aac_decoder) {
      return -1;
    }

    const uint8_t *decode_data = input;
    size_t decode_len = input_len;

    if (!aac_has_adts_header(input, input_len)) {
      size_t needed = input_len + ADTS_HEADER_LEN;
      if (!decoder->aac_frame_buffer ||
          decoder->aac_frame_buffer_size < needed) {
        uint8_t *new_buf = realloc(decoder->aac_frame_buffer, needed);
        if (!new_buf) {
          return -1;
        }
        decoder->aac_frame_buffer = new_buf;
        decoder->aac_frame_buffer_size = needed;
      }

      build_adts_header(decoder->aac_frame_buffer, input_len,
                        decoder->format.sample_rate, decoder->format.channels);
      memcpy(decoder->aac_frame_buffer + ADTS_HEADER_LEN, input, input_len);
      decode_data = decoder->aac_frame_buffer;
      decode_len = needed;
    }

    esp_audio_dec_in_raw_t raw = {.buffer = (uint8_t *)decode_data,
                                  .len = (uint32_t)decode_len,
                                  .consumed = 0,
                                  .frame_recover = ESP_AUDIO_DEC_RECOVERY_NONE};
    esp_audio_dec_out_frame_t frame = {
        .buffer = (uint8_t *)output,
        .len = (uint32_t)(output_capacity_samples * channels * sizeof(int16_t)),
        .decoded_size = 0};
    esp_audio_dec_info_t dec_info = {0};

    esp_audio_err_t err =
        esp_aac_dec_decode(decoder->aac_decoder, &raw, &frame, &dec_info);
    if (err != ESP_AUDIO_ERR_OK) {
      ESP_LOGW(TAG, "AAC decode error %d — resetting decoder", err);
      aac_decoder_reset(decoder);
      return -1;
    }

    int dec_channels = dec_info.channel > 0 ? dec_info.channel : channels;
    if (dec_channels <= 0) {
      dec_channels = MAX_FALLBACK_CHANNELS;
    }

    size_t decoded_samples =
        frame.decoded_size / (dec_channels * sizeof(int16_t));
    if (decoded_samples > output_capacity_samples) {
      decoded_samples = output_capacity_samples;
    }

    if (info) {
      info->channels = dec_channels;
    }
    return (int)decoded_samples;
  }

  return -1;
}

bool audio_decoder_is_aac(const audio_decoder_t *decoder) {
  return decoder && decoder->kind == AUDIO_DECODER_AAC;
}

bool audio_decoder_is_alac(const audio_decoder_t *decoder) {
  return decoder && decoder->kind == AUDIO_DECODER_ALAC;
}
