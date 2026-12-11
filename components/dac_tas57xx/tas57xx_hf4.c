// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "tas57xx_hf4.h"

#include "esp_log.h"
#include <string.h>

static const char *TAG = "tas57xx_hf4";

/* Located by designing PurePath's own settings and finding them, bit-exact,
 * in captures at 44.1 and 48 kHz (tests/tas57xx_bq). Both chains are
 * numerator first, like HF1's EQ. */
static const int hf4_pre_slots[TAS57XX_HF4_PRE_BANDS] = {220, 225, 230};
static const int hf4_post_slots[TAS57XX_HF4_POST_BANDS] = {85, 90, 95, 100,
                                                           105};

static esp_err_t hf4_write_band(const tas57xx_cram_sink_t *sink, int word,
                                const tas57xx_bq_t *bq,
                                uint32_t sample_rate_hz) {
  int32_t c[TAS57XX_BQ_WORDS];
  float makeup = tas57xx_bq_pack(bq, sample_rate_hz, TAS57XX_BQ_NUM_FIRST, c);
  if (makeup < -0.01f) {
    ESP_LOGD(TAG, "word %d needs %.2f dB of make-up gain", word, -makeup);
  }
  return tas57xx_cram_write(sink, word, c, TAS57XX_BQ_WORDS);
}

esp_err_t tas57xx_hf4_set_pre_band(const tas57xx_cram_sink_t *sink, int band,
                                   const tas57xx_bq_t *bq,
                                   uint32_t sample_rate_hz) {
  if (band < 0 || band >= TAS57XX_HF4_PRE_BANDS || !bq) {
    return ESP_ERR_INVALID_ARG;
  }
  return hf4_write_band(sink, hf4_pre_slots[band], bq, sample_rate_hz);
}

esp_err_t tas57xx_hf4_set_post_band(const tas57xx_cram_sink_t *sink, int band,
                                    const tas57xx_bq_t *bq,
                                    uint32_t sample_rate_hz) {
  if (band < 0 || band >= TAS57XX_HF4_POST_BANDS || !bq) {
    return ESP_ERR_INVALID_ARG;
  }
  return hf4_write_band(sink, hf4_post_slots[band], bq, sample_rate_hz);
}

void tas57xx_hf4_defaults(tas57xx_hf4_config_t *cfg) {
  if (!cfg) {
    return;
  }
  memset(cfg, 0, sizeof(*cfg));
  cfg->magic = TAS57XX_HF4_CONFIG_MAGIC;
  cfg->version = TAS57XX_HF4_CONFIG_VERSION;
  cfg->sample_rate_hz = 44100;

  const tas57xx_bq_t flat = {.type = TAS57XX_BQ_BYPASS,
                             .subtype = TAS57XX_BQ_SUB_BUTTERWORTH_2,
                             .freq_hz = 1000.0f,
                             .q = 0.707f};
  for (int i = 0; i < TAS57XX_HF4_PRE_BANDS; i++) {
    cfg->pre[i] = flat;
  }
  for (int i = 0; i < TAS57XX_HF4_POST_BANDS; i++) {
    cfg->post[i] = flat;
  }
}

static void hf4_keep(esp_err_t *first, esp_err_t err, const char *what) {
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "%s rejected: %s", what, esp_err_to_name(err));
    if (*first == ESP_OK) {
      *first = err;
    }
  }
}

esp_err_t tas57xx_hf4_validate(const tas57xx_hf4_config_t *cfg) {
  tas57xx_cram_sink_t sink = {.dry_run = true};
  return tas57xx_hf4_apply(&sink, cfg);
}

static void hf4_read_bq(const uint8_t *img, size_t size, int word,
                        uint32_t sample_rate_hz, tas57xx_bq_t *bq) {
  int32_t s[TAS57XX_BQ_WORDS];
  if (tas57xx_cram_read_image(img, size, word, s, TAS57XX_BQ_WORDS) == ESP_OK) {
    tas57xx_bq_unpack(s, TAS57XX_BQ_NUM_FIRST, sample_rate_hz, bq);
  }
}

esp_err_t tas57xx_hf4_read(const uint8_t *img, size_t size,
                           uint32_t sample_rate_hz, tas57xx_hf4_config_t *cfg) {
  if (!img || !cfg || size < 2) {
    return ESP_ERR_INVALID_ARG;
  }
  tas57xx_hf4_defaults(cfg);
  cfg->sample_rate_hz = sample_rate_hz;
  for (int i = 0; i < TAS57XX_HF4_PRE_BANDS; i++) {
    hf4_read_bq(img, size, hf4_pre_slots[i], sample_rate_hz, &cfg->pre[i]);
  }
  for (int i = 0; i < TAS57XX_HF4_POST_BANDS; i++) {
    hf4_read_bq(img, size, hf4_post_slots[i], sample_rate_hz, &cfg->post[i]);
  }
  return ESP_OK;
}

esp_err_t tas57xx_hf4_apply(tas57xx_cram_sink_t *sink,
                            const tas57xx_hf4_config_t *cfg) {
  if (!sink || !cfg) {
    return ESP_ERR_INVALID_ARG;
  }
  if (cfg->magic != TAS57XX_HF4_CONFIG_MAGIC ||
      cfg->version != TAS57XX_HF4_CONFIG_VERSION) {
    return ESP_ERR_INVALID_VERSION;
  }
  const uint32_t fs = cfg->sample_rate_hz;
  esp_err_t first = tas57xx_cram_begin(sink);
  if (first != ESP_OK) {
    return first;
  }
  for (int i = 0; i < TAS57XX_HF4_PRE_BANDS; i++) {
    hf4_keep(&first, tas57xx_hf4_set_pre_band(sink, i, &cfg->pre[i], fs),
             "pre-DBE EQ");
  }
  for (int i = 0; i < TAS57XX_HF4_POST_BANDS; i++) {
    hf4_keep(&first, tas57xx_hf4_set_post_band(sink, i, &cfg->post[i], fs),
             "post-DBE EQ");
  }
  // A half-written tuning is worse than none: one swap, or nothing.
  if (first != ESP_OK) {
    tas57xx_cram_abort(sink);
    return first;
  }
  return tas57xx_cram_commit(sink);
}
