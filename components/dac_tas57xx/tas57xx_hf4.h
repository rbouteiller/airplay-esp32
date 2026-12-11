// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * HybridFlow 4 (mono) parameter map for the TAS5754M.
 *
 * HF4 mixes the stereo input to one channel and runs it through three biquads,
 * the bass enhancers and dynamic bass, then five more biquads, a 3-band
 * compander, the smooth clipper and a volume (SLAU577A §8). It is what a
 * bridged (PBTL) amplifier runs.
 *
 * Only the two EQ chains are mapped so far, from PurePath captures at 44.1 and
 * 48 kHz. Everything else stays as the flow image carries it.
 */
#pragma once

#include "tas57xx_cram.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Biquads ahead of the dynamic bass, where a subwoofer's band limits go. */
#define TAS57XX_HF4_PRE_BANDS 3
/** Biquads after the dynamic bass: the driver and room correction. */
#define TAS57XX_HF4_POST_BANDS 5

/** Program one pre-DBE band. */
esp_err_t tas57xx_hf4_set_pre_band(const tas57xx_cram_sink_t *sink, int band,
                                   const tas57xx_bq_t *bq,
                                   uint32_t sample_rate_hz);

/** Program one post-DBE band. */
esp_err_t tas57xx_hf4_set_post_band(const tas57xx_cram_sink_t *sink, int band,
                                    const tas57xx_bq_t *bq,
                                    uint32_t sample_rate_hz);

#define TAS57XX_HF4_CONFIG_MAGIC   0x48463445u /* "HF4E" */
#define TAS57XX_HF4_CONFIG_VERSION 1u

/**
 * Every tunable parameter of the flow that is mapped, in one blob. As for
 * HF1, coefficient RAM cannot be read back off a running DSP, so this is what
 * the tuning is edited through, and the flow image is the fallback.
 */
typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t sample_rate_hz; /**< rate the flow was designed for */

  tas57xx_bq_t pre[TAS57XX_HF4_PRE_BANDS];
  tas57xx_bq_t post[TAS57XX_HF4_POST_BANDS];
} tas57xx_hf4_config_t;

/** Fill in a neutral tuning: every band passes audio through untouched. */
void tas57xx_hf4_defaults(tas57xx_hf4_config_t *cfg);

/** Range-check a whole config without writing anything. */
esp_err_t tas57xx_hf4_validate(const tas57xx_hf4_config_t *cfg);

/**
 * Recover the tuning a flow image carries. Biquads come back as
 * TAS57XX_BQ_CUSTOM, as for HF1: the response is exact, the shape is not
 * stored.
 */
esp_err_t tas57xx_hf4_read(const uint8_t *img, size_t size,
                           uint32_t sample_rate_hz, tas57xx_hf4_config_t *cfg);

/**
 * Write a whole tuning to a live device or into a flow image, as one swap of
 * the coefficient banks or not at all.
 */
esp_err_t tas57xx_hf4_apply(tas57xx_cram_sink_t *sink,
                            const tas57xx_hf4_config_t *cfg);

#ifdef __cplusplus
}
#endif
