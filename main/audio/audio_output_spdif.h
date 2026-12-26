// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * @file audio_output_spdif.h
 * @brief The S/PDIF backend, for a board config with "output": "spdif".
 *
 * audio_output.c hands each of these over from its audio_output_ namesake;
 * nothing else calls them. What S/PDIF lacks (a stop, sinks that write PCM,
 * routing, per-output delay) audio_output.c answers itself.
 */

#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

esp_err_t spdif_output_init(int dout_gpio);
void spdif_output_start(void);
void spdif_output_flush(void);
void spdif_output_set_source_rate(int rate);
int spdif_output_get_source_rate(void);
uint32_t spdif_output_get_hardware_latency_us(void);
bool spdif_output_get_pipeline_us(int64_t *now_us, uint32_t *pipeline_us);
uint32_t spdif_output_get_underruns(void);
uint32_t spdif_output_get_fifo_frames(void);
