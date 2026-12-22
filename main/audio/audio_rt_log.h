// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * Logging from the I2S playback task without touching the console.
 *
 * ESP_LOGx writes to the console under its lock: at 115200 baud a 200-byte
 * status line holds the caller for ~17 ms, longer when another task is mid
 * burst (a skip or a volume sweep logs a dozen lines), and the playback task
 * only has the DMA ring (tens of ms) to spare before the DAC runs dry.  Here
 * the caller only formats into a queue slot; a low-priority task on core 0
 * does the printing.  A full queue drops the line rather than wait.
 */

#include <stdint.h>

/** Create the queue and the printing task.  Idempotent; not for the RT path. */
void audio_rt_log_init(void);

/** Format and queue one INFO line.  Never blocks. */
void audio_rt_logi(const char *tag, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/** Lines dropped because the queue was full (or not yet created). */
uint32_t audio_rt_log_dropped(void);
