// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * Detailed logs: diagnostic lines that help chase a problem but are noise
 * the rest of the time (every request a sender makes, the playout status
 * every second).  Off by default; switched on from the Logs page and kept
 * across restarts.  They print at INFO, so they need no change to the
 * firmware's log level.
 */

#include <stdbool.h>

#include "esp_log.h"

extern volatile bool g_log_detail;

/** Load the saved switch.  Call once settings are up. */
void log_detail_init(void);

/** Switch detailed logs on or off and save it. */
bool log_detail_set(bool on);

static inline bool log_detail_enabled(void) {
  return g_log_detail;
}

#define LOG_DETAIL(tag, fmt, ...)        \
  do {                                   \
    if (g_log_detail) {                  \
      ESP_LOGI(tag, fmt, ##__VA_ARGS__); \
    }                                    \
  } while (0)
