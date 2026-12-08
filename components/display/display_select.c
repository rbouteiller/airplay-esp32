// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file display_select.c
 * @brief Picks the display driver the board config names.
 */

#include "display_internal.h"

#include "esp_log.h"
#include "sdkconfig.h"

static const char TAG[] = "display";

void display_init(void *bus) {
  const board_config_t *board = board_config_get();
  switch (board->display.driver) {
  case BOARD_DISPLAY_NONE:
    return;
  case BOARD_DISPLAY_ST7789:
#ifdef CONFIG_DISPLAY_TFT
    display_st7789_init(board, bus);
    return;
#else
    break;
#endif
  default:
#ifdef CONFIG_DISPLAY_OLED
    display_oled_init(board, bus);
    return;
#else
    break;
#endif
  }
  ESP_LOGW(TAG, "%s display configured, but its driver is not in this image",
           board_display_driver_name(board->display.driver));
}
