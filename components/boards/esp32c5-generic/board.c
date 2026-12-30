// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file board.c
 * @brief ESP32-C5 generic board implementation
 *
 * Shared by every ESP32-C5 layout (Seeed XIAO ESP32-C5, ESP32-C5-WROOM-1
 * modules, or a hand-wired C5 with an external I2S DAC). No board-specific
 * initialization is required: the pins all come from Kconfig, and the reported
 * identity comes from CONFIG_BOARD_C5_NAME / CONFIG_BOARD_C5_DESC.
 */

#include "iot_board.h"

#include "esp_log.h"

static const char TAG[] = "ESP32-C5";

static bool s_board_initialized = false;

const char *iot_board_get_info(void) {
  return BOARD_NAME;
}

bool iot_board_is_init(void) {
  return s_board_initialized;
}

board_res_handle_t iot_board_get_handle(int id) {
  (void)id;
  return NULL;
}

esp_err_t iot_board_init(void) {
  if (s_board_initialized) {
    ESP_LOGW(TAG, "Board already initialized");
    return ESP_OK;
  }

  s_board_initialized = true;
  ESP_LOGI(TAG, "%s initialized (no board-specific init needed)", BOARD_NAME);
  return ESP_OK;
}

esp_err_t iot_board_deinit(void) {
  s_board_initialized = false;
  return ESP_OK;
}
