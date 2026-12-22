// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "log_detail.h"

#include "settings.h"

static const char *TAG = "log";

volatile bool g_log_detail;

void log_detail_init(void) {
  bool on = false;
  (void)settings_get_log_detail(&on);
  g_log_detail = on;
  if (on) {
    ESP_LOGI(TAG, "Detailed logs on");
  }
}

bool log_detail_set(bool on) {
  g_log_detail = on;
  ESP_LOGI(TAG, "Detailed logs %s", on ? "on" : "off");
  return settings_set_log_detail(on) == ESP_OK;
}
