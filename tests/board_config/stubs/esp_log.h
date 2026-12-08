/* Host stand-in for ESP-IDF's esp_log.h: logs go to stdout. */
#pragma once
#include <stdio.h>
#define ESP_LOG_(level, tag, fmt, ...)                                         \
  printf("%s %s: " fmt "\n", level, tag, ##__VA_ARGS__)
#define ESP_LOGE(tag, fmt, ...) ESP_LOG_("E", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) ESP_LOG_("W", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) ESP_LOG_("I", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGD(tag, fmt, ...) ((void)0)
