#pragma once
/* Evaluated but never printed, so arguments only a log uses stay "used". */
static inline void esp_log_stub(const char *tag, const char *fmt, ...) {
  (void)tag;
  (void)fmt;
}
#define ESP_LOGE(tag, ...) esp_log_stub(tag, __VA_ARGS__)
#define ESP_LOGW(tag, ...) esp_log_stub(tag, __VA_ARGS__)
#define ESP_LOGI(tag, ...) esp_log_stub(tag, __VA_ARGS__)
#define ESP_LOGD(tag, ...) esp_log_stub(tag, __VA_ARGS__)
