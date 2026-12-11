#pragma once
#include "driver/i2c_master.h"
#include "esp_err.h"
static inline esp_err_t board_i2c_write(i2c_master_dev_handle_t h, uint8_t reg,
                                        const uint8_t *data, size_t len) {
  (void)h, (void)reg, (void)data, (void)len;
  return ESP_OK;
}
static inline esp_err_t board_i2c_read(i2c_master_dev_handle_t h, uint8_t reg,
                                       uint8_t *data, size_t len) {
  (void)h, (void)reg, (void)data, (void)len;
  return ESP_OK;
}
