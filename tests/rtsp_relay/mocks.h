// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* Host stand-ins for the ESP-IDF pieces the MediaRemote relay uses: a mutex
 * that checks it is never taken twice, printf logging, malloc and a random
 * source. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef int esp_err_t;
#define ESP_OK   0
#define ESP_FAIL (-1)

#define ESP_LOGE(tag, fmt, ...) printf("E %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) printf("W %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) printf("I %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGD(tag, fmt, ...) printf("D %s: " fmt "\n", tag, ##__VA_ARGS__)

#define MALLOC_CAP_SPIRAM 0
#define MALLOC_CAP_8BIT   0
static inline void *heap_caps_malloc(size_t size, int caps) {
  (void)caps;
  return malloc(size);
}

static inline void *heap_caps_realloc(void *p, size_t size, int caps) {
  (void)caps;
  return realloc(p, size);
}

extern int64_t mock_time_us;
static inline int64_t esp_timer_get_time(void) {
  return mock_time_us;
}

static inline void esp_fill_random(void *buf, size_t len) {
  for (size_t i = 0; i < len; i++) {
    ((uint8_t *)buf)[i] = (uint8_t)rand();
  }
}

typedef int *SemaphoreHandle_t;
#define portMAX_DELAY 0
extern int mock_mutex_token, mock_locked;
static inline SemaphoreHandle_t xSemaphoreCreateMutex(void) {
  return &mock_mutex_token;
}
int xSemaphoreTake(SemaphoreHandle_t s, int ticks);
int xSemaphoreGive(SemaphoreHandle_t s);
