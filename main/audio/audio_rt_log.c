// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "audio_rt_log.h"

#include <stdarg.h>
#include <stdio.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#define RT_LOG_DEPTH 8
#define RT_LOG_LINE  256

typedef struct {
  const char *tag; /* string literal: lives forever */
  char line[RT_LOG_LINE];
} rt_log_item_t;

static QueueHandle_t s_queue;
static portMUX_TYPE s_init_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_init_started;
static volatile uint32_t s_dropped;

static void rt_log_task(void *arg) {
  (void)arg;
  rt_log_item_t item;
  for (;;) {
    if (xQueueReceive(s_queue, &item, portMAX_DELAY) == pdTRUE) {
      ESP_LOGI(item.tag, "%s", item.line);
    }
  }
}

void audio_rt_log_init(void) {
  portENTER_CRITICAL(&s_init_lock);
  const bool first = !s_init_started;
  s_init_started = true;
  portEXIT_CRITICAL(&s_init_lock);
  if (!first) {
    return;
  }
  QueueHandle_t q = xQueueCreate(RT_LOG_DEPTH, sizeof(rt_log_item_t));
  if (!q) {
    ESP_LOGW("rt_log", "queue not created; RT status lines disabled");
    return;
  }
  /* Publish the queue only once the task that drains it exists. */
  if (xTaskCreatePinnedToCore(rt_log_task, "rt_log", 3072, NULL, 2, NULL, 0) !=
      pdPASS) {
    vQueueDelete(q);
    ESP_LOGW("rt_log", "task not created; RT status lines disabled");
    return;
  }
  __atomic_store_n(&s_queue, q, __ATOMIC_RELEASE);
}

void audio_rt_logi(const char *tag, const char *fmt, ...) {
  QueueHandle_t q = __atomic_load_n(&s_queue, __ATOMIC_ACQUIRE);
  if (!q) {
    s_dropped++;
    return;
  }
  rt_log_item_t item;
  item.tag = tag;
  va_list args;
  va_start(args, fmt);
  vsnprintf(item.line, sizeof(item.line), fmt, args);
  // The analyzer doesn't model Xtensa's struct va_list as set by va_start.
  // NOLINTNEXTLINE(clang-analyzer-valist.Uninitialized)
  va_end(args);
  if (xQueueSend(q, &item, 0) != pdTRUE) {
    s_dropped++;
  }
}

uint32_t audio_rt_log_dropped(void) {
  return s_dropped;
}
