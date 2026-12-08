// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file board_monitor.c
 * @brief Amplifier fault and headphone-jack lines.
 *
 * Both lines are active low. Their ISRs only notify a task, which does the
 * I2C work: a fault mutes the speakers and lights the error LED until it
 * clears, a headphone turns the speakers off while it is in, and the
 * speakers come back only when neither holds them off.
 */

#include "board_internal.h"

#include "board_utils.h"
#include "dac.h"
#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led.h"
#include "hal/gpio_types.h"

#ifdef CONFIG_DAC_TAS58XX
#include "dac_tas58xx.h"
#endif

static const char TAG[] = "board_monitor";

#define NOTIFY_FAULT     (1 << 0)
#define NOTIFY_CLEAR     (1 << 1)
#define NOTIFY_JACK      (1 << 2)
#define JACK_DEBOUNCE_MS 200
#define TASK_STACK       4096
#define TASK_PRIORITY    5

static TaskHandle_t s_task;
static int s_fault_pin = -1;
static int s_jack_pin = -1;
static bool s_tas58xx;
static bool s_fault_active;
static bool s_headphone_in;

static void IRAM_ATTR fault_isr(void *arg) {
  (void)arg;
  BaseType_t woken = pdFALSE;
  uint32_t bit = gpio_get_level(s_fault_pin) == 0 ? NOTIFY_FAULT : NOTIFY_CLEAR;
  if (s_task) {
    xTaskNotifyFromISR(s_task, bit, eSetBits, &woken);
  }
  portYIELD_FROM_ISR(woken);
}

static void IRAM_ATTR jack_isr(void *arg) {
  (void)arg;
  BaseType_t woken = pdFALSE;
  if (s_task) {
    xTaskNotifyFromISR(s_task, NOTIFY_JACK, eSetBits, &woken);
  }
  portYIELD_FROM_ISR(woken);
}

/* Is the fault line telling of a real fault? */
static bool fault_is_real(void) {
#ifdef CONFIG_DAC_TAS58XX
  if (s_tas58xx) {
    char why[160];
    if (dac_tas58xx_fault_report(why, sizeof(why))) {
      ESP_LOGW(TAG, "Speaker fault (%s) — muting output", why);
      return true;
    }
    /* FAULTZ is one line for every fault the part has, and it drops when the
     * I2S clocks stop — the end of every track. Clearing lets it release so
     * the next assertion is a fresh edge. */
    ESP_LOGI(TAG, "Fault line asserted (%s)", why[0] ? why : "nothing latched");
    dac_tas58xx_fault_clear();
    return false;
  }
#endif
  ESP_LOGW(TAG, "Speaker fault — muting output");
  return true;
}

static void monitor_task(void *arg) {
  (void)arg;
  uint32_t bits;
  for (;;) {
    if (xTaskNotifyWait(0, UINT32_MAX, &bits, portMAX_DELAY) != pdTRUE) {
      continue;
    }
    if ((bits & NOTIFY_FAULT) && !s_fault_active && fault_is_real()) {
      s_fault_active = true;
      dac_enable_speaker(false);
      led_set_error(true);
    }
    if ((bits & NOTIFY_CLEAR) && s_fault_active) {
      s_fault_active = false;
      ESP_LOGI(TAG, "Speaker fault cleared");
      if (!s_headphone_in) {
        dac_enable_speaker(true);
      }
      led_set_error(false);
    }
    if ((bits & NOTIFY_JACK) && s_jack_pin >= 0) {
      vTaskDelay(pdMS_TO_TICKS(JACK_DEBOUNCE_MS));
      bool in = gpio_get_level(s_jack_pin) == 0;
      if (in != s_headphone_in) {
        s_headphone_in = in;
        ESP_LOGI(TAG, "Headphone %s — speakers %s", in ? "in" : "out",
                 in ? "off" : "on");
        if (in) {
          dac_enable_speaker(false);
        } else if (!s_fault_active) {
          dac_enable_speaker(true);
        }
      }
    }
  }
}

static esp_err_t watch(int pin, gpio_isr_t isr) {
  if (!GPIO_IS_VALID_GPIO(pin)) {
    return ESP_ERR_INVALID_ARG;
  }
  // A pad that can drive an output has a pull-up; an input-only one (GPIO
  // 34-39 on the ESP32) has none and needs a resistor on the board. Enabling
  // it where it exists keeps a board without that resistor from reading a
  // floating line as a permanent fault.
  gpio_config_t cfg = {
      .pin_bit_mask = 1ULL << pin,
      .mode = GPIO_MODE_INPUT,
      .pull_up_en = GPIO_IS_VALID_OUTPUT_GPIO(pin) ? GPIO_PULLUP_ENABLE
                                                   : GPIO_PULLUP_DISABLE,
      .pull_down_en = GPIO_PULLDOWN_DISABLE,
      .intr_type = GPIO_INTR_ANYEDGE,
  };
  ESP_RETURN_ON_ERROR(gpio_config(&cfg), TAG, "GPIO %d", pin);
  return gpio_isr_handler_add(pin, isr, NULL);
}

esp_err_t board_monitor_start(int fault_pin, int jack_pin, bool tas58xx) {
  if (fault_pin < 0 && jack_pin < 0) {
    return ESP_OK;
  }
  s_tas58xx = tas58xx;
  ESP_RETURN_ON_ERROR(board_gpio_isr_init(), TAG, "GPIO ISR service");
  if (s_task == NULL && xTaskCreate(monitor_task, "board_mon", TASK_STACK, NULL,
                                    TASK_PRIORITY, &s_task) != pdPASS) {
    return ESP_ERR_NO_MEM;
  }
  if (fault_pin >= 0) {
    s_fault_pin = fault_pin;
    ESP_RETURN_ON_ERROR(watch(fault_pin, fault_isr), TAG, "fault line");
    if (gpio_get_level(fault_pin) == 0) {
      ESP_LOGW(TAG, "Fault line already asserted at startup");
      xTaskNotify(s_task, NOTIFY_FAULT, eSetBits);
    }
    ESP_LOGI(TAG, "Speaker fault detection on GPIO %d", fault_pin);
  }
  if (jack_pin >= 0) {
    s_jack_pin = jack_pin;
    ESP_RETURN_ON_ERROR(watch(jack_pin, jack_isr), TAG, "jack line");
    if (gpio_get_level(jack_pin) == 0) {
      xTaskNotify(s_task, NOTIFY_JACK, eSetBits);
    }
    ESP_LOGI(TAG, "Headphone jack detection on GPIO %d", jack_pin);
  }
  return ESP_OK;
}

void board_monitor_stop(void) {
  if (s_fault_pin >= 0) {
    gpio_isr_handler_remove(s_fault_pin);
    s_fault_pin = -1;
  }
  if (s_jack_pin >= 0) {
    gpio_isr_handler_remove(s_jack_pin);
    s_jack_pin = -1;
  }
  if (s_task) {
    vTaskDelete(s_task);
    s_task = NULL;
  }
  s_fault_active = false;
  s_headphone_in = false;
}
