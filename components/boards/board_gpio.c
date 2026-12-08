// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file board_gpio.c
 * @brief Plain GPIO control lines: mute, DAC power-down, amp enable.
 */

#include "board_internal.h"

#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "hal/gpio_ll.h"
#include "soc/gpio_struct.h"

static const char TAG[] = "board_gpio";

/* Read by __wrap_abort(), which must not depend on anything else working. */
static DRAM_ATTR int s_mute_pin = -1;
static DRAM_ATTR int s_mute_level = 0;

static esp_err_t output(uint64_t mask) {
  gpio_config_t cfg = {
      .pin_bit_mask = mask,
      .mode = GPIO_MODE_OUTPUT,
      .pull_up_en = GPIO_PULLUP_DISABLE,
      .pull_down_en = GPIO_PULLDOWN_DISABLE,
      .intr_type = GPIO_INTR_DISABLE,
  };
  return gpio_config(&cfg);
}

esp_err_t board_mute_init(int pin, bool active_high) {
  if (pin < 0) {
    return ESP_OK;
  }
  ESP_RETURN_ON_ERROR(output(1ULL << pin), TAG, "mute GPIO %d", pin);
  gpio_set_level(pin, active_high ? 0 : 1); // released
  s_mute_level = active_high ? 1 : 0;
  s_mute_pin = pin;
  ESP_LOGI(TAG, "Mute GPIO %d released (active %s)", pin,
           active_high ? "high" : "low");
  return ESP_OK;
}

void board_mute_assert(void) {
  if (s_mute_pin >= 0) {
    gpio_set_level(s_mute_pin, s_mute_level);
  }
}

esp_err_t board_pdn_cycle(const int pdn[2]) {
  uint64_t mask = 0;
  for (int i = 0; i < 2; i++) {
    if (pdn[i] >= 0) {
      mask |= 1ULL << pdn[i];
    }
  }
  if (mask == 0) {
    return ESP_OK;
  }
  ESP_RETURN_ON_ERROR(output(mask), TAG, "DAC PDN GPIOs");
  // A soft reset (OTA, esp_restart) leaves the DAC powered with stale state,
  // so pulse PDN low rather than simply driving it high: skipping the pulse
  // can leave the chip silent until the board is unplugged.
  for (int i = 0; i < 2; i++) {
    if (pdn[i] >= 0) {
      gpio_set_level(pdn[i], 0);
    }
  }
  vTaskDelay(pdMS_TO_TICKS(10)); // TAS58xx: PDN low for at least 6 ms
  for (int i = 0; i < 2; i++) {
    if (pdn[i] >= 0) {
      gpio_set_level(pdn[i], 1);
    }
  }
  vTaskDelay(pdMS_TO_TICKS(10)); // ~5 ms before it accepts I2C traffic
  ESP_LOGI(TAG, "DAC PDN cycled (pdn=%d, pdn2=%d)", pdn[0], pdn[1]);
  return ESP_OK;
}

/* ---- A DAC whose only control is an enable pin ---- */

static esp_err_t enable_pin_init(void *i2c_bus) {
  (void)i2c_bus;
  int pin = dac_hw()->enable_gpio;
  if (pin < 0) {
    return ESP_OK;
  }
  ESP_RETURN_ON_ERROR(output(1ULL << pin), TAG, "DAC enable GPIO %d", pin);
  gpio_set_level(pin, 0); // muted until something plays
  ESP_LOGI(TAG, "DAC enable GPIO %d initialized (muted)", pin);
  return ESP_OK;
}

static void enable_pin_set_power_mode(dac_power_mode_t mode) {
  int pin = dac_hw()->enable_gpio;
  if (pin >= 0) {
    gpio_set_level(pin, mode == DAC_POWER_ON ? 1 : 0);
  }
}

// No output_delay_q4. The MAX98357A datasheet (19-6779 Rev 7, "DAC Digital
// Filters" and Table 4) lists the filter's cutoffs but no group delay. The
// Amped boards put a PCM5100A in front of their amplifier, so leaving it NULL
// lets the board config's plain-DAC preset apply.
const dac_ops_t board_enable_pin_dac_ops = {
    .init = enable_pin_init,
    .set_power_mode = enable_pin_set_power_mode,
};

/* ---- Mute on a panic ----
 *
 * Linked with -Wl,--wrap=abort (components/boards/CMakeLists.txt): every
 * abort(), panics included, silences the amplifier before the chip resets,
 * rather than leaving it to play whatever the I2S lines settle at. */
void IRAM_ATTR __wrap_abort(void) {
  if (s_mute_pin >= 0) {
    gpio_ll_set_level(&GPIO, (uint32_t)s_mute_pin, (uint32_t)s_mute_level);
  }
  extern void __real_abort(void) __attribute__((noreturn));
  __real_abort();
}
