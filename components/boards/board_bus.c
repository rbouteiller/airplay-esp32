// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file board_bus.c
 * @brief I2C and SPI buses for the board core, and pins taken from UART0.
 */

#include "board_common.h"
#include "board_internal.h"

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_log.h"
#include "esp_rom_gpio.h"
#include "esp_rom_sys.h"
#include "soc/uart_pins.h"

static const char TAG[] = "board_bus";

void board_i2c_recover(int sda, int scl) {
  if (sda < 0 || scl < 0) {
    return;
  }
  gpio_config_t scl_cfg = {
      .pin_bit_mask = 1ULL << scl,
      .mode = GPIO_MODE_OUTPUT_OD,
      .pull_up_en = GPIO_PULLUP_ENABLE,
  };
  gpio_config(&scl_cfg);
  gpio_config_t sda_cfg = {
      .pin_bit_mask = 1ULL << sda,
      .mode = GPIO_MODE_INPUT,
      .pull_up_en = GPIO_PULLUP_ENABLE,
  };
  gpio_config(&sda_cfg);
  gpio_set_level(scl, 1);
  esp_rom_delay_us(5);

  if (gpio_get_level(sda) == 1) {
    return; // bus already idle
  }

  ESP_LOGW(TAG, "I2C SDA held low at boot — recovering the bus");
  for (int i = 0; i < 9 && gpio_get_level(sda) == 0; i++) {
    gpio_set_level(scl, 0);
    esp_rom_delay_us(5);
    gpio_set_level(scl, 1);
    esp_rom_delay_us(5);
  }

  // STOP condition: SDA rises while SCL is high.
  gpio_set_direction(sda, GPIO_MODE_OUTPUT_OD);
  gpio_set_level(sda, 0);
  esp_rom_delay_us(5);
  gpio_set_level(scl, 1);
  esp_rom_delay_us(5);
  gpio_set_level(sda, 1);
  esp_rom_delay_us(5);

  ESP_LOGI(TAG, "I2C bus recovery: SDA now %s",
           gpio_get_level(sda) ? "released" : "still stuck low");
}

esp_err_t board_i2c_bus_new(int sda, int scl, i2c_master_bus_handle_t *bus) {
  i2c_master_bus_config_t cfg = {
      .i2c_port = -1, // any free controller
      .sda_io_num = sda,
      .scl_io_num = scl,
      .clk_source = I2C_CLK_SRC_DEFAULT,
      .glitch_ignore_cnt = 7,
      .flags.enable_internal_pullup = true,
  };
  esp_err_t err = i2c_new_master_bus(&cfg, bus);
  if (err == ESP_OK) {
    ESP_LOGI(TAG, "I2C bus up: sda=%d, scl=%d", sda, scl);
  } else {
    ESP_LOGE(TAG, "I2C bus (sda=%d, scl=%d) failed: %s", sda, scl,
             esp_err_to_name(err));
  }
  return err;
}

esp_err_t board_spi_bus_init(int clk, int mosi, int miso) {
  spi_bus_config_t cfg = {
      .mosi_io_num = mosi,
      .miso_io_num = miso,
      .sclk_io_num = clk,
      .quadwp_io_num = -1,
      .quadhd_io_num = -1,
  };
  esp_err_t err = spi_bus_initialize(BOARD_SPI_HOST, &cfg, SPI_DMA_CH_AUTO);
  if (err == ESP_OK) {
    ESP_LOGI(TAG, "SPI bus up: clk=%d, mosi=%d, miso=%d", clk, mosi, miso);
  } else {
    ESP_LOGE(TAG, "SPI bus failed: %s", esp_err_to_name(err));
  }
  return err;
}

esp_err_t board_spi_bus_free(void) {
  return spi_bus_free(BOARD_SPI_HOST);
}

void board_release_uart0_pins(int a, int b) {
  const int uart[] = {U0TXD_GPIO_NUM, U0RXD_GPIO_NUM};
  const int pins[] = {a, b};
  for (size_t i = 0; i < 2; i++) {
    for (size_t j = 0; j < 2; j++) {
      if (pins[i] >= 0 && pins[i] == uart[j]) {
        ESP_LOGW(TAG, "GPIO %d is UART0's — detaching the serial console",
                 pins[i]);
        // gpio_reset_pin() resets only the IO_MUX; the UART signal stays
        // routed through the GPIO matrix. This clears both.
        esp_rom_gpio_pad_select_gpio(pins[i]);
      }
    }
  }
}
