// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file support_waveshare_s3_lcd154.c
 * @brief What only the Waveshare ESP32-S3-Touch-LCD-1.54 has.
 *
 * The board config ("support": "waveshare-s3-lcd154") turns this on; the rest
 * of the board (ES8311 codec, ST7789 panel, buttons) is ordinary config. What
 * is left here is wired in copper and has no config: the battery power latch
 * (GPIO 2), the battery monitor (GPIO 1 ADC, GPIO 3 charge status), the audio
 * power switch on GPIO 7, and the CST816S touch controller on the codec's I2C
 * bus, whose interrupt and reset pins come from the config's "touch" section.
 */

#include "board_internal.h"

#include "driver/gpio.h"
#include "esp_adc/adc_cali.h"
#include "esp_adc/adc_cali_scheme.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_log.h"
#include "esp_lvgl_port.h"
#include "esp_sleep.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lvgl.h"

static const char TAG[] = "waveshare-s3-lcd154";

#define AUDIO_PWR_GPIO  ((gpio_num_t)7)
#define BAT_EN_GPIO     ((gpio_num_t)2)
#define BAT_CHG_GPIO    ((gpio_num_t)3) // CHG_STAT, active low = charging
#define BAT_ADC_CHANNEL ADC_CHANNEL_0   // GPIO1

// CST816S touch controller
#define CST816S_ADDR            0x15
#define CST816S_REG_GESTURE_ID  0x01
#define CST816S_REG_FINGER_NUM  0x02
#define CST816S_REG_XPOS_H      0x03
#define CST816S_REG_CHIP_STATUS 0xA7

// Touch orientation, matching the panel's swap + mirror
#define TOUCH_SWAP_XY  true
#define TOUCH_MIRROR_X true
#define TOUCH_MIRROR_Y false
#define TOUCH_WIDTH    240
#define TOUCH_HEIGHT   240

static adc_oneshot_unit_handle_t s_bat_adc;
static adc_cali_handle_t s_bat_cali;
static bool s_bat_calibrated;

static i2c_master_dev_handle_t s_cst816s;
static lv_indev_t *s_touch_indev;
static bool s_touch_deferred;

/* ---- Power latch ----
 *
 * The board powers up momentarily when KEY_PWR (GPIO5) is pressed; firmware
 * must drive BAT_EN high to hold the latch closed so the board keeps running
 * on battery after USB is removed. Driving it low powers the board off. */

static void power_latch_init(void) {
  // A prior power-off may have left the pin held low across deep sleep;
  // release the hold before re-driving it so the latch can close again.
  gpio_hold_dis(BAT_EN_GPIO);
  gpio_reset_pin(BAT_EN_GPIO);
  gpio_set_direction(BAT_EN_GPIO, GPIO_MODE_OUTPUT);
  gpio_set_level(BAT_EN_GPIO, 1);
  ESP_LOGI(TAG, "Battery power latch held (GPIO2 high)");
}

void waveshare_s3_lcd154_power_off(void) {
  ESP_LOGI(TAG, "Powering off — releasing battery latch (GPIO2 low)");
  gpio_set_level(BAT_EN_GPIO, 0);
  gpio_hold_en(BAT_EN_GPIO);
  gpio_deep_sleep_hold_en();

  // Halt the CPU in deep sleep so it stops drawing current and cannot
  // re-latch. On battery the rail now collapses and the board powers off
  // cleanly; on USB it stays asleep (screen off) until unplugged or reset.
  // Without this the rail sags just far enough to trip the brownout reset,
  // which reboots and re-drives the latch high.
  esp_deep_sleep_start();
}

/* ---- Battery monitor ----
 *
 * Ported from the Waveshare bsp_power_manager: the battery rail is read on
 * ADC1 channel 0 (GPIO1) through a divider, scaled by 3.0 as the reference
 * does. */

static void battery_init(void) {
  gpio_config_t chg_cfg = {
      .intr_type = GPIO_INTR_DISABLE,
      .mode = GPIO_MODE_INPUT,
      .pin_bit_mask = 1ULL << BAT_CHG_GPIO,
      .pull_up_en = GPIO_PULLUP_ENABLE,
      .pull_down_en = GPIO_PULLDOWN_DISABLE,
  };
  gpio_config(&chg_cfg);

  adc_oneshot_unit_init_cfg_t unit_cfg = {.unit_id = ADC_UNIT_1};
  if (adc_oneshot_new_unit(&unit_cfg, &s_bat_adc) != ESP_OK) {
    ESP_LOGW(TAG, "Battery ADC init failed");
    s_bat_adc = NULL;
    return;
  }
  adc_oneshot_chan_cfg_t chan_cfg = {
      .bitwidth = ADC_BITWIDTH_DEFAULT,
      .atten = ADC_ATTEN_DB_12,
  };
  adc_oneshot_config_channel(s_bat_adc, BAT_ADC_CHANNEL, &chan_cfg);

  adc_cali_curve_fitting_config_t cali_cfg = {
      .unit_id = ADC_UNIT_1,
      .chan = BAT_ADC_CHANNEL,
      .atten = ADC_ATTEN_DB_12,
      .bitwidth = ADC_BITWIDTH_DEFAULT,
  };
  s_bat_calibrated =
      adc_cali_create_scheme_curve_fitting(&cali_cfg, &s_bat_cali) == ESP_OK;
  ESP_LOGI(TAG, "Battery monitor initialized (cali=%s)",
           s_bat_calibrated ? "yes" : "no");
}

static float battery_voltage(void) {
  if (!s_bat_adc || !s_bat_calibrated) {
    return -1.0f;
  }
  int raw = 0;
  int mv = 0;
  if (adc_oneshot_read(s_bat_adc, BAT_ADC_CHANNEL, &raw) != ESP_OK ||
      adc_cali_raw_to_voltage(s_bat_cali, raw, &mv) != ESP_OK) {
    return -1.0f;
  }
  return ((float)mv / 1000.0f) * 3.0f;
}

bool waveshare_s3_lcd154_battery_read(int *percent, bool *charging) {
  float v = battery_voltage();
  if (v < 0.0f) {
    return false;
  }
  if (percent) {
    // Piecewise-linear over a single-cell LiPo discharge curve.
    static const struct {
      float v;
      int pct;
    } curve[] = {
        {3.30f, 0},  {3.50f, 10}, {3.60f, 20}, {3.68f, 35}, {3.74f, 50},
        {3.82f, 65}, {3.92f, 80}, {4.02f, 90}, {4.12f, 98}, {4.20f, 100},
    };
    const size_t n = sizeof(curve) / sizeof(curve[0]);
    int pct = curve[n - 1].pct;
    if (v <= curve[0].v) {
      pct = curve[0].pct;
    } else {
      for (size_t i = 1; i < n; i++) {
        if (v < curve[i].v) {
          float frac = (v - curve[i - 1].v) / (curve[i].v - curve[i - 1].v);
          float span = (float)(curve[i].pct - curve[i - 1].pct);
          pct = curve[i - 1].pct + (int)(frac * span + 0.5f);
          break;
        }
      }
    }
    *percent = pct;
  }
  if (charging) {
    *charging = gpio_get_level(BAT_CHG_GPIO) == 0;
  }
  return true;
}

void waveshare_s3_lcd154_early_init(void) {
  // Hold the latch first, so the board survives USB removal.
  power_latch_init();
  battery_init();
  gpio_reset_pin(AUDIO_PWR_GPIO);
  gpio_set_direction(AUDIO_PWR_GPIO, GPIO_MODE_OUTPUT);
  gpio_set_level(AUDIO_PWR_GPIO, 1);
}

/* ---- CST816S touch ---- */

static bool cst816s_write(uint8_t reg, uint8_t val, int timeout_ms) {
  uint8_t buf[2] = {reg, val};
  return i2c_master_transmit(s_cst816s, buf, 2, timeout_ms) == ESP_OK;
}

static bool cst816s_read(uint8_t reg, uint8_t *val, size_t len,
                         int timeout_ms) {
  return i2c_master_transmit_receive(s_cst816s, &reg, 1, val, len,
                                     timeout_ms) == ESP_OK;
}

esp_err_t waveshare_s3_lcd154_late_init(const board_config_t *cfg,
                                        i2c_master_bus_handle_t bus) {
  if (bus == NULL) {
    return ESP_ERR_INVALID_STATE;
  }
  const int rst = cfg->touch.rst;
  const int irq = cfg->touch.irq;
  if (rst >= 0) {
    gpio_reset_pin((gpio_num_t)rst);
    gpio_set_direction((gpio_num_t)rst, GPIO_MODE_OUTPUT);
    gpio_set_level((gpio_num_t)rst, 0);
    vTaskDelay(pdMS_TO_TICKS(10));
    gpio_set_level((gpio_num_t)rst, 1);
    vTaskDelay(pdMS_TO_TICKS(50));
  }

  if (s_cst816s == NULL) {
    i2c_device_config_t dev_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = CST816S_ADDR,
        .scl_speed_hz = 400000,
    };
    esp_err_t err = i2c_master_bus_add_device(bus, &dev_cfg, &s_cst816s);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "CST816S: %s", esp_err_to_name(err));
      s_cst816s = NULL;
      return err;
    }
  }

  if (irq >= 0) {
    const gpio_config_t int_cfg = {
        .pin_bit_mask = 1ULL << irq,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_ANYEDGE,
    };
    gpio_config(&int_cfg);
  }

  static const struct {
    uint8_t reg;
    uint8_t val;
  } regs[] = {
      {0xB1, 0x5B}, // touch mode
      {0xB2, 0x0E}, // gate switch time
      {0xB3, 0x00}, // button mode off
      {0x94, 0x0B}, // touch count interrupt
      {0x95, 0x0B}, // touch count interrupt
      {0x96, 0x01}, // auto sleep after touch
      {0x98, 0x3D}, // monitor period
      {0x99, 0x2B}, // sleep time
      {0x9A, 0x01}, // LED rate
  };
  for (size_t i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
    cst816s_write(regs[i].reg, regs[i].val, 100);
  }

  uint8_t chip_id = 0;
  if (cst816s_read(CST816S_REG_CHIP_STATUS, &chip_id, 1, 100)) {
    ESP_LOGI(TAG, "CST816S chip ID: 0x%02X", chip_id);
  } else {
    ESP_LOGW(TAG, "Failed to read CST816S chip ID");
  }
  uint8_t status = 0; // clears a pending interrupt
  cst816s_read(CST816S_REG_GESTURE_ID, &status, 1, 100);

  // The LVGL input device waits for display_init(): lvgl_port_lock() is not
  // available until then.
  s_touch_deferred = true;
  ESP_LOGI(TAG, "CST816S touch controller initialized");
  return ESP_OK;
}

static void touch_read_cb(lv_indev_t *indev, lv_indev_data_t *data) {
  (void)indev;
  data->state = LV_INDEV_STATE_RELEASED;
  uint8_t count = 0;
  if (!s_cst816s || !cst816s_read(CST816S_REG_FINGER_NUM, &count, 1, 10) ||
      (count & 0x0F) == 0) {
    return;
  }
  uint8_t xy[4] = {0};
  if (!cst816s_read(CST816S_REG_XPOS_H, xy, sizeof(xy), 10)) {
    return;
  }
  uint16_t x = (uint16_t)(((xy[0] & 0x0F) << 8) | xy[1]);
  uint16_t y = (uint16_t)(((xy[2] & 0x0F) << 8) | xy[3]);
  if (TOUCH_SWAP_XY) {
    uint16_t tmp = x;
    x = y;
    y = tmp;
  }
  if (TOUCH_MIRROR_X) {
    x = TOUCH_WIDTH - 1 - x;
  }
  if (TOUCH_MIRROR_Y) {
    y = TOUCH_HEIGHT - 1 - y;
  }
  data->point.x = x;
  data->point.y = y;
  data->state = LV_INDEV_STATE_PRESSED;
}

void waveshare_s3_lcd154_lvgl_init(void) {
  if (!s_touch_deferred || s_cst816s == NULL) {
    return;
  }
  for (int attempt = 0; attempt < 5; attempt++) {
    if (!lvgl_port_lock(1000)) {
      vTaskDelay(pdMS_TO_TICKS(100));
      continue;
    }
    if (s_touch_indev == NULL) {
      s_touch_indev = lv_indev_create();
      lv_indev_set_type(s_touch_indev, LV_INDEV_TYPE_POINTER);
      lv_indev_set_read_cb(s_touch_indev, touch_read_cb);
      ESP_LOGI(TAG, "LVGL touch input device created");
    }
    lvgl_port_unlock();
    s_touch_deferred = false;
    return;
  }
  ESP_LOGW(TAG, "Failed to acquire LVGL lock — touch init skipped");
}

void waveshare_s3_lcd154_deinit(void) {
  // The touch device sits on the core's I2C bus, which cannot be deleted
  // while a device is still attached.
  if (s_cst816s) {
    i2c_master_dev_handle_t dev = s_cst816s;
    s_cst816s = NULL; // touch_read_cb reads as released from here on
    i2c_master_bus_rm_device(dev);
  }
}
