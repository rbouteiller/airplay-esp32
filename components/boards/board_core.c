// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file board_core.c
 * @brief Brings up whatever the board config says is wired.
 *
 * One sequence for every board, each step taken only if its pins are set:
 *
 *   board-specific early init (power latch...)
 *   mute pin released, DAC power-down pins pulsed
 *   shared SPI bus (Ethernet, SPI display)
 *   DAC I2C bus (cleared first if a slave holds SDA), display I2C bus
 *   USB-PD trigger (the amplifier's supply, before the amplifier)
 *   DAC driver, with the saved volume
 *   playback events -> DAC power mode
 *   fault and headphone-jack lines
 *   board-specific late init (touch...)
 *
 * A failure undoes everything already done, so init can simply be retried.
 */

#include "board_common.h"
#include "board_internal.h"

#include "dac.h"
#include "esp_check.h"
#include "esp_log.h"
#include "driver/gpio.h"
#include "esp_sleep.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "playback_events.h"
#include "settings.h"

#ifdef CONFIG_DAC_TAS57XX
#include "dac_tas57xx.h"
#endif
#ifdef CONFIG_DAC_TAS58XX
#include "dac_tas58xx.h"
#endif
#ifdef CONFIG_DAC_PCM51XX
#include "dac_pcm51xx.h"
#endif
#ifdef CONFIG_DAC_ES8311
#include "dac_es8311.h"
#endif
#ifdef CONFIG_DAC_ES8388
#include "dac_es8388.h"
#endif
#ifdef CONFIG_HUSB238A
#include "husb238a.h"
#endif

static const char TAG[] = "board";

static bool s_initialized;
static i2c_master_bus_handle_t s_i2c;      /* DAC, touch, shared OLED */
static i2c_master_bus_handle_t s_disp_i2c; /* an OLED on its own pins */
static bool s_spi;
static bool s_listening;

#define WAVESHARE(cfg)          \
  (CONFIG_IDF_TARGET_ESP32S3 && \
   (cfg)->support == BOARD_SUPPORT_WAVESHARE_S3_LCD154)

/* The driver for the configured DAC, or NULL with @p missing set if this
 * image was built without it. A plain DAC with an enable pin gets one. */
static const dac_ops_t *dac_ops_for(const board_config_t *cfg, bool *missing) {
  *missing = false;
  switch (cfg->dac.type) {
  case BOARD_DAC_NONE:
    return cfg->dac.enable >= 0 ? &board_enable_pin_dac_ops : NULL;
#ifdef CONFIG_DAC_TAS57XX
  case BOARD_DAC_TAS57XX:
    return &dac_tas57xx_ops;
#endif
#ifdef CONFIG_DAC_TAS58XX
  case BOARD_DAC_TAS58XX:
    return &dac_tas58xx_ops;
#endif
#ifdef CONFIG_DAC_PCM51XX
  case BOARD_DAC_PCM51XX:
    return &dac_pcm51xx_ops;
#endif
#ifdef CONFIG_DAC_ES8311
  case BOARD_DAC_ES8311:
    return &dac_es8311_ops;
#endif
#ifdef CONFIG_DAC_ES8388
  case BOARD_DAC_ES8388:
    return &dac_es8388_ops;
#endif
  default:
    *missing = true;
    return NULL;
  }
}

static void set_dac_hw(const board_config_t *cfg) {
  dac_hw_t hw = DAC_HW_DEFAULT;
  hw.enable_gpio = cfg->dac.enable;
  hw.fault_gpio = cfg->dac.fault;
  if (cfg->output == BOARD_OUTPUT_I2S) {
    hw.mclk_gpio = cfg->i2s.mclk;
    hw.bck_gpio = cfg->i2s.bck;
    hw.ws_gpio = cfg->i2s.ws;
  }
  hw.i2c_addr = cfg->dac.addr;
  hw.force_pbtl = cfg->dac.pbtl;
  hw.gain_unknown_supply_db = cfg->dac.gain_unknown_supply;
  hw.max_volume_db = cfg->dac.max_volume;
  hw.plain_delay = (dac_plain_delay_t)cfg->dac.delay;
  hw.plain_delay_q4 = cfg->dac.delay_q4;
  dac_set_hw(&hw);
}

static void on_playback_event(playback_source_t source, playback_event_t event,
                              const playback_event_data_t *data,
                              void *user_data) {
  (void)source;
  (void)data;
  (void)user_data;
  switch (event) {
  case PLAYBACK_EVENT_CONNECTED:
  case PLAYBACK_EVENT_PAUSED:
    dac_set_power_mode(DAC_POWER_STANDBY);
    break;
  case PLAYBACK_EVENT_PLAYING:
    dac_set_power_mode(DAC_POWER_ON);
    break;
  case PLAYBACK_EVENT_DISCONNECTED:
    dac_set_power_mode(DAC_POWER_OFF);
    break;
  case PLAYBACK_EVENT_METADATA:
    break;
  }
}

/* An I2C OLED on pins of its own gets a bus of its own; on the DAC's pins,
 * or none given, it shares the DAC's. Not fatal: the speaker plays on. */
static void init_display_i2c(const board_config_t *cfg) {
  const int sda = cfg->display.sda;
  const int scl = cfg->display.scl;
  if (cfg->display.driver == BOARD_DISPLAY_NONE ||
      cfg->display.bus != BOARD_BUS_I2C || sda < 0 || scl < 0 ||
      (sda == cfg->i2c.sda && scl == cfg->i2c.scl)) {
    return;
  }
  board_release_uart0_pins(sda, scl);
  if (board_i2c_bus_new(sda, scl, &s_disp_i2c) != ESP_OK) {
    ESP_LOGW(TAG, "Display I2C bus unavailable — no display");
    s_disp_i2c = NULL;
    return;
  }
  // Both lines should idle high. Low means weak pull-ups, an unpowered
  // display, or something (UART residue) still driving the pin.
  vTaskDelay(pdMS_TO_TICKS(10));
  if (!gpio_get_level(sda) || !gpio_get_level(scl)) {
    ESP_LOGW(TAG,
             "Display I2C lines not idle-high (SDA=%d SCL=%d) — check "
             "pull-ups and that the display is powered",
             gpio_get_level(sda), gpio_get_level(scl));
  }
}

static void init_usb_pd(const board_config_t *cfg) {
#ifdef CONFIG_HUSB238A
  if (!cfg->usb_pd.husb238a || s_i2c == NULL) {
    return;
  }
  /* Settle the amplifier's supply before the amplifier comes up. A board
   * without the trigger (the 42 mm Louder-ESP32-Mini, say) does not answer
   * at its address and stays on the 5 V every USB-C port gives. Left to
   * itself the board takes the highest voltage the charger offers, and the
   * driver hears every supply agreed, which an automatic gain follows. */
  husb238a_set_max_volts(cfg->usb_pd.max_volts);
  int volts = CONFIG_HUSB238A_DEFAULT_VOLTS;
  if (settings_get_usb_pd_auto()) {
    volts = cfg->usb_pd.max_volts;
  } else {
    settings_get_usb_pd_volts(&volts);
  }
  husb238a_init(s_i2c, volts,
                cfg->dac.type == BOARD_DAC_TAS58XX ? dac_tas58xx_set_supply_mv
                                                   : NULL);
#else
  if (cfg->usb_pd.husb238a) {
    ESP_LOGW(TAG, "USB-PD trigger configured, but not in this image");
  }
#endif
}

static esp_err_t init_dac(const board_config_t *cfg) {
  bool missing;
  const dac_ops_t *ops = dac_ops_for(cfg, &missing);
  if (missing) {
    ESP_LOGE(TAG, "DAC \"%s\" is not built into this image",
             board_dac_type_name(cfg->dac.type));
    return ESP_ERR_NOT_SUPPORTED;
  }
  if (ops == NULL) {
    return ESP_OK; /* a plain DAC: nothing to drive */
  }
  dac_register(ops);

  /* The PCM51xx caches a volume set before init and writes it as part of its
   * checked setup, before it can ever unmute. The others take a mutex that
   * init creates, so they get it after. */
  float vol_db;
  bool have_vol = settings_get_volume(&vol_db) == ESP_OK;
  bool early = cfg->dac.type == BOARD_DAC_PCM51XX;
  if (have_vol && early) {
    dac_set_volume(vol_db);
  }
  esp_err_t err = dac_init(s_i2c);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "DAC \"%s\" failed: %s", board_dac_type_name(cfg->dac.type),
             esp_err_to_name(err));
    return err;
  }
  if (have_vol && !early && dac_controls_volume()) {
    dac_set_volume(vol_db);
  }

  if (playback_events_register(on_playback_event, NULL) != 0) {
    ESP_LOGE(TAG, "Failed to register the DAC playback listener");
    return ESP_ERR_NO_MEM;
  }
  s_listening = true;
  dac_set_power_mode(DAC_POWER_OFF); /* up only while playing */
  return ESP_OK;
}

esp_err_t iot_board_init(void) {
  if (s_initialized) {
    return ESP_OK;
  }
  /* A previous failed cleanup may still own a bus: release it first. */
  ESP_RETURN_ON_ERROR(iot_board_deinit(), TAG, "releasing a failed init");

  const board_config_t *cfg = board_config_get();
  esp_err_t err;

#if CONFIG_IDF_TARGET_ESP32S3
  if (WAVESHARE(cfg)) {
    waveshare_s3_lcd154_early_init();
  }
#endif

  set_dac_hw(cfg);
  err = board_mute_init(cfg->dac.mute, cfg->dac.mute_active_high);
  if (err == ESP_OK) {
    err = board_pdn_cycle(cfg->dac.pdn);
  }
  if (err != ESP_OK) {
    goto fail;
  }

  bool spi_display = cfg->display.driver != BOARD_DISPLAY_NONE &&
                     cfg->display.bus == BOARD_BUS_SPI;
  if (cfg->eth.type != BOARD_ETH_NONE || spi_display) {
    err = board_spi_bus_init(cfg->spi.clk, cfg->spi.mosi, cfg->spi.miso);
    if (err != ESP_OK) {
      goto fail;
    }
    s_spi = true;
  }

  if (cfg->i2c.sda >= 0 && cfg->i2c.scl >= 0) {
    if (cfg->i2c.recover) {
      board_i2c_recover(cfg->i2c.sda, cfg->i2c.scl);
    }
    err = board_i2c_bus_new(cfg->i2c.sda, cfg->i2c.scl, &s_i2c);
    if (err != ESP_OK) {
      s_i2c = NULL;
      goto fail;
    }
  }
  init_display_i2c(cfg);
  init_usb_pd(cfg);

  err = init_dac(cfg);
  if (err != ESP_OK) {
    goto fail;
  }

  if (board_monitor_start(cfg->dac.fault, cfg->dac.jack,
                          cfg->dac.type == BOARD_DAC_TAS58XX) != ESP_OK) {
    ESP_LOGW(TAG, "Fault/jack detection not available");
  }

#if CONFIG_IDF_TARGET_ESP32S3
  if (WAVESHARE(cfg) && waveshare_s3_lcd154_late_init(cfg, s_i2c) != ESP_OK) {
    ESP_LOGW(TAG, "Touch controller unavailable");
  }
#endif

  s_initialized = true;
  ESP_LOGI(TAG, "%s initialized", iot_board_get_info());
  return ESP_OK;

fail:
  iot_board_deinit();
  return err;
}

/* Logs a failed cleanup step and keeps the first error for the caller. */
static void cleanup_step(esp_err_t *first, esp_err_t err, const char *what) {
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "%s cleanup failed: %s", what, esp_err_to_name(err));
    if (*first == ESP_OK) {
      *first = err;
    }
  }
}

esp_err_t iot_board_deinit(void) {
  /* Also releases what an incomplete init acquired. Every step is tried even
   * after one fails, so a stuck DAC cannot pin the other buses; a handle is
   * only forgotten once released, so the next call retries what is left. */
  esp_err_t first = ESP_OK;
  s_initialized = false;
  board_monitor_stop();
  if (s_listening) {
    playback_events_unregister(on_playback_event);
    s_listening = false;
  }
  board_mute_assert();
  dac_set_power_mode(DAC_POWER_OFF);
  cleanup_step(&first, dac_deinit(), "DAC");

#if CONFIG_IDF_TARGET_ESP32S3
  waveshare_s3_lcd154_deinit(); /* a no-op unless its touch is attached */
#endif
  if (s_disp_i2c) {
    esp_err_t err = i2c_del_master_bus(s_disp_i2c);
    cleanup_step(&first, err, "Display I2C");
    if (err == ESP_OK) {
      s_disp_i2c = NULL;
    }
  }
  if (s_i2c) {
    /* Refused while a DAC that failed to detach is still on it. */
    esp_err_t err = i2c_del_master_bus(s_i2c);
    cleanup_step(&first, err, "I2C");
    if (err == ESP_OK) {
      s_i2c = NULL;
    }
  }
  if (s_spi) {
    esp_err_t err = board_spi_bus_free();
    cleanup_step(&first, err, "SPI");
    if (err == ESP_OK) {
      s_spi = false;
    }
  }
  return first;
}

bool iot_board_is_init(void) {
  return s_initialized;
}

board_res_handle_t iot_board_get_handle(int id) {
  switch (id) {
  case BOARD_I2C_DAC_ID:
  case BOARD_I2C_TOUCH_ID:
    return (board_res_handle_t)s_i2c;
  case BOARD_I2C_DISP_ID:
    return (board_res_handle_t)(s_disp_i2c ? s_disp_i2c : s_i2c);
  case BOARD_SPI_ETH_ID:
  case BOARD_SPI_DISP_ID:
    return s_spi ? (board_res_handle_t)(intptr_t)BOARD_SPI_HOST : NULL;
  default:
    return NULL;
  }
}

const char *iot_board_get_info(void) {
  const char *name = board_config_get()->name;
  return name[0] ? name : "Unknown Board";
}

void iot_board_init_lvgl_resources(void) {
#if CONFIG_IDF_TARGET_ESP32S3
  if (WAVESHARE(board_config_get())) {
    waveshare_s3_lcd154_lvgl_init();
  }
#endif
}

void board_power_off(void) {
#if CONFIG_IDF_TARGET_ESP32S3
  if (WAVESHARE(board_config_get())) {
    waveshare_s3_lcd154_power_off();
    return;
  }
#endif
  esp_deep_sleep_start();
}

bool board_battery_read(int *percent, bool *charging) {
#if CONFIG_IDF_TARGET_ESP32S3
  if (WAVESHARE(board_config_get())) {
    return waveshare_s3_lcd154_battery_read(percent, charging);
  }
#endif
  (void)percent;
  (void)charging;
  return false;
}
