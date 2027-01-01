// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "settings.h"

#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "nvs.h"
#include "sodium.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const char *TAG = "settings";

#define NVS_NAMESPACE  "airplay"
#define NVS_KEY_VOLUME "volume_db"
#ifdef CONFIG_BT_A2DP_ENABLE
#define NVS_KEY_BT_VOLUME  "bt_vol"
#define NVS_KEY_BT_ENABLED "bt_en"
#define NVS_KEY_BT_PIN     "bt_pin"
#endif
#define NVS_KEY_WIFI_SSID           "wifi_ssid"
#define NVS_KEY_WIFI_PASSWORD       "wifi_pass"
#define NVS_KEY_DEVICE_NAME         "device_name"
#define NVS_KEY_LED_BRIGHTNESS      "led_bright"
#define NVS_KEY_CHANNEL_MODE        "chan_mode"
#define NVS_KEY_SUB_OFFSET          "sub_off"
#define NVS_KEY_AMP_GAIN            "amp_gain"
#define NVS_KEY_AMP_MUTE            "amp_mute"
#define NVS_KEY_AMP_MIX             "amp_mix"
#define NVS_KEY_OUT_DELAY           "out_delay"
#define NVS_KEY_LATENCY_TRIM        "lat_trim"
#define NVS_KEY_FIRST_PBTL          "amp1_pbtl"
#define NVS_KEY_SECOND_PBTL         "amp2_pbtl"
#define NVS_KEY_USB_PD_VOLTS        "pd_volts"
#define NVS_KEY_FULL_VOLUME         "full_vol"
#define NVS_KEY_VOLUME_CURVE        "vol_curve"
#define NVS_KEY_VOLUME_TRIM         "vol_trim"
#define NVS_KEY_ANALOG_GAIN         "analog_gain"
#define NVS_KEY_USB_PD_AUTO         "pd_auto"
#define NVS_KEY_ANALOG_AUTO         "again_auto"
#define NVS_KEY_SOFTWARE_EQ_AB      "sw_eq_ab"
#define NVS_KEY_AIRPLAY_V1          "ap_v1"
#define NVS_KEY_AIRPLAY_MODEL       "ap_model"
#define NVS_KEY_AIRPLAY_PAIR        "ap_pair_en"
#define NVS_KEY_AIRPLAY_PAIR_INDEX  "ap_pair_idx"
#define NVS_KEY_AIRPLAY_PAIR_NAME   "ap_pair_name"
#define NVS_KEY_AIRPLAY_PAIR_LEADER "ap_pair_leader"
#define NVS_KEY_CH_TRIM             "ch_trim"
#define NVS_KEY_SENDSPIN            "ss_en"

#define MAX_WIFI_SSID_LEN     32
#define MAX_WIFI_PASSWORD_LEN 64
#define MAX_DEVICE_NAME_LEN   64
#define AIRPLAY_PAIR_NAME_LEN (SETTINGS_AIRPLAY_PAIR_NAME_MAX_LEN + 1)

// Cached values. Only ever used on a board that has never stored a volume,
// so err quiet: an amplified board at half scale is startlingly loud, and a
// sender that already agrees with the level we report never corrects it.
static float g_volume_db = -24.0f; /* default: 20 % */
static bool g_volume_loaded = false;
static bool g_volume_dirty = false;

// Same range as AUDIO_LATENCY_TRIM_MAX_US.
#define LATENCY_TRIM_MAX_US 50000
static int32_t g_latency_trim_us;

#ifdef CONFIG_BT_A2DP_ENABLE
static uint8_t g_bt_volume = 25; /* default: 20 % */
static bool g_bt_volume_loaded = false;
static bool g_bt_enabled;
static bool g_bt_enabled_configured;
#endif

static bool g_airplay_v1;
static bool g_airplay_v1_configured;
static bool g_airplay_pair_enabled;
static bool g_airplay_pair_enabled_configured;
static bool g_airplay_pair_leader;
static bool g_airplay_pair_leader_configured;
static uint8_t g_airplay_pair_index = 1;
static uint8_t g_airplay_pair_index_configured = 1;
static char g_airplay_pair_name[AIRPLAY_PAIR_NAME_LEN] = "ESP32 Pair";
static char g_airplay_pair_name_configured[AIRPLAY_PAIR_NAME_LEN] =
    "ESP32 Pair";

/* Empty until something is saved; settings_get_airplay_model() answers with
 * the build's default while it is. */
static char g_airplay_model[SETTINGS_AIRPLAY_MODEL_MAX_LEN + 1];
/* Guards g_airplay_model against the HTTP task writing it while an RTSP or
 * mDNS task reads it. */
static SemaphoreHandle_t s_model_lock = NULL;

#ifdef CONFIG_SENDSPIN_ENABLE
static bool g_sendspin_enabled;
static bool g_sendspin_enabled_configured;
#endif

esp_err_t settings_init(void) {
  if (!s_model_lock) {
    s_model_lock = xSemaphoreCreateMutex();
  }
  // Load volume on init
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err == ESP_OK) {
    int32_t vol_fixed;
    err = nvs_get_i32(nvs, NVS_KEY_VOLUME, &vol_fixed);
    if (err == ESP_OK) {
      // Older firmware could save the sender's mute (-144) as the level and
      // then start silent. The level before it is gone, so use the default.
      if (vol_fixed >= -3000 && vol_fixed <= 0) {
        g_volume_db = (float)vol_fixed / 100.0f;
        g_volume_loaded = true;
      }
      ESP_LOGI(TAG, "Loaded volume: %.2f dB", g_volume_db);
    }

    int32_t trim = 0;
    if (nvs_get_i32(nvs, NVS_KEY_LATENCY_TRIM, &trim) == ESP_OK &&
        trim >= -LATENCY_TRIM_MAX_US && trim <= LATENCY_TRIM_MAX_US) {
      g_latency_trim_us = trim;
      ESP_LOGI(TAG, "Loaded output latency trim: %" PRId32 " us", trim);
    }

    uint8_t airplay_v1;
    if (nvs_get_u8(nvs, NVS_KEY_AIRPLAY_V1, &airplay_v1) == ESP_OK) {
      g_airplay_v1 = airplay_v1 != 0;
      ESP_LOGI(TAG, "Loaded AirPlay mode: %s",
               g_airplay_v1 ? "v1 (classic RAOP)" : "v2");
    }

    uint8_t pair_enabled;
    if (nvs_get_u8(nvs, NVS_KEY_AIRPLAY_PAIR, &pair_enabled) == ESP_OK) {
      g_airplay_pair_enabled = pair_enabled != 0;
    }
    size_t pair_name_len = sizeof(g_airplay_pair_name);
    if (nvs_get_str(nvs, NVS_KEY_AIRPLAY_PAIR_NAME, g_airplay_pair_name,
                    &pair_name_len) != ESP_OK) {
      strlcpy(g_airplay_pair_name, "ESP32 Pair", sizeof(g_airplay_pair_name));
    }
    uint8_t pair_leader;
    if (nvs_get_u8(nvs, NVS_KEY_AIRPLAY_PAIR_LEADER, &pair_leader) == ESP_OK) {
      g_airplay_pair_leader = pair_leader != 0;
    }
    uint8_t pair_index;
    if (nvs_get_u8(nvs, NVS_KEY_AIRPLAY_PAIR_INDEX, &pair_index) == ESP_OK &&
        pair_index >= 1 && pair_index <= SETTINGS_AIRPLAY_PAIR_INDEX_MAX) {
      g_airplay_pair_index = pair_index;
    }

    size_t model_len = sizeof(g_airplay_model);
    if (nvs_get_str(nvs, NVS_KEY_AIRPLAY_MODEL, g_airplay_model, &model_len) ==
        ESP_OK) {
      ESP_LOGI(TAG, "Loaded AirPlay model: %s", g_airplay_model);
    }
#ifdef CONFIG_BT_A2DP_ENABLE
    uint8_t bt_enabled;
    if (nvs_get_u8(nvs, NVS_KEY_BT_ENABLED, &bt_enabled) == ESP_OK) {
      g_bt_enabled = bt_enabled != 0;
      ESP_LOGI(TAG, "Loaded Bluetooth: %s",
               g_bt_enabled ? "enabled" : "disabled");
    }
#endif

#ifdef CONFIG_SENDSPIN_ENABLE
    uint8_t sendspin;
    if (nvs_get_u8(nvs, NVS_KEY_SENDSPIN, &sendspin) == ESP_OK) {
      g_sendspin_enabled = sendspin != 0;
      ESP_LOGI(TAG, "Loaded Sendspin: %s",
               g_sendspin_enabled ? "enabled" : "disabled");
    }
#endif

    nvs_close(nvs);
  }

  g_airplay_v1_configured = g_airplay_v1;
  g_airplay_pair_enabled_configured = g_airplay_pair_enabled;
  g_airplay_pair_leader_configured = g_airplay_pair_leader;
  g_airplay_pair_index_configured = g_airplay_pair_index;
  strlcpy(g_airplay_pair_name_configured, g_airplay_pair_name,
          sizeof(g_airplay_pair_name_configured));
#ifdef CONFIG_BT_A2DP_ENABLE
  g_bt_enabled_configured = g_bt_enabled;
#endif
#ifdef CONFIG_SENDSPIN_ENABLE
  g_sendspin_enabled_configured = g_sendspin_enabled;
#endif

  return ESP_OK;
}

esp_err_t settings_get_volume(float *volume_db) {
  if (!volume_db) {
    return ESP_ERR_INVALID_ARG;
  }

  /* Hand back the default rather than failing, so a board that has never
   * stored a volume still applies one. Reporting not-found left every caller
   * to skip the DAC write entirely, which left the amplifier at its own
   * register default of full scale. */
  *volume_db = g_volume_db;
  return ESP_OK;
}

esp_err_t settings_set_volume(float volume_db) {
  // Skip if unchanged
  if (g_volume_loaded && volume_db == g_volume_db) {
    return ESP_OK;
  }

  g_volume_db = volume_db;
  g_volume_loaded = true;
  g_volume_dirty = true;
  return ESP_OK;
}

esp_err_t settings_persist_volume(void) {
  if (!g_volume_loaded || !g_volume_dirty) {
    return ESP_OK;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  int32_t vol_fixed = (int32_t)(g_volume_db * 100.0f);
  err = nvs_set_i32(nvs, NVS_KEY_VOLUME, vol_fixed);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }

  nvs_close(nvs);

  if (err == ESP_OK) {
    g_volume_dirty = false;
    ESP_LOGI(TAG, "Persisted volume: %.2f dB", g_volume_db);
  } else {
    ESP_LOGE(TAG, "Failed to persist volume: %s", esp_err_to_name(err));
  }

  return err;
}

#ifdef CONFIG_BT_A2DP_ENABLE
esp_err_t settings_get_bt_volume(uint8_t *volume) {
  if (!volume) {
    return ESP_ERR_INVALID_ARG;
  }
  if (!g_bt_volume_loaded) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (err != ESP_OK) {
      return err;
    }
    err = nvs_get_u8(nvs, NVS_KEY_BT_VOLUME, &g_bt_volume);
    nvs_close(nvs);
    if (err != ESP_OK) {
      return err;
    }
    g_bt_volume_loaded = true;
  }
  *volume = g_bt_volume;
  return ESP_OK;
}

esp_err_t settings_set_bt_volume(uint8_t volume) {
  if (g_bt_volume_loaded && volume == g_bt_volume) {
    return ESP_OK;
  }

  g_bt_volume = volume;
  g_bt_volume_loaded = true;
  return ESP_OK;
}

esp_err_t settings_persist_bt_volume(void) {
  if (!g_bt_volume_loaded) {
    return ESP_OK;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_BT_VOLUME, g_bt_volume);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Persisted BT volume: %d/127", g_bt_volume);
  } else {
    ESP_LOGE(TAG, "Failed to persist BT volume: %s", esp_err_to_name(err));
  }
  return err;
}

bool settings_bt_enabled(void) {
  return g_bt_enabled;
}

bool settings_bt_enabled_configured(void) {
  return g_bt_enabled_configured;
}

esp_err_t settings_set_bt_enabled(bool enabled) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_BT_ENABLED, enabled ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    // Not applied to g_bt_enabled: a disabled boot released the stack's
    // memory, and an enabled one has the radio up; only a restart changes it.
    g_bt_enabled_configured = enabled;
    ESP_LOGI(TAG, "Saved Bluetooth: %s", enabled ? "enabled" : "disabled");
  } else {
    ESP_LOGE(TAG, "Failed to save Bluetooth: %s", esp_err_to_name(err));
  }
  return err;
}

static bool bt_pin_valid(const char *pin) {
  size_t len = strlen(pin);
  if (len == 0 || len > SETTINGS_BT_PIN_MAX_LEN) {
    return false;
  }
  for (size_t i = 0; i < len; i++) {
    if (pin[i] < '0' || pin[i] > '9') {
      return false;
    }
  }
  return true;
}

esp_err_t settings_get_bt_pin(char *pin, size_t len) {
  if (!pin || len < SETTINGS_BT_PIN_MAX_LEN + 1) {
    return ESP_ERR_INVALID_ARG;
  }
  nvs_handle_t nvs;
  if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs) == ESP_OK) {
    size_t size = len;
    esp_err_t err = nvs_get_str(nvs, NVS_KEY_BT_PIN, pin, &size);
    nvs_close(nvs);
    if (err == ESP_OK && bt_pin_valid(pin)) {
      return ESP_OK;
    }
  }
  snprintf(pin, len, "%s", CONFIG_BT_PIN_CODE);
  return ESP_OK;
}

esp_err_t settings_set_bt_pin(const char *pin) {
  if (!pin || !bt_pin_valid(pin)) {
    return ESP_ERR_INVALID_ARG;
  }
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }
  err = nvs_set_str(nvs, NVS_KEY_BT_PIN, pin);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);
  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved Bluetooth PIN (%u digits)", (unsigned)strlen(pin));
  } else {
    ESP_LOGE(TAG, "Failed to save Bluetooth PIN: %s", esp_err_to_name(err));
  }
  return err;
}
#endif

esp_err_t settings_get_wifi_ssid(char *ssid, size_t len) {
  if (!ssid || len == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  size_t required_size = len;
  err = nvs_get_str(nvs, NVS_KEY_WIFI_SSID, ssid, &required_size);
  nvs_close(nvs);

  if (err == ESP_OK && required_size > len) {
    return ESP_ERR_NVS_INVALID_LENGTH;
  }

  return err;
}

esp_err_t settings_get_wifi_password(char *password, size_t len) {
  if (!password || len == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  size_t required_size = len;
  err = nvs_get_str(nvs, NVS_KEY_WIFI_PASSWORD, password, &required_size);
  nvs_close(nvs);

  if (err == ESP_OK && required_size > len) {
    return ESP_ERR_NVS_INVALID_LENGTH;
  }

  return err;
}

esp_err_t settings_set_wifi_credentials(const char *ssid,
                                        const char *password) {
  if (!ssid || strlen(ssid) == 0 || strlen(ssid) > MAX_WIFI_SSID_LEN) {
    return ESP_ERR_INVALID_ARG;
  }
  if (!password || strlen(password) > MAX_WIFI_PASSWORD_LEN) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_str(nvs, NVS_KEY_WIFI_SSID, ssid);
  if (err == ESP_OK) {
    err = nvs_set_str(nvs, NVS_KEY_WIFI_PASSWORD, password);
  }
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }

  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved WiFi credentials: SSID=%s", ssid);
  } else {
    ESP_LOGE(TAG, "Failed to save WiFi credentials: %s", esp_err_to_name(err));
  }

  return err;
}

bool settings_has_wifi_credentials(void) {
  char ssid[MAX_WIFI_SSID_LEN + 1];
  return settings_get_wifi_ssid(ssid, sizeof(ssid)) == ESP_OK;
}

esp_err_t settings_get_device_name(char *name, size_t len) {
  if (!name || len == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err == ESP_OK) {
    size_t required_size = len;
    err = nvs_get_str(nvs, NVS_KEY_DEVICE_NAME, name, &required_size);
    nvs_close(nvs);

    if (err == ESP_OK && required_size <= len) {
      return ESP_OK;
    }
  }

  // Return default if not found or error
  strncpy(name, SETTINGS_DEFAULT_DEVICE_NAME, len - 1);
  name[len - 1] = '\0';
  return ESP_OK;
}

esp_err_t settings_set_device_name(const char *name) {
  if (!name || strlen(name) == 0 || strlen(name) > MAX_DEVICE_NAME_LEN) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_str(nvs, NVS_KEY_DEVICE_NAME, name);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }

  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved device name: %s", name);
  } else {
    ESP_LOGE(TAG, "Failed to save device name: %s", esp_err_to_name(err));
  }

  return err;
}

void settings_device_name_to_hostname(const char *name, char *out,
                                      size_t out_len) {
  if (!out || out_len < 2) {
    return;
  }

  size_t j = 0;
  for (size_t i = 0; name && name[i] && j < out_len - 1; i++) {
    char c = name[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9')) {
      out[j++] = c;
    } else if (j > 0 && out[j - 1] != '-') {
      out[j++] = '-';
    }
  }
  while (j > 0 && out[j - 1] == '-') {
    j--;
  }

  if (j == 0) {
    // No ASCII survived (e.g. an all-Cyrillic name). Suffix the MAC so two
    // such devices do not both answer to the same hostname.
    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(out, out_len, "esp32-airplay-%02x%02x%02x", mac[3], mac[4],
             mac[5]);
    return;
  }

  out[j] = '\0';
}

/* ================================================================== */
/*  LED Brightness                                                     */
/* ================================================================== */

esp_err_t settings_get_led_brightness(uint8_t *brightness) {
  if (!brightness) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  err = nvs_get_u8(nvs, NVS_KEY_LED_BRIGHTNESS, brightness);
  nvs_close(nvs);
  return err;
}

esp_err_t settings_set_led_brightness(uint8_t brightness) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_LED_BRIGHTNESS, brightness);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved LED brightness: %d", brightness);
  } else {
    ESP_LOGE(TAG, "Failed to save LED brightness: %s", esp_err_to_name(err));
  }
  return err;
}

/* ================================================================== */
/*  Output channel mode                                                */
/* ================================================================== */

esp_err_t settings_get_channel_mode(uint8_t *mode) {
  if (!mode) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  err = nvs_get_u8(nvs, NVS_KEY_CHANNEL_MODE, mode);
  nvs_close(nvs);
  return err;
}

esp_err_t settings_set_channel_mode(uint8_t mode) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_CHANNEL_MODE, mode);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved channel mode: %d", mode);
  } else {
    ESP_LOGE(TAG, "Failed to save channel mode: %s", esp_err_to_name(err));
  }
  return err;
}

/* ================================================================== */
/*  Sub level offset                                                   */
/* ================================================================== */

esp_err_t settings_get_sub_offset(float *offset_db) {
  if (!offset_db) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  int32_t fixed;
  err = nvs_get_i32(nvs, NVS_KEY_SUB_OFFSET, &fixed);
  nvs_close(nvs);
  if (err == ESP_OK) {
    *offset_db = (float)fixed / 100.0f;
  }
  return err;
}

esp_err_t settings_set_sub_offset(float offset_db) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_i32(nvs, NVS_KEY_SUB_OFFSET, (int32_t)(offset_db * 100.0f));
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved sub offset: %.1f dB", offset_db);
  } else {
    ESP_LOGE(TAG, "Failed to save sub offset: %s", esp_err_to_name(err));
  }
  return err;
}

/* ================================================================== */
/*  Level trim                                                         */
/* ================================================================== */

esp_err_t settings_get_amp_gain(float gain_db[SETTINGS_AMP_OUTPUTS]) {
  if (!gain_db) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  size_t len = sizeof(float) * SETTINGS_AMP_OUTPUTS;
  err = nvs_get_blob(nvs, NVS_KEY_AMP_GAIN, gain_db, &len);
  nvs_close(nvs);
  if (err == ESP_OK && len != sizeof(float) * SETTINGS_AMP_OUTPUTS) {
    return ESP_ERR_INVALID_SIZE;
  }
  return err;
}

esp_err_t settings_set_amp_gain(const float gain_db[SETTINGS_AMP_OUTPUTS]) {
  if (!gain_db) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_blob(nvs, NVS_KEY_AMP_GAIN, gain_db,
                     sizeof(float) * SETTINGS_AMP_OUTPUTS);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved amp levels: %+.1f %+.1f %+.1f %+.1f dB", gain_db[0],
             gain_db[1], gain_db[2], gain_db[3]);
  } else {
    ESP_LOGE(TAG, "Failed to save amp levels: %s", esp_err_to_name(err));
  }
  return err;
}

esp_err_t settings_get_channel_trim(float trim_db[SETTINGS_CHANNELS]) {
  if (!trim_db) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  size_t len = sizeof(float) * SETTINGS_CHANNELS;
  err = nvs_get_blob(nvs, NVS_KEY_CH_TRIM, trim_db, &len);
  nvs_close(nvs);
  if (err == ESP_OK && len != sizeof(float) * SETTINGS_CHANNELS) {
    return ESP_ERR_INVALID_SIZE;
  }
  return err;
}

esp_err_t settings_set_channel_trim(const float trim_db[SETTINGS_CHANNELS]) {
  if (!trim_db) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_blob(nvs, NVS_KEY_CH_TRIM, trim_db,
                     sizeof(float) * SETTINGS_CHANNELS);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved channel trim: A %+.1f dB, B %+.1f dB", trim_db[0],
             trim_db[1]);
  } else {
    ESP_LOGE(TAG, "Failed to save channel trim: %s", esp_err_to_name(err));
  }
  return err;
}

esp_err_t settings_get_amp_mute(uint8_t mute[SETTINGS_AMP_OUTPUTS]) {
  if (!mute) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  size_t len = SETTINGS_AMP_OUTPUTS;
  err = nvs_get_blob(nvs, NVS_KEY_AMP_MUTE, mute, &len);
  nvs_close(nvs);
  if (err == ESP_OK && len != SETTINGS_AMP_OUTPUTS) {
    return ESP_ERR_INVALID_SIZE;
  }
  return err;
}

esp_err_t settings_set_amp_mute(const uint8_t mute[SETTINGS_AMP_OUTPUTS]) {
  if (!mute) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_blob(nvs, NVS_KEY_AMP_MUTE, mute, SETTINGS_AMP_OUTPUTS);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to save amp mutes: %s", esp_err_to_name(err));
  }
  return err;
}

esp_err_t settings_get_amp_mix(uint8_t mix[SETTINGS_AMPS]) {
  if (!mix) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  size_t len = SETTINGS_AMPS;
  err = nvs_get_blob(nvs, NVS_KEY_AMP_MIX, mix, &len);
  nvs_close(nvs);
  if (err == ESP_OK && len != SETTINGS_AMPS) {
    return ESP_ERR_INVALID_SIZE;
  }
  return err;
}

esp_err_t settings_set_amp_mix(const uint8_t mix[SETTINGS_AMPS]) {
  if (!mix) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_blob(nvs, NVS_KEY_AMP_MIX, mix, SETTINGS_AMPS);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved amp input routing: 1 %u, 2 %u", mix[0], mix[1]);
  } else {
    ESP_LOGE(TAG, "Failed to save amp input routing: %s", esp_err_to_name(err));
  }
  return err;
}

esp_err_t settings_get_output_delay_us(uint16_t us[SETTINGS_DELAY_OUTPUTS]) {
  if (!us) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  size_t len = SETTINGS_DELAY_OUTPUTS * sizeof(uint16_t);
  err = nvs_get_blob(nvs, NVS_KEY_OUT_DELAY, us, &len);
  nvs_close(nvs);
  if (err == ESP_OK && len != SETTINGS_DELAY_OUTPUTS * sizeof(uint16_t)) {
    return ESP_ERR_INVALID_SIZE;
  }
  return err;
}

esp_err_t
settings_set_output_delay_us(const uint16_t us[SETTINGS_DELAY_OUTPUTS]) {
  if (!us) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_blob(nvs, NVS_KEY_OUT_DELAY, us,
                     SETTINGS_DELAY_OUTPUTS * sizeof(uint16_t));
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to save output delays: %s", esp_err_to_name(err));
  }
  return err;
}

int32_t settings_get_output_latency_trim_us(void) {
  return g_latency_trim_us;
}

esp_err_t settings_set_output_latency_trim_us(int32_t us) {
  if (us > LATENCY_TRIM_MAX_US) {
    us = LATENCY_TRIM_MAX_US;
  } else if (us < -LATENCY_TRIM_MAX_US) {
    us = -LATENCY_TRIM_MAX_US;
  }
  if (us == g_latency_trim_us) {
    return ESP_OK;
  }
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }
  err = nvs_set_i32(nvs, NVS_KEY_LATENCY_TRIM, us);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to save the latency trim: %s", esp_err_to_name(err));
    return err;
  }
  g_latency_trim_us = us;
  return ESP_OK;
}

/* ================================================================== */
/*  Primary amplifier wiring                                           */
/* ================================================================== */

esp_err_t settings_get_first_pbtl(bool *pbtl) {
  if (!pbtl) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  uint8_t stored;
  err = nvs_get_u8(nvs, NVS_KEY_FIRST_PBTL, &stored);
  nvs_close(nvs);
  if (err == ESP_OK) {
    *pbtl = stored != 0;
  }
  return err;
}

esp_err_t settings_set_first_pbtl(bool pbtl) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_FIRST_PBTL, pbtl ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved primary amplifier: %s", pbtl ? "PBTL mono" : "stereo");
  } else {
    ESP_LOGE(TAG, "Failed to save primary amplifier wiring: %s",
             esp_err_to_name(err));
  }
  return err;
}

/* ================================================================== */
/*  Dual DAC (second amplifier) wiring                                 */
/* ================================================================== */

esp_err_t settings_get_second_pbtl(bool *pbtl) {
  if (!pbtl) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  uint8_t stored;
  err = nvs_get_u8(nvs, NVS_KEY_SECOND_PBTL, &stored);
  nvs_close(nvs);
  if (err == ESP_OK) {
    *pbtl = stored != 0;
  }
  return err;
}

esp_err_t settings_set_second_pbtl(bool pbtl) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_SECOND_PBTL, pbtl ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved second amplifier: %s", pbtl ? "PBTL mono" : "stereo");
  } else {
    ESP_LOGE(TAG, "Failed to save second amplifier wiring: %s",
             esp_err_to_name(err));
  }
  return err;
}

/* Held in half-dB steps. */
static esp_err_t get_half_db(const char *key, float *db) {
  if (!db) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  int8_t half_db;
  err = nvs_get_i8(nvs, key, &half_db);
  nvs_close(nvs);
  if (err == ESP_OK) {
    *db = (float)half_db / 2.0f;
  }
  return err;
}

static esp_err_t set_half_db_in(const char *key, const char *what, float db,
                                float min_db, float max_db) {
  if (!(db >= min_db && db <= max_db)) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_i8(nvs, key, (int8_t)lroundf(db * 2.0f));
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved %s: %.1f dB", what, db);
  } else {
    ESP_LOGE(TAG, "Failed to save %s: %s", what, esp_err_to_name(err));
  }
  return err;
}

static esp_err_t set_half_db(const char *key, const char *what, float db) {
  return set_half_db_in(key, what, db, -60.0f, 0.0f);
}

esp_err_t settings_get_full_volume_db(float *db) {
  return get_half_db(NVS_KEY_FULL_VOLUME, db);
}

esp_err_t settings_set_full_volume_db(float db) {
  return set_half_db(NVS_KEY_FULL_VOLUME, "digital gain", db);
}

esp_err_t settings_get_volume_curve(char *name, size_t len) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return err;
  }
  err = nvs_get_str(nvs, NVS_KEY_VOLUME_CURVE, name, &len);
  nvs_close(nvs);
  return err;
}

esp_err_t settings_set_volume_curve(const char *name) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }
  err = nvs_set_str(nvs, NVS_KEY_VOLUME_CURVE, name);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);
  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved volume curve: %s", name);
  } else {
    ESP_LOGE(TAG, "Failed to save volume curve: %s", esp_err_to_name(err));
  }
  return err;
}

esp_err_t settings_get_volume_trim_db(float *db) {
  return get_half_db(NVS_KEY_VOLUME_TRIM, db);
}

esp_err_t settings_set_volume_trim_db(float db) {
  // A trim goes either way, as far as an int8 of half dB holds.
  return set_half_db_in(NVS_KEY_VOLUME_TRIM, "volume curve trim", db, -60.0f,
                        60.0f);
}

esp_err_t settings_get_analog_gain_db(float *db) {
  return get_half_db(NVS_KEY_ANALOG_GAIN, db);
}

esp_err_t settings_set_analog_gain_db(float db) {
  return set_half_db(NVS_KEY_ANALOG_GAIN, "analog gain", db);
}

esp_err_t settings_get_usb_pd_volts(int *volts) {
  if (!volts) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs);
  if (err != ESP_OK) {
    return ESP_ERR_NOT_FOUND;
  }

  uint8_t stored;
  err = nvs_get_u8(nvs, NVS_KEY_USB_PD_VOLTS, &stored);
  nvs_close(nvs);
  if (err == ESP_OK) {
    *volts = stored;
  }
  return err;
}

esp_err_t settings_set_usb_pd_volts(int volts) {
  if (volts < 0 || volts > UINT8_MAX) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_USB_PD_VOLTS, (uint8_t)volts);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved USB-PD voltage: %d V", volts);
  } else {
    ESP_LOGE(TAG, "Failed to save USB-PD voltage: %s", esp_err_to_name(err));
  }
  return err;
}

/* Both automatic choices default to on: a board that has never been told
 * otherwise picks its own supply and gain. One that saved a value by hand
 * before the choice existed keeps it. */
static bool get_auto(const char *key, const char *manual_key) {
  nvs_handle_t nvs;
  if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) {
    return true;
  }
  uint8_t stored;
  bool on;
  if (nvs_get_u8(nvs, key, &stored) == ESP_OK) {
    on = stored != 0;
  } else {
    on = nvs_find_key(nvs, manual_key, NULL) != ESP_OK;
  }
  nvs_close(nvs);
  return on;
}

static esp_err_t set_auto(const char *key, const char *what, bool on) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, key, on ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved %s: %s", what, on ? "automatic" : "set by hand");
  } else {
    ESP_LOGE(TAG, "Failed to save %s: %s", what, esp_err_to_name(err));
  }
  return err;
}

bool settings_get_usb_pd_auto(void) {
  return get_auto(NVS_KEY_USB_PD_AUTO, NVS_KEY_USB_PD_VOLTS);
}

esp_err_t settings_set_usb_pd_auto(bool on) {
  return set_auto(NVS_KEY_USB_PD_AUTO, "USB-PD voltage", on);
}

bool settings_get_analog_auto(void) {
  return get_auto(NVS_KEY_ANALOG_AUTO, NVS_KEY_ANALOG_GAIN);
}

esp_err_t settings_set_analog_auto(bool on) {
  return set_auto(NVS_KEY_ANALOG_AUTO, "analog gain", on);
}

bool settings_get_software_eq_ab(void) {
  nvs_handle_t nvs;
  if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) {
    return false;
  }
  uint8_t stored = 0;
  nvs_get_u8(nvs, NVS_KEY_SOFTWARE_EQ_AB, &stored);
  nvs_close(nvs);
  return stored != 0;
}

esp_err_t settings_set_software_eq_ab(bool on) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }
  err = nvs_set_u8(nvs, NVS_KEY_SOFTWARE_EQ_AB, on ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);
  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Saved EQ engine: %s", on ? "ESP32" : "amplifier DSP");
  } else {
    ESP_LOGE(TAG, "Failed to save EQ engine: %s", esp_err_to_name(err));
  }
  return err;
}

/* ================================================================== */
/*  AirPlay protocol mode                                             */
/* ================================================================== */

bool settings_airplay_v1(void) {
  return g_airplay_v1;
}

bool settings_airplay_v1_configured(void) {
  return g_airplay_v1_configured;
}

esp_err_t settings_set_airplay_v1(bool v1) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_AIRPLAY_V1, v1 ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    // Deliberately not applied to g_airplay_v1: the running services were
    // built around the old value and only a restart can rebuild them.
    g_airplay_v1_configured = v1;
    ESP_LOGI(TAG, "Saved AirPlay mode: %s", v1 ? "v1 (classic RAOP)" : "v2");
  } else {
    ESP_LOGE(TAG, "Failed to save AirPlay mode: %s", esp_err_to_name(err));
  }
  return err;
}

/* ================================================================== */
/*  AirPlay group/pair                                                */
/* ================================================================== */

bool settings_airplay_pair_enabled(void) {
  return g_airplay_pair_enabled;
}

bool settings_airplay_pair_enabled_configured(void) {
  return g_airplay_pair_enabled_configured;
}

// Every member derives the same UUID from the group name, so a follower needs
// nothing from the leader and can start before it
esp_err_t settings_get_airplay_pair_id(char *id, size_t len) {
  if (!id || len <= SETTINGS_AIRPLAY_PAIR_ID_LEN) {
    return ESP_ERR_INVALID_ARG;
  }
  char seed[sizeof("airplay-esp32-group:") + AIRPLAY_PAIR_NAME_LEN];
  snprintf(seed, sizeof(seed), "airplay-esp32-group:%s", g_airplay_pair_name);
  uint8_t b[16];
  if (crypto_generichash(b, sizeof(b), (const uint8_t *)seed, strlen(seed),
                         NULL, 0) != 0) {
    return ESP_FAIL;
  }
  b[6] = (b[6] & 0x0f) | 0x80; // version 8: application defined
  b[8] = (b[8] & 0x3f) | 0x80;
  snprintf(id, len,
           "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
           "%02x%02x%02x%02x%02x%02x",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10],
           b[11], b[12], b[13], b[14], b[15]);
  return ESP_OK;
}

esp_err_t settings_get_airplay_pair_name(char *name, size_t len) {
  if (!name || len == 0) {
    return ESP_ERR_INVALID_ARG;
  }
  strlcpy(name, g_airplay_pair_name, len);
  return ESP_OK;
}

esp_err_t settings_get_airplay_pair_name_configured(char *name, size_t len) {
  if (!name || len == 0) {
    return ESP_ERR_INVALID_ARG;
  }
  strlcpy(name, g_airplay_pair_name_configured, len);
  return ESP_OK;
}

bool settings_airplay_pair_leader(void) {
  return g_airplay_pair_leader;
}

bool settings_airplay_pair_leader_configured(void) {
  return g_airplay_pair_leader_configured;
}

int settings_airplay_pair_index(void) {
  return g_airplay_pair_leader ? 0 : g_airplay_pair_index;
}

int settings_airplay_pair_index_configured(void) {
  return g_airplay_pair_leader_configured ? 0 : g_airplay_pair_index_configured;
}

bool settings_airplay_pair_restart_required(void) {
  if (g_airplay_pair_enabled_configured != g_airplay_pair_enabled) {
    return true;
  }
  return g_airplay_pair_enabled &&
         (g_airplay_pair_leader_configured != g_airplay_pair_leader ||
          settings_airplay_pair_index_configured() !=
              settings_airplay_pair_index() ||
          strcmp(g_airplay_pair_name_configured, g_airplay_pair_name) != 0);
}

esp_err_t settings_set_airplay_pair(bool enabled, const char *name, bool leader,
                                    int index) {
  if (!name || name[0] == '\0' ||
      strlen(name) > SETTINGS_AIRPLAY_PAIR_NAME_MAX_LEN) {
    return ESP_ERR_INVALID_ARG;
  }
  if (leader) {
    index = g_airplay_pair_index_configured; // kept for a later role change
  } else if (index < 1 || index > SETTINGS_AIRPLAY_PAIR_INDEX_MAX) {
    return ESP_ERR_INVALID_ARG;
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    return err;
  }
  err = nvs_set_u8(nvs, NVS_KEY_AIRPLAY_PAIR, enabled ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_set_str(nvs, NVS_KEY_AIRPLAY_PAIR_NAME, name);
  }
  if (err == ESP_OK) {
    err = nvs_set_u8(nvs, NVS_KEY_AIRPLAY_PAIR_LEADER, leader ? 1 : 0);
  }
  if (err == ESP_OK) {
    err = nvs_set_u8(nvs, NVS_KEY_AIRPLAY_PAIR_INDEX, (uint8_t)index);
  }
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    g_airplay_pair_enabled_configured = enabled;
    g_airplay_pair_leader_configured = leader;
    g_airplay_pair_index_configured = (uint8_t)index;
    strlcpy(g_airplay_pair_name_configured, name,
            sizeof(g_airplay_pair_name_configured));
    ESP_LOGI(TAG, "Saved AirPlay group: %s",
             !enabled ? "off"
             : leader ? "leader"
                      : "follower");
  }
  return err;
}

esp_err_t settings_get_airplay_model(char *model, size_t len) {
  if (!model || len == 0) {
    return ESP_ERR_INVALID_ARG;
  }
  char stored[SETTINGS_AIRPLAY_MODEL_MAX_LEN + 1];
  stored[0] = '\0';
  if (s_model_lock) {
    xSemaphoreTake(s_model_lock, portMAX_DELAY);
  }
  snprintf(stored, sizeof(stored), "%s", g_airplay_model);
  if (s_model_lock) {
    xSemaphoreGive(s_model_lock);
  }
  const char *src = stored[0] ? stored : SETTINGS_AIRPLAY_MODEL_DEFAULT;
  const size_t n = strlen(src);
  if (n >= len) {
    return ESP_ERR_INVALID_SIZE;
  }
  memcpy(model, src, n + 1);
  return ESP_OK;
}

esp_err_t settings_set_airplay_model(const char *model) {
  // A TXT record value cannot carry a space or a byte outside printable
  // ASCII, so anything else is refused here rather than advertised and
  // rejected by the sender.
  const size_t len = model ? strlen(model) : 0;
  if (len > SETTINGS_AIRPLAY_MODEL_MAX_LEN) {
    return ESP_ERR_INVALID_ARG;
  }
  for (size_t i = 0; i < len; i++) {
    const unsigned char c = (unsigned char)model[i];
    if (c <= 0x20 || c >= 0x7F) {
      return ESP_ERR_INVALID_ARG;
    }
  }

  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  // An empty string means "back to the default", which is stored by erasing
  // the key rather than by writing one.
  err = len ? nvs_set_str(nvs, NVS_KEY_AIRPLAY_MODEL, model)
            : nvs_erase_key(nvs, NVS_KEY_AIRPLAY_MODEL);
  if (err == ESP_ERR_NVS_NOT_FOUND) {
    err = ESP_OK; // Erasing a key that is not there already means default.
  }
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    char saved[SETTINGS_AIRPLAY_MODEL_MAX_LEN + 1];
    snprintf(saved, sizeof(saved), "%s", model ? model : "");
    if (s_model_lock) {
      xSemaphoreTake(s_model_lock, portMAX_DELAY);
    }
    snprintf(g_airplay_model, sizeof(g_airplay_model), "%s", saved);
    if (s_model_lock) {
      xSemaphoreGive(s_model_lock);
    }
    ESP_LOGI(TAG, "Saved AirPlay model: %s",
             saved[0] ? saved : SETTINGS_AIRPLAY_MODEL_DEFAULT);
  } else {
    ESP_LOGE(TAG, "Failed to save AirPlay model: %s", esp_err_to_name(err));
  }
  return err;
}
#ifdef CONFIG_SENDSPIN_ENABLE
/* ================================================================== */
/*  Sendspin                                                          */
/* ================================================================== */

bool settings_sendspin_enabled(void) {
  return g_sendspin_enabled;
}

bool settings_sendspin_enabled_configured(void) {
  return g_sendspin_enabled_configured;
}

esp_err_t settings_set_sendspin_enabled(bool enabled) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to open NVS: %s", esp_err_to_name(err));
    return err;
  }

  err = nvs_set_u8(nvs, NVS_KEY_SENDSPIN, enabled ? 1 : 0);
  if (err == ESP_OK) {
    err = nvs_commit(nvs);
  }
  nvs_close(nvs);

  if (err == ESP_OK) {
    // Not applied to g_sendspin_enabled: the endpoint, the mDNS record and
    // the timeline are all built at startup.
    g_sendspin_enabled_configured = enabled;
    ESP_LOGI(TAG, "Saved Sendspin: %s", enabled ? "enabled" : "disabled");
  } else {
    ESP_LOGE(TAG, "Failed to save Sendspin: %s", esp_err_to_name(err));
  }
  return err;
}
#endif
