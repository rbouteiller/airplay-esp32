// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "nvs_flash.h"

#include "wifi.h"
#include "settings.h"

static const char *TAG = "wifi";

// Event group to signal WiFi connection
static EventGroupHandle_t s_wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

// Re-enable AP after this many consecutive failures
#define AP_REENABLE_THRESHOLD 5
// lwIP DHCP hostnames are limited to 31 characters plus the trailing NUL.
#define DHCP_HOSTNAME_MAX_LEN 31

static int s_retry_num = 0;
static esp_netif_t *s_sta_netif = NULL;
static esp_netif_t *s_ap_netif = NULL;
static bool s_wifi_initialized = false;
static bool s_sta_connected = false;
static bool s_bssid_set = false;
static esp_timer_handle_t s_retry_timer = NULL;

// Saved AP config from init, used to re-enable AP without duplication
static wifi_config_t s_ap_config;

static void wifi_select_best_ap(const char *ssid);
static void scan_and_connect_task(void *arg);

void wifi_set_hostname(const char *device_name) {
  if (!s_sta_netif || !device_name) {
    return;
  }
  char hostname[DHCP_HOSTNAME_MAX_LEN + 1];
  settings_device_name_to_hostname(device_name, hostname, sizeof(hostname));
  esp_err_t err = esp_netif_set_hostname(s_sta_netif, hostname);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to set hostname '%s': %s", hostname,
             esp_err_to_name(err));
  } else {
    ESP_LOGI(TAG, "Hostname set to: %s", hostname);
  }
}

static void retry_timer_callback(void *arg) {
  if (!s_sta_connected) {
    ESP_LOGI(TAG, "Retry timer fired, reconnecting (attempt %d)...",
             s_retry_num + 1);
    esp_wifi_connect();
  }
}

static void schedule_retry(void) {
  // Exponential backoff: 5s, 10s, 20s, 30s (max)
  int delay_s = 5;
  if (s_retry_num > AP_REENABLE_THRESHOLD) {
    int backoff_count = s_retry_num - AP_REENABLE_THRESHOLD;
    delay_s = 5 * (1 << (backoff_count > 3 ? 3 : backoff_count));
    if (delay_s > 30) {
      delay_s = 30;
    }
  }
  ESP_LOGI(TAG, "Scheduling retry in %d seconds", delay_s);
  esp_timer_start_once(s_retry_timer, (uint64_t)delay_s * 1000000);
}

static void enable_ap_mode(void) {
  wifi_mode_t mode;
  if (esp_wifi_get_mode(&mode) == ESP_OK && mode != WIFI_MODE_APSTA) {
    ESP_LOGI(TAG, "Re-enabling AP mode for configuration access");
    if (!s_ap_netif) {
      s_ap_netif = esp_netif_create_default_wifi_ap();
    }
    esp_wifi_set_mode(WIFI_MODE_APSTA);
    esp_wifi_set_config(WIFI_IF_AP, &s_ap_config);
  }
}

static void event_handler(void *arg, esp_event_base_t event_base,
                          int32_t event_id, void *event_data) {
  if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
    // Defer scan+connect to a separate task — the blocking scan uses too
    // much stack to run inside the sys_evt event loop (2–4 KB).
    xTaskCreate(scan_and_connect_task, "wifi_scan", 4096, NULL, 3, NULL);
  } else if (event_base == WIFI_EVENT &&
             event_id == WIFI_EVENT_STA_DISCONNECTED) {
    s_sta_connected = false;
    wifi_event_sta_disconnected_t *disconnected =
        (wifi_event_sta_disconnected_t *)event_data;
    ESP_LOGI(TAG, "Disconnected from AP, reason: %d", disconnected->reason);

    s_retry_num++;

    if (s_retry_num < AP_REENABLE_THRESHOLD) {
      // Fast retries — reconnect immediately
      ESP_LOGI(TAG, "Retrying connection (%d/%d)...", s_retry_num,
               AP_REENABLE_THRESHOLD);
      esp_wifi_connect();
    } else {
      if (s_retry_num == AP_REENABLE_THRESHOLD) {
        xEventGroupSetBits(s_wifi_event_group, WIFI_FAIL_BIT);
        ESP_LOGW(TAG,
                 "WiFi connection failed after %d attempts, switching to "
                 "backoff retries",
                 AP_REENABLE_THRESHOLD);
        enable_ap_mode();
      }
      // Delayed retries with backoff
      schedule_retry();
    }
  } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
    ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
    ESP_LOGI(TAG, "Got IP: " IPSTR, IP2STR(&event->ip_info.ip));
    s_retry_num = 0;
    s_sta_connected = true;
    xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);

    // Disable AP mode when STA connects
    wifi_mode_t mode;
    if (esp_wifi_get_mode(&mode) == ESP_OK && mode == WIFI_MODE_APSTA) {
      ESP_LOGI(TAG, "STA connected, disabling AP mode");
      esp_wifi_set_mode(WIFI_MODE_STA);
    }
  } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_AP_START) {
    ESP_LOGI(TAG, "AP started");
  }
}

// One-shot task: scan for best AP then connect — runs outside the event loop
// to avoid overflowing the sys_evt stack.
static void scan_and_connect_task(void *arg) {
  wifi_config_t cfg;
  if (esp_wifi_get_config(WIFI_IF_STA, &cfg) == ESP_OK &&
      cfg.sta.ssid[0] != '\0') {
    // A 32-character name fills the field and has no terminator there.
    char ssid[sizeof(cfg.sta.ssid) + 1] = {0};
    memcpy(ssid, cfg.sta.ssid, sizeof(cfg.sta.ssid));
    wifi_select_best_ap(ssid);
  }
  esp_wifi_connect();
  vTaskDelete(NULL);
}

// Scan for the best AP matching our SSID and set its BSSID in the STA config
static void wifi_select_best_ap(const char *ssid) {
  wifi_scan_config_t scan_config = {
      .ssid = (uint8_t *)ssid,
      .bssid = NULL,
      .channel = 0,
      .show_hidden = false,
      .scan_type = WIFI_SCAN_TYPE_ACTIVE,
      .scan_time = {.active = {.min = 0,
                               .max = 0}}, // 0, 0 needed for BT co-exist
  };

  esp_err_t err = esp_wifi_scan_start(&scan_config, true);
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "Best-AP scan failed: %s", esp_err_to_name(err));
    return;
  }

  uint16_t ap_count = 0;
  esp_wifi_scan_get_ap_num(&ap_count);
  if (ap_count == 0) {
    ESP_LOGW(TAG, "Best-AP scan: no APs found for SSID %s", ssid);
    esp_wifi_scan_get_ap_records(&ap_count, NULL);
    return;
  }

  wifi_ap_record_t *ap_list = malloc(sizeof(wifi_ap_record_t) * ap_count);
  if (!ap_list) {
    esp_wifi_scan_get_ap_records(&ap_count, NULL);
    return;
  }

  esp_wifi_scan_get_ap_records(&ap_count, ap_list);

  // Find AP with strongest signal
  int best_idx = 0;
  for (int i = 1; i < ap_count; i++) {
    if (ap_list[i].rssi > ap_list[best_idx].rssi) {
      best_idx = i;
    }
  }

#if CONFIG_WIFI_PREFER_5GHZ
  // Prefer the 5 GHz band when the same SSID is present on both bands.
  // 5 GHz APs use channels above 14; 2.4 GHz uses channels 1-14. Pick the
  // strongest AP in each band, then favour 5 GHz unless it is too weak and a
  // 2.4 GHz AP is available (in which case 2.4 GHz is the more reliable link).
  int best_5g = -1;
  int best_24 = -1;
  for (int i = 0; i < ap_count; i++) {
    if (ap_list[i].primary > 14) {
      if (best_5g < 0 || ap_list[i].rssi > ap_list[best_5g].rssi) {
        best_5g = i;
      }
    } else {
      if (best_24 < 0 || ap_list[i].rssi > ap_list[best_24].rssi) {
        best_24 = i;
      }
    }
  }
  if (best_5g >= 0 && (best_24 < 0 || ap_list[best_5g].rssi >=
                                          CONFIG_WIFI_PREFER_5GHZ_MIN_RSSI)) {
    best_idx = best_5g;
    ESP_LOGI(TAG, "Preferring 5 GHz AP (rssi=%d, ch=%d)", ap_list[best_5g].rssi,
             ap_list[best_5g].primary);
  } else if (best_5g >= 0) {
    ESP_LOGI(TAG, "5 GHz AP too weak (rssi=%d < %d), falling back to 2.4 GHz",
             ap_list[best_5g].rssi, CONFIG_WIFI_PREFER_5GHZ_MIN_RSSI);
    best_idx = best_24;
  }
#endif

  ESP_LOGI(TAG, "Found %d APs for SSID '%s', best: " MACSTR " (rssi=%d, ch=%d)",
           ap_count, ssid, MAC2STR(ap_list[best_idx].bssid),
           ap_list[best_idx].rssi, ap_list[best_idx].primary);

  for (int i = 0; i < ap_count; i++) {
    if (i != best_idx) {
      ESP_LOGI(TAG, "  Other AP: " MACSTR " (rssi=%d, ch=%d)",
               MAC2STR(ap_list[i].bssid), ap_list[i].rssi, ap_list[i].primary);
    }
  }

  // Set BSSID in the STA config to lock to the best AP
  wifi_config_t sta_cfg;
  esp_wifi_get_config(WIFI_IF_STA, &sta_cfg);
  memcpy(sta_cfg.sta.bssid, ap_list[best_idx].bssid, 6);
  sta_cfg.sta.bssid_set = true;
  esp_wifi_set_config(WIFI_IF_STA, &sta_cfg);
  s_bssid_set = true;

  free(ap_list);
}

static void wifi_allow_all_phys(void);

static void wifi_init_base(void) {
  if (s_wifi_initialized) {
    return;
  }

  s_wifi_event_group = xEventGroupCreate();

  esp_err_t ret = esp_netif_init();
  if (ret != ESP_OK && ret != ESP_ERR_INVALID_STATE) {
    ESP_ERROR_CHECK(ret);
  }

  // Create event loop if it doesn't exist
  ret = esp_event_loop_create_default();
  if (ret != ESP_OK && ret != ESP_ERR_INVALID_STATE) {
    ESP_ERROR_CHECK(ret);
  }

  esp_event_handler_instance_t instance_any_id;
  esp_event_handler_instance_t instance_got_ip;
  ESP_ERROR_CHECK(esp_event_handler_instance_register(
      WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, &instance_any_id));
  ESP_ERROR_CHECK(esp_event_handler_instance_register(
      IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, &instance_got_ip));

  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&cfg));
  wifi_allow_all_phys();
  ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

  // Create one-shot retry timer (no background task needed)
  const esp_timer_create_args_t timer_args = {
      .callback = retry_timer_callback,
      .name = "wifi_retry",
  };
  ESP_ERROR_CHECK(esp_timer_create(&timer_args, &s_retry_timer));

  s_wifi_initialized = true;
}

// Allow every PHY this chip can do, 11ax included.
//
// The stack's default station protocol is not "everything the chip supports":
// with it left alone the C5 joined a Wi-Fi 6 AP at 11n/HT20 while an iPad on
// the same SSID got 11ax, which is the signature of an HE-capable client whose
// allowed protocol set excludes HE.  Setting the mask explicitly costs nothing
// and removes the guesswork; 11ac is left out because the C5 has no VHT.
// Re-apply the PHY settings once the interface is actually started: both
// esp_wifi_set_band_mode() and the effective bandwidth programming need a
// running interface (before start they return ESP_ERR_WIFI_NOT_STARTED or are
// silently deferred), and that is what has to happen before the STA associates.
static void wifi_apply_phy_after_start(void) {
  esp_err_t bm = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);  // 5G_ONLY 实测会把设备搞下线，回退
  wifi_bandwidths_t bw = {.ghz_2g = WIFI_BW20, .ghz_5g = WIFI_BW20};
  esp_err_t be = esp_wifi_set_bandwidths(WIFI_IF_STA, &bw);
  wifi_protocols_t want = {
      .ghz_2g = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N |
                WIFI_PROTOCOL_11AX,
      .ghz_5g = WIFI_PROTOCOL_11A | WIFI_PROTOCOL_11N | WIFI_PROTOCOL_11AX,
  };
  esp_err_t pe = esp_wifi_set_protocols(WIFI_IF_STA, &want);
  wifi_protocols_t chk = {0};
  esp_wifi_get_protocols(WIFI_IF_STA, &chk);
  ESP_LOGI(TAG, "post-start readback: 2.4g=0x%02x 5g=0x%02x", chk.ghz_2g, chk.ghz_5g);
  ESP_LOGI(TAG, "post-start: band 5G_ONLY=%s, bw20=%s, ax mask=%s",
           esp_err_to_name(bm), esp_err_to_name(be), esp_err_to_name(pe));
}

static void wifi_allow_all_phys(void) {
  // C5 runs in WIFI_BAND_MODE_AUTO (2.4 + 5 GHz on one interface), and in that
  // mode the single-band esp_wifi_set_protocol()/get_protocol() pair simply
  // fails ("can not set wifi protocol under WiFi band mode AUTO") - which is
  // why the mask used to read back as 0 and why the HE bit never showed up.
  // The per-band esp_wifi_set_protocols() is the supported call here.
  //
  // Bandwidth matters just as much: the PHY comes up at 40 MHz, and the C5 can
  // only do HE at 20 MHz, so with 40 MHz the stack silently downgrades the STA
  // to plain 11n ("11ax/11ac mode can not work under phy bw 40M").  HE20 is
  // the only HE mode this part has, so pin the interface to 20 MHz.

  wifi_protocols_t want = {
      .ghz_2g = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N |
                WIFI_PROTOCOL_11AX,
      .ghz_5g = WIFI_PROTOCOL_11A | WIFI_PROTOCOL_11N | WIFI_PROTOCOL_11AX,
  };
  // Same story for bandwidth: esp_wifi_set_bandwidth() is rejected outright in
  // AUTO band mode (ESP_ERR_NOT_SUPPORTED), and a 40 MHz PHY is what forces the
  // 11n downgrade.  Set both bands explicitly instead.
  wifi_bandwidths_t bw = {
      .ghz_2g = WIFI_BW20,
      .ghz_5g = WIFI_BW20,
  };
  esp_err_t perr = esp_wifi_set_protocols(WIFI_IF_STA, &want);
  esp_err_t berr = esp_wifi_set_bandwidths(WIFI_IF_STA, &bw);

  wifi_protocols_t got = {0};
  wifi_bandwidths_t gbw = {0};
  const esp_err_t gerr = esp_wifi_get_protocols(WIFI_IF_STA, &got);
  const esp_err_t gberr = esp_wifi_get_bandwidths(WIFI_IF_STA, &gbw);
  ESP_LOGI(TAG, "protocols: 2.4g=0x%02x 5g=0x%02x (set %s), bw 2.4g=%d 5g=%d (set %s, get %s)",
           got.ghz_2g, got.ghz_5g, esp_err_to_name(perr), gbw.ghz_2g, gbw.ghz_5g,
           esp_err_to_name(berr), esp_err_to_name(gberr));
}
void wifi_init_apsta(const char *ap_ssid, const char *ap_password) {
  wifi_init_base();

  if (!s_sta_netif) {
    s_sta_netif = esp_netif_create_default_wifi_sta();
    char dev_name[65];
    settings_get_device_name(dev_name, sizeof(dev_name));
    wifi_set_hostname(dev_name);
  }
  if (!s_ap_netif) {
    s_ap_netif = esp_netif_create_default_wifi_ap();
  }

  // Configure STA
  char ssid[33] = {0};
  char password[65] = {0};
  bool has_credentials = false;

  if (settings_get_wifi_ssid(ssid, sizeof(ssid)) == ESP_OK &&
      settings_get_wifi_password(password, sizeof(password)) == ESP_OK &&
      strlen(ssid) > 0) {
    has_credentials = true;
  }

  wifi_config_t sta_config = {0};
  // The driver takes a full field as it is, with no terminator: a
  // 32-character name and a 64-character key are both valid, and a copy that
  // kept room for a terminator cut the last character off each.
  memcpy(sta_config.sta.ssid, ssid, strnlen(ssid, sizeof(sta_config.sta.ssid)));
  memcpy(sta_config.sta.password, password,
         strnlen(password, sizeof(sta_config.sta.password)));
  sta_config.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;

  // Configure AP and save for later re-enable
  const char *default_ssid = ap_ssid ? ap_ssid : CONFIG_DEFAULT_AP_SSID;
  const char *default_password =
      ap_password ? ap_password : CONFIG_DEFAULT_AP_PASSWORD;

  memset(&s_ap_config, 0, sizeof(s_ap_config));
  strncpy((char *)s_ap_config.ap.ssid, default_ssid,
          sizeof(s_ap_config.ap.ssid) - 1);
  s_ap_config.ap.ssid_len = strlen(default_ssid);
  s_ap_config.ap.channel = 1;
  s_ap_config.ap.max_connection = 4;

  // WPA2 takes an 8-63 character passphrase or a 64-digit hex key; anything
  // else makes esp_wifi_set_config() fail with ESP_ERR_WIFI_PASSWORD. The AP
  // is the setup and recovery path, so a bad configured password must not
  // abort boot: fall back to an open AP and say why.
  size_t pw_len = strlen(default_password);
  bool pw_valid = pw_len >= 8 && pw_len <= 64;
  if (pw_len == 64) {
    for (size_t i = 0; i < pw_len && pw_valid; i++) {
      pw_valid = isxdigit((unsigned char)default_password[i]) != 0;
    }
  }
  if (pw_len > 0 && !pw_valid) {
    ESP_LOGE(TAG,
             "AP password must be 8-63 characters or 64 hex digits (got %u "
             "characters); starting an open AP instead",
             (unsigned)pw_len);
  }

  if (!pw_valid) {
    s_ap_config.ap.authmode = WIFI_AUTH_OPEN;
  } else {
    // Like the STA key above, the field is taken without a terminator, so a
    // 64-digit hex key needs all 64 bytes.
    memcpy(s_ap_config.ap.password, default_password, pw_len);
    s_ap_config.ap.authmode = WIFI_AUTH_WPA2_PSK;
  }

  s_retry_num = 0;

  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_config));
  // The band mode is persisted in NVS by the driver, so a build that once set
  // 5G-only keeps booting into 5G-only even after the code is gone - and then
  // the SoftAP config (2.4 GHz channel) is rejected.  That rejection must not
  // abort the boot: it turns the board into a reset loop with no network and
  // no SoftAP to recover through.
  esp_err_t ap_err = esp_wifi_set_config(WIFI_IF_AP, &s_ap_config);
  if (ap_err != ESP_OK) {
    ESP_LOGW(TAG, "SoftAP config rejected (%s): stale band mode in NVS, booting anyway",
             esp_err_to_name(ap_err));
  }
  ESP_ERROR_CHECK(esp_wifi_start());
  // The interface has to be running before band mode / bandwidth really take
  // effect, and this still happens well before the STA associates.
  wifi_apply_phy_after_start();
  if (ap_err != ESP_OK) {
    esp_err_t retry = esp_wifi_set_config(WIFI_IF_AP, &s_ap_config);
    ESP_LOGI(TAG, "SoftAP config retry after band reset: %s", esp_err_to_name(retry));
  }

  ESP_LOGI(TAG, "AP+STA mode started: AP SSID=%s", default_ssid);
  if (has_credentials) {
    ESP_LOGI(TAG, "Connecting to WiFi: %s", ssid);
  }
}

bool wifi_wait_connected(uint32_t timeout_ms) {
  if (!s_wifi_event_group) {
    return false;
  }

  TickType_t timeout_ticks =
      timeout_ms > 0 ? pdMS_TO_TICKS(timeout_ms) : portMAX_DELAY;
  EventBits_t bits = xEventGroupWaitBits(s_wifi_event_group,
                                         WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
                                         pdFALSE, pdFALSE, timeout_ticks);

  if (bits & WIFI_CONNECTED_BIT) {
    return true;
  }
  if (bits & WIFI_FAIL_BIT) {
    ESP_LOGE(TAG, "Failed to connect to WiFi");
  }
  return false;
}

void wifi_get_mac_str(char *mac_str, size_t len) {
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  snprintf(mac_str, len, "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1],
           mac[2], mac[3], mac[4], mac[5]);
}

bool wifi_is_connected(void) {
  return s_sta_connected;
}

esp_err_t wifi_get_ip_str(char *ip_str, size_t len) {
  if (!s_sta_netif || !ip_str || len == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  esp_netif_ip_info_t ip_info;
  esp_err_t err = esp_netif_get_ip_info(s_sta_netif, &ip_info);
  if (err == ESP_OK) {
    snprintf(ip_str, len, IPSTR, IP2STR(&ip_info.ip));
  }
  return err;
}

esp_err_t wifi_scan(wifi_ap_record_t **ap_list, uint16_t *ap_count) {
  if (!ap_list || !ap_count) {
    return ESP_ERR_INVALID_ARG;
  }

  // Stop any pending retry and disconnect cleanly
  esp_timer_stop(s_retry_timer);
  esp_wifi_disconnect();
  vTaskDelay(pdMS_TO_TICKS(100));

  // Clear BSSID lock so next connect can use a fresh scan result
  if (s_bssid_set) {
    wifi_config_t sta_cfg;
    if (esp_wifi_get_config(WIFI_IF_STA, &sta_cfg) == ESP_OK) {
      memset(sta_cfg.sta.bssid, 0, sizeof(sta_cfg.sta.bssid));
      sta_cfg.sta.bssid_set = false;
      esp_wifi_set_config(WIFI_IF_STA, &sta_cfg);
    }
    s_bssid_set = false;
  }

  wifi_scan_config_t scan_config = {
      .ssid = NULL,
      .bssid = NULL,
      .channel = 0,
      .show_hidden = true,
  };

  esp_err_t err = esp_wifi_scan_start(&scan_config, true);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "WiFi scan failed: %s", esp_err_to_name(err));
    return err;
  }

  uint16_t number = 0;
  err = esp_wifi_scan_get_ap_num(&number);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to get AP count: %s", esp_err_to_name(err));
    return err;
  }

  if (number == 0) {
    *ap_list = NULL;
    *ap_count = 0;
    return ESP_OK;
  }

  wifi_ap_record_t *aps = malloc(sizeof(wifi_ap_record_t) * number);
  if (!aps) {
    return ESP_ERR_NO_MEM;
  }

  err = esp_wifi_scan_get_ap_records(&number, aps);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to get AP records: %s", esp_err_to_name(err));
    free(aps);
    return err;
  }

  *ap_list = aps;
  *ap_count = number;
  return ESP_OK;
}

esp_err_t wifi_scan_ap(wifi_ap_record_t **ap_list, uint16_t *ap_count) {
  // Scan without tearing the station down.  A connected STA is allowed to scan;
  // it only steps off-channel for a moment, so the link carrying the HTTP reply
  // survives.  wifi_scan() drops the link first, which is fine when the caller
  // is about to reconnect anyway, but fatal when the caller is answering over
  // that very link.
  if (!ap_list || !ap_count) {
    return ESP_ERR_INVALID_ARG;
  }

  wifi_scan_config_t scan_config = {
      .ssid = NULL,
      .bssid = NULL,
      .channel = 0,
      .show_hidden = true,
  };

  esp_err_t err = esp_wifi_scan_start(&scan_config, true);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "WiFi scan (in place) failed: %s", esp_err_to_name(err));
    return err;
  }

  uint16_t number = 0;
  err = esp_wifi_scan_get_ap_num(&number);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to get AP count: %s", esp_err_to_name(err));
    return err;
  }
  if (number == 0) {
    *ap_list = NULL;
    *ap_count = 0;
    return ESP_OK;
  }

  wifi_ap_record_t *aps = malloc(sizeof(wifi_ap_record_t) * number);
  if (!aps) {
    return ESP_ERR_NO_MEM;
  }
  err = esp_wifi_scan_get_ap_records(&number, aps);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to get AP records: %s", esp_err_to_name(err));
    free(aps);
    return err;
  }
  *ap_list = aps;
  *ap_count = number;
  return ESP_OK;
}
void wifi_stop(void) {
  if (s_wifi_initialized) {
    esp_timer_stop(s_retry_timer);
    esp_wifi_stop();
    esp_wifi_deinit();
    s_wifi_initialized = false;
    s_sta_connected = false;
    s_retry_num = 0;
    if (s_wifi_event_group) {
      xEventGroupClearBits(s_wifi_event_group,
                           WIFI_CONNECTED_BIT | WIFI_FAIL_BIT);
    }
  }
}
