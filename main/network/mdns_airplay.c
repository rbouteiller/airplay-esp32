// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "esp_app_desc.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif_ip_addr.h"
#include "mdns.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include "hap.h"
#include "hap_pairings.h"
#include "mdns_airplay.h"
#include "rtsp_handlers.h"
#include "rtsp_server.h"
#include "wifi.h"
#include "settings.h"

static const char *TAG = "mdns_airplay";

#define PAIR_VOLUME_QUEUE_SIZE      1
#define PAIR_VOLUME_TASK_STACK      8192
#define PAIR_DISCOVERY_TASK_STACK   8192
#define PAIR_DISCOVERY_INTERVAL_MS  10000
#define PAIR_DISCOVERY_TIMEOUT_MS   2000
#define PAIR_VOLUME_HTTP_TIMEOUT_MS 1500
#define PAIR_VOLUME_HTTP_RETRIES    1
#define PAIR_MAX_FOLLOWERS          7

static QueueHandle_t s_pair_volume_queue;
static esp_ip4_addr_t s_pair_follower_ips[PAIR_MAX_FOLLOWERS];
static portMUX_TYPE s_pair_follower_ips_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_pair_discovery_task_running;

// Longest single DNS label (RFC 1035). The mDNS component caps names at
// MDNS_NAME_MAX_LEN, which is never smaller than this.
#define MDNS_HOSTNAME_MAX_LEN 63

// Feature flags are defined in rtsp_handlers.h (shared with /info handler)

// Only ever emitted on the AirPlay 2 records; the classic _raop._tcp TXT has
// no vv field and _airplay._tcp is not registered at all in v1 mode.
#define AIRPLAY_PROTOCOL_VERSION "2"
#define AIRPLAY_SOURCE_VERSION   "377.40.00"

// Classic RAOP status flags: 0x4 = audio cable attached. The AirPlay 2
// records use airplay_status_flags(), which adds HomeKit access control.
#define AIRPLAY_FLAGS "0x4"

// Metadata types advertised in the "md" txt record:
//   0 = text (track title/artist/album), 1 = artwork (cover art images),
//   2 = progress.
// When artwork is disabled, drop "1" so senders do not transmit cover art
// (which can stall the audio pipeline and cause drop-outs on realtime
// streams) while still sending text and progress metadata.
#ifdef CONFIG_ENABLE_AIRPLAY_ARTWORK
#define AIRPLAY_METADATA_TYPES "0,1,2"
#else
#define AIRPLAY_METADATA_TYPES "0,2"
#endif

// Shown by the Home app in the accessory's details.
#define AIRPLAY_MANUFACTURER "airplay-esp32"

// In classic mode the device must not look like an AirPlay 2 speaker at all:
// AirPort4,107 is the first-generation AirPort Express and 105.1 is the source
// version it reported.
#define AIRPLAY_V1_MODEL          "AirPort4,107"
#define AIRPLAY_V1_SOURCE_VERSION "105.1"

static void format_status(char *flags, size_t flags_len, char *acl,
                          size_t acl_len) {
  snprintf(flags, flags_len, "0x%" PRIX32, airplay_status_flags());
  snprintf(acl, acl_len, "%u", hap_homekit_acl());
}

/* Called by the pairing store when the Home app turns HomeKit access control
 * on or off, changes its level, or the accessory is unpaired. */
static void mdns_airplay_refresh_status(void) {
  if (settings_airplay_v1()) {
    return; // Nothing advertised depends on HomeKit.
  }
  char flags[16];
  char acl[8];
  format_status(flags, sizeof(flags), acl, sizeof(acl));

  esp_err_t err = mdns_service_txt_item_set("_airplay", "_tcp", "flags", flags);
  if (err == ESP_OK) {
    err = mdns_service_txt_item_set("_airplay", "_tcp", "acl", acl);
  }
  if (err == ESP_OK) {
    err = mdns_service_txt_item_set("_raop", "_tcp", "sf", flags);
  }
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "Failed to update status TXT records: %s",
             esp_err_to_name(err));
    return;
  }
  ESP_LOGI(TAG, "Status flags now %s, acl %s", flags, acl);
}

static bool pair_txt_value(const mdns_result_t *result, const char *key,
                           const char **value) {
  if (!result || !result->txt) {
    return false;
  }
  for (size_t i = 0; i < result->txt_count; i++) {
    if (strcmp(result->txt[i].key, key) == 0) {
      *value = result->txt[i].value;
      return true;
    }
  }
  return false;
}

static bool pair_member_index(const mdns_result_t *result, const char *pair_id,
                              unsigned int *index) {
  const char *gid = NULL;
  size_t pair_id_len = strlen(pair_id);
  if (!pair_txt_value(result, "gid", &gid) || strlen(gid) <= pair_id_len ||
      strncmp(gid, pair_id, pair_id_len) != 0 || gid[pair_id_len] != '+') {
    return false;
  }

  char *end = NULL;
  unsigned long parsed = strtoul(gid + pair_id_len + 1, &end, 10);
  if (end == gid + pair_id_len + 1 || parsed == 0 ||
      parsed > PAIR_MAX_FOLLOWERS) {
    return false;
  }
  *index = (unsigned int)parsed - 1;
  return true;
}

static void pair_discovery_refresh(void) {
  char pair_id[SETTINGS_AIRPLAY_PAIR_ID_LEN + 1];
  char local_device_id[18];
  settings_get_airplay_pair_id(pair_id, sizeof(pair_id));
  wifi_get_mac_str(local_device_id, sizeof(local_device_id));

  mdns_result_t *results = NULL;
  esp_err_t err = mdns_query_ptr("_airplay", "_tcp", PAIR_DISCOVERY_TIMEOUT_MS,
                                 16, &results);
  if (err != ESP_OK || !results) {
    ESP_LOGW(TAG, "Pair discovery: no _airplay results (%s)",
             esp_err_to_name(err));
    return;
  }

  esp_ip4_addr_t ips[PAIR_MAX_FOLLOWERS] = {0};
  bool present[PAIR_MAX_FOLLOWERS] = {0};
  for (mdns_result_t *r = results; r; r = r->next) {
    const char *remote_pair_id = NULL;
    const char *remote_device_id = NULL;
    unsigned int follower_index = 0;
    if (!pair_txt_value(r, "tsid", &remote_pair_id) ||
        strcmp(remote_pair_id, pair_id) != 0 ||
        !pair_txt_value(r, "deviceid", &remote_device_id) ||
        strcasecmp(remote_device_id, local_device_id) == 0 ||
        !pair_member_index(r, pair_id, &follower_index)) {
      continue;
    }
    for (mdns_ip_addr_t *ip = r->addr; ip; ip = ip->next) {
      if (ip->addr.type == ESP_IPADDR_TYPE_V4) {
        ips[follower_index] = ip->addr.u_addr.ip4;
        present[follower_index] = true;
        break;
      }
    }
  }

  portENTER_CRITICAL(&s_pair_follower_ips_lock);
  for (size_t i = 0; i < PAIR_MAX_FOLLOWERS; i++) {
    s_pair_follower_ips[i] = present[i] ? ips[i] : (esp_ip4_addr_t){0};
  }
  portEXIT_CRITICAL(&s_pair_follower_ips_lock);

  mdns_query_results_free(results);
  ESP_LOGI(TAG, "Pair discovery: refreshed follower IPs");
}

static void pair_discovery_task(void *arg) {
  (void)arg;
  while (true) {
    pair_discovery_refresh();
    vTaskDelay(pdMS_TO_TICKS(PAIR_DISCOVERY_INTERVAL_MS));
  }
}

static bool pair_volume_post(const char *ip_str, const char *body,
                             int body_len) {
  char url[80];
  snprintf(url, sizeof(url), "http://%s/api/audio/volume", ip_str);

  bool updated = false;
  for (int attempt = 0; attempt < PAIR_VOLUME_HTTP_RETRIES; attempt++) {
    esp_http_client_config_t config = {
        .url = url,
        .timeout_ms = PAIR_VOLUME_HTTP_TIMEOUT_MS,
        .disable_auto_redirect = true,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) {
      ESP_LOGW(TAG, "Pair volume: failed to create client for %s", ip_str);
    } else {
      esp_http_client_set_method(client, HTTP_METHOD_POST);
      esp_http_client_set_header(client, "Content-Type", "application/json");
      esp_http_client_set_post_field(client, body, body_len);
      esp_err_t err = esp_http_client_perform(client);
      int status = esp_http_client_get_status_code(client);
      esp_http_client_cleanup(client);
      if (err == ESP_OK) {
        ESP_LOGI(TAG, "Pair volume: %s -> %d", ip_str, status);
        updated = true;
        break;
      }
      ESP_LOGW(TAG, "Pair volume: attempt %d failed for %s (%s)", attempt + 1,
               ip_str, esp_err_to_name(err));
    }
    if (attempt + 1 < PAIR_VOLUME_HTTP_RETRIES) {
      vTaskDelay(pdMS_TO_TICKS(100));
    }
  }
  return updated;
}

static void pair_volume_task(void *arg) {
  (void)arg;

  float volume_db;
  while (xQueueReceive(s_pair_volume_queue, &volume_db, portMAX_DELAY) ==
         pdTRUE) {
    char body[96];
    int body_len =
        snprintf(body, sizeof(body), "{\"volume_db\":%.2f,\"persist\":false}",
                 volume_db);

    esp_ip4_addr_t ips[PAIR_MAX_FOLLOWERS];
    portENTER_CRITICAL(&s_pair_follower_ips_lock);
    memcpy(ips, s_pair_follower_ips, sizeof(ips));
    portEXIT_CRITICAL(&s_pair_follower_ips_lock);

    for (size_t i = 0; i < PAIR_MAX_FOLLOWERS; i++) {
      if (ips[i].addr == 0) {
        continue;
      }
      char ip_str[16];
      snprintf(ip_str, sizeof(ip_str), IPSTR, IP2STR(&ips[i]));
      (void)pair_volume_post(ip_str, body, body_len);
    }
  }
}

void mdns_airplay_update_pair_volume(float volume_db) {
  if (!settings_airplay_pair_enabled() || !settings_airplay_pair_leader() ||
      !s_pair_volume_queue) {
    return;
  }
  (void)xQueueOverwrite(s_pair_volume_queue, &volume_db);
}

void mdns_airplay_init(void) {
  char mac_str[18];
  char device_id[18];
  char features_str[32];
  char service_name[80];
  char pk_str[65]; // 32 bytes = 64 hex chars + null
  char device_name[65];
  char hostname[MDNS_HOSTNAME_MAX_LEN + 1];

  // Get device name from settings. This is the user-facing name and stays
  // UTF-8 for the service instance names below; only the hostname is
  // restricted to ASCII.
  settings_get_device_name(device_name, sizeof(device_name));
  settings_device_name_to_hostname(device_name, hostname, sizeof(hostname));

  // Get MAC address
  wifi_get_mac_str(mac_str, sizeof(mac_str));
  strncpy(device_id, mac_str, sizeof(device_id));

  // Get real Ed25519 public key from HAP module
  const uint8_t *pk = hap_get_public_key();
  for (int i = 0; i < 32; i++) {
    snprintf(pk_str + (size_t)i * 2, 3, "%02x", pk[i]);
  }

  // Format features as "hi,lo" hex string
  uint64_t features = airplay_features();
  snprintf(features_str, sizeof(features_str), "0x%X,0x%X",
           (unsigned)(features & 0xFFFFFFFF), (unsigned)(features >> 32));

  // Create service name for RAOP: <mac>@<name>
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  snprintf(service_name, sizeof(service_name), "%02X%02X%02X%02X%02X%02X@%s",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], device_name);

  // Initialize mDNS
  ESP_ERROR_CHECK(mdns_init());

  // Set hostname. A bad name must not panic the device, so this is logged
  // like the service registrations below rather than ESP_ERROR_CHECK'd.
  esp_err_t err_host = mdns_hostname_set(hostname);
  if (err_host != ESP_OK) {
    ESP_LOGE(TAG, "Failed to set mDNS hostname '%s': %s", hostname,
             esp_err_to_name(err_host));
  } else {
    ESP_LOGI(TAG, "mDNS hostname: %s.local (device name: %s)", hostname,
             device_name);
  }

  const bool airplay_v1 = settings_airplay_v1();

  char status_flags[16];
  char acl[8];
  format_status(status_flags, sizeof(status_flags), acl, sizeof(acl));

  if (!airplay_v1) {
    // ========================================
    // _airplay._tcp service
    // Only registered for AirPlay 2 mode
    // ========================================
    // Beyond the AirPlay basics, this carries the fields third-party speakers
    // that the Home app lists (a JBL soundbar, shairport-sync, the openairplay
    // receiver) all advertise: protovers, and gid/gcgl saying the speaker is
    // its own group. gid is the pi until a group exists, as on those.
    char pair_gid[128] = "";
    char pair_id[SETTINGS_AIRPLAY_PAIR_ID_LEN + 1];
    char pair_name[SETTINGS_AIRPLAY_PAIR_NAME_MAX_LEN + 1];
    if (settings_airplay_pair_enabled()) {
      settings_get_airplay_pair_id(pair_id, sizeof(pair_id));
      settings_get_airplay_pair_name(pair_name, sizeof(pair_name));
      snprintf(pair_gid, sizeof(pair_gid), "%s+%d+%s", pair_id,
               settings_airplay_pair_leader() ? 0 : 1, hap_get_pi());
      ESP_LOGI(TAG, "AirPlay group: gid=%s", pair_gid);
    }

    mdns_txt_item_t airplay_txt[21];
    size_t txt_count = 0;
    airplay_txt[txt_count++] = (mdns_txt_item_t){"acl", acl};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"deviceid", device_id};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"features", features_str};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"flags", status_flags};
    airplay_txt[txt_count++] =
        (mdns_txt_item_t){"fv", esp_app_get_description()->version};
    if (settings_airplay_pair_enabled()) {
      airplay_txt[txt_count++] = (mdns_txt_item_t){"gcgl", "1"};
      airplay_txt[txt_count++] = (mdns_txt_item_t){"gid", pair_gid};
      airplay_txt[txt_count++] = (mdns_txt_item_t){"gpn", pair_name};
      airplay_txt[txt_count++] = (mdns_txt_item_t){"igl", "1"};
      airplay_txt[txt_count++] = (mdns_txt_item_t){"tsid", pair_id};
      airplay_txt[txt_count++] =
          (mdns_txt_item_t){"tsm", settings_airplay_pair_leader() ? "0" : "1"};
    } else {
      airplay_txt[txt_count++] = (mdns_txt_item_t){"gcgl", "0"};
      airplay_txt[txt_count++] = (mdns_txt_item_t){"gid", hap_get_pi()};
    }
    airplay_txt[txt_count++] =
        (mdns_txt_item_t){"manufacturer", AIRPLAY_MANUFACTURER};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"model", AIRPLAY_MODEL};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"pi", hap_get_pi()};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"pk", pk_str};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"protovers", "1.1"};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"psi", hap_get_psi()};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"rsf", "0x0"};
    airplay_txt[txt_count++] = (mdns_txt_item_t){"serialNumber", device_id};
    airplay_txt[txt_count++] =
        (mdns_txt_item_t){"srcvers", AIRPLAY_SOURCE_VERSION};
    airplay_txt[txt_count++] =
        (mdns_txt_item_t){"vv", AIRPLAY_PROTOCOL_VERSION};

    esp_err_t err =
        mdns_service_add(device_name, "_airplay", "_tcp", airplay_rtsp_port(),
                         airplay_txt, txt_count);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "Failed to add _airplay._tcp service: %s",
               esp_err_to_name(err));
    }
  }

  // ========================================
  // _raop._tcp service
  // RAOP = Remote Audio Output Protocol
  // Service name format: <MAC>@<DeviceName>
  // ========================================
  esp_err_t err_raop;
  if (airplay_v1) {
    // AirPlay v1 (classic RAOP). This mirrors shairport-sync's classic record
    // (bonjour_strings.c), which is the advertisement Apple Music on Windows
    // accepts — it rejects anything carrying AirPlay 2 markers. No features, no
    // pk, no HAP pairing.
    mdns_txt_item_t raop_txt[] = {
        {"am", AIRPLAY_V1_MODEL},
        {"ch", "2"},    // Channels
        {"cn", "0,1"},  // Audio codecs: PCM, ALAC
        {"da", "true"}, // Digest auth
        {"ek", "1"},    // Encryption key available
        {"et", "0,1"},  // Encryption types: none, RSA
        {"fv", esp_app_get_description()->version}, // Firmware version
        {"md", AIRPLAY_METADATA_TYPES},             // Metadata types
        {"pw", "false"},                            // No password required
        {"sf", AIRPLAY_FLAGS},                      // Status flags
        {"sr", "44100"},                            // Sample rate
        {"ss", "16"},                               // Sample size (bits)
        {"sv", "false"},                            // Server version (unused)
        {"tp", "UDP"},                              // Transport protocol
        {"vn", "65537"},                            // Version number
        {"vs", AIRPLAY_V1_SOURCE_VERSION},          // Source version
        {"txtvers", "1"},                           // TXT record version
    };
    err_raop =
        mdns_service_add(service_name, "_raop", "_tcp", airplay_rtsp_port(),
                         raop_txt, sizeof(raop_txt) / sizeof(raop_txt[0]));
  } else {
    // Dual-mode: include et=1 (RSA) so RAOP-only clients (TuneBlade, AirMusic,
    // shairtunes2, etc.) accept the advertisement, while keeping et=3,5 for
    // AirPlay 2 FairPlay/MFi-SAP. ek=1 advertises that an RSA-encrypted key
    // can be supplied via SDP rsaaeskey: at ANNOUNCE time.
    mdns_txt_item_t raop_txt[] = {
        {"am", AIRPLAY_MODEL},
        {"cn", "0,1,2,3"},              // Audio codecs: PCM, ALAC, AAC, AAC-ELD
        {"da", "true"},                 // Digest auth
        {"ek", "1"},                    // Encryption key available (RSA)
        {"et", "0,1,3,5"},              // Encryption types
        {"ft", features_str},           // Features (same as airplay)
        {"md", AIRPLAY_METADATA_TYPES}, // Metadata types
        {"pk", pk_str},                 // Public key
        {"sf", status_flags},           // Status flags
        {"tp", "UDP"},                  // Transport protocol
        {"vn", "65537"},                // Version number
        {"vs", AIRPLAY_SOURCE_VERSION},
        {"vv", AIRPLAY_PROTOCOL_VERSION},
    };
    err_raop =
        mdns_service_add(service_name, "_raop", "_tcp", airplay_rtsp_port(),
                         raop_txt, sizeof(raop_txt) / sizeof(raop_txt[0]));
  }
  if (err_raop != ESP_OK) {
    ESP_LOGE(TAG, "Failed to add _raop._tcp service: %s",
             esp_err_to_name(err_raop));
  }
  ESP_LOGI(TAG, "_raop._tcp advertised on port %d (AirPlay %s)",
           airplay_rtsp_port(), airplay_v1 ? "1" : "2");

  hap_pairings_set_change_cb(mdns_airplay_refresh_status);

  if (s_pair_volume_queue == NULL) {
    s_pair_volume_queue = xQueueCreate(PAIR_VOLUME_QUEUE_SIZE, sizeof(float));
  }
  if (s_pair_volume_queue &&
      xTaskCreate(pair_volume_task, "pair_volume", PAIR_VOLUME_TASK_STACK, NULL,
                  tskIDLE_PRIORITY + 1, NULL) != pdPASS) {
    ESP_LOGE(TAG, "Failed to create pair volume task");
  }
  if (settings_airplay_pair_enabled() && settings_airplay_pair_leader() &&
      !s_pair_discovery_task_running) {
    s_pair_discovery_task_running = true;
    if (xTaskCreate(pair_discovery_task, "pair_discover",
                    PAIR_DISCOVERY_TASK_STACK, NULL, tskIDLE_PRIORITY + 1,
                    NULL) != pdPASS) {
      s_pair_discovery_task_running = false;
      ESP_LOGE(TAG, "Failed to create pair discovery task");
    }
  }
}
