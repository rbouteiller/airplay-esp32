// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mdns.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "hap.h"
#include "hap_pairings.h"
#include "mdns_airplay.h"
#include "rtsp_handlers.h"
#include "rtsp_server.h"
#include "wifi.h"
#include "settings.h"

static const char *TAG = "mdns_airplay";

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

// Values of the _airplay._tcp TXT record that are fixed at boot, kept so a
// status change can republish the whole record in one announcement.
static char s_device_id[18];
static char s_features[32];
static char s_pk[65]; // 32 bytes = 64 hex chars + null

// Serialises refreshes: the pairing store and the RTSP session call in from
// different tasks.
static SemaphoreHandle_t s_refresh_lock;

// Values that change while running: status flags, acl and the group fields.
typedef struct {
  char flags[16];
  char acl[8];
  char gid[40];
  const char *gcgl;
  bool group_leader_field;
} airplay_status_txt_t;

static void read_status(airplay_status_txt_t *st) {
  snprintf(st->flags, sizeof(st->flags), "0x%" PRIX32, airplay_status_flags());
  snprintf(st->acl, sizeof(st->acl), "%u", hap_homekit_acl());

  // While a sender plays, the speaker is in that sender's group: gid is its
  // groupUUID and gcgl says whether the group has a leader, as shairport-sync
  // advertises. Until then gid is the pi, the speaker's own group.
  rtsp_session_advert_t advert;
  rtsp_session_advert_get(&advert);
  strlcpy(st->gid, advert.group_uuid[0] ? advert.group_uuid : hap_get_pi(),
          sizeof(st->gid));
  st->gcgl = advert.group_has_leader ? "1" : "0";
  // isGroupLeader=0 goes with status flag bit 11 (shairport-sync's
  // mdns_services.c): the speaker relays MediaRemote but leads no group.
  st->group_leader_field = advert.relay;
}

// Fills items (at least AIRPLAY_TXT_MAX) and returns how many were used.
#define AIRPLAY_TXT_MAX 18
static size_t build_airplay_txt(mdns_txt_item_t *items,
                                const airplay_status_txt_t *st) {
  // Beyond the AirPlay basics, this carries the fields third-party speakers
  // that the Home app lists (a JBL soundbar, shairport-sync, the openairplay
  // receiver) all advertise: protovers, and gid/gcgl naming the speaker's
  // group.
  size_t n = 0;
  items[n++] = (mdns_txt_item_t){"acl", st->acl}; // HomeKit access control
  items[n++] = (mdns_txt_item_t){"deviceid", s_device_id};
  items[n++] = (mdns_txt_item_t){"features", s_features};
  items[n++] = (mdns_txt_item_t){"flags", st->flags};
  items[n++] = (mdns_txt_item_t){"fv", esp_app_get_description()->version};
  items[n++] = (mdns_txt_item_t){"gcgl", st->gcgl}; // Group has a leader
  items[n++] = (mdns_txt_item_t){"gid", st->gid};   // Group UUID
  if (st->group_leader_field) {
    items[n++] = (mdns_txt_item_t){"isGroupLeader", "0"};
  }
  items[n++] = (mdns_txt_item_t){"manufacturer", AIRPLAY_MANUFACTURER};
  items[n++] = (mdns_txt_item_t){"model", AIRPLAY_MODEL};
  items[n++] = (mdns_txt_item_t){"pi", hap_get_pi()}; // Pairing UUID
  items[n++] = (mdns_txt_item_t){"pk", s_pk};
  items[n++] = (mdns_txt_item_t){"protovers", "1.1"};
  // Public system identifier UUID
  items[n++] = (mdns_txt_item_t){"psi", hap_get_psi()};
  // Required sender features: none
  items[n++] = (mdns_txt_item_t){"rsf", "0x0"};
  items[n++] = (mdns_txt_item_t){"serialNumber", s_device_id};
  items[n++] = (mdns_txt_item_t){"srcvers", AIRPLAY_SOURCE_VERSION};
  items[n++] = (mdns_txt_item_t){"vv", AIRPLAY_PROTOCOL_VERSION};
  return n;
}

/* Called by the pairing store when the Home app turns HomeKit access control
 * on or off, changes its level, or the accessory is unpaired, and by the RTSP
 * server when a session starts or ends (relay flag, group). */
static void mdns_airplay_refresh_status(void) {
  if (settings_airplay_v1() || s_refresh_lock == NULL) {
    return; // Nothing advertised depends on HomeKit or the session.
  }
  xSemaphoreTake(s_refresh_lock, portMAX_DELAY);
  airplay_status_txt_t st;
  read_status(&st);
  mdns_txt_item_t items[AIRPLAY_TXT_MAX];
  size_t n = build_airplay_txt(items, &st);

  esp_err_t err = mdns_service_txt_set("_airplay", "_tcp", items, (uint8_t)n);
  if (err == ESP_OK) {
    err = mdns_service_txt_item_set("_raop", "_tcp", "sf", st.flags);
  }
  xSemaphoreGive(s_refresh_lock);
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "Failed to update status TXT records: %s",
             esp_err_to_name(err));
    return;
  }
  ESP_LOGI(TAG, "Status flags now %s, acl %s, gid %s, gcgl %s%s", st.flags,
           st.acl, st.gid, st.gcgl,
           st.group_leader_field ? ", isGroupLeader 0" : "");
}

void mdns_airplay_init(void) {
  char mac_str[18];
  char service_name[80];
  char device_name[65];
  char hostname[MDNS_HOSTNAME_MAX_LEN + 1];

  // Get device name from settings. This is the user-facing name and stays
  // UTF-8 for the service instance names below; only the hostname is
  // restricted to ASCII.
  settings_get_device_name(device_name, sizeof(device_name));
  settings_device_name_to_hostname(device_name, hostname, sizeof(hostname));

  // Get MAC address
  wifi_get_mac_str(mac_str, sizeof(mac_str));
  strlcpy(s_device_id, mac_str, sizeof(s_device_id));

  // Get real Ed25519 public key from HAP module
  const uint8_t *pk = hap_get_public_key();
  for (int i = 0; i < 32; i++) {
    snprintf(s_pk + (size_t)i * 2, 3, "%02x", pk[i]);
  }

  // Format features as "hi,lo" hex string
  uint64_t features = airplay_features();
  snprintf(s_features, sizeof(s_features), "0x%X,0x%X",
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

  if (s_refresh_lock == NULL) {
    s_refresh_lock = xSemaphoreCreateMutex();
  }
  airplay_status_txt_t st;
  read_status(&st);

  if (!airplay_v1) {
    // ========================================
    // _airplay._tcp service
    // Only registered for AirPlay 2 mode
    // ========================================
    mdns_txt_item_t airplay_txt[AIRPLAY_TXT_MAX];
    size_t airplay_txt_count = build_airplay_txt(airplay_txt, &st);

    esp_err_t err =
        mdns_service_add(device_name, "_airplay", "_tcp", airplay_rtsp_port(),
                         airplay_txt, airplay_txt_count);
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
        {"ft", s_features},             // Features (same as airplay)
        {"md", AIRPLAY_METADATA_TYPES}, // Metadata types
        {"pk", s_pk},                   // Public key
        {"sf", st.flags},               // Status flags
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
  rtsp_session_advert_set_change_cb(mdns_airplay_refresh_status);
}
