// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "group_volume.h"
#include "web_server.h"

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_http_server.h"
#include "esp_system.h"
#include "cJSON.h"
#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <math.h>
#include <sys/stat.h>
#include <dirent.h>

#include "esp_wifi.h"

#include "playback_control.h"
#include "settings.h"
#include "mdns_airplay.h"
#include "led.h"
#include "wifi.h"
#include "ethernet.h"
#include "ota.h"
#include "log_stream.h"
#include "rtsp_server.h"
#include "hap.h"
#include "hap_pairings.h"
#include "playback_events.h"
#include "audio_delay.h"
#include "audio_latency.h"
#include "audio_output.h"
#include "audio_sweep.h"
#include "esp_app_desc.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#ifdef CONFIG_BT_A2DP_ENABLE
#include "a2dp_sink.h"
#endif

#ifdef CONFIG_SENDSPIN_ENABLE
#include "sendspin.h"
#endif

#ifdef CONFIG_DAC_TAS58XX
#include "dac_tas58xx.h"
#endif

#ifdef CONFIG_AUDIO_EQ
#include "audio_eq.h"
#endif

#include "board_config.h"

#ifdef CONFIG_SOFTWARE_EQ_AB
#include "eq_ab.h"
#endif

/* The /bq page and API run on the TAS58xx DSP or, for plain DACs, in
 * software: built in if the image has either, served if the board has one
 * (bq_available()). */
#if defined(CONFIG_DAC_TAS58XX) || defined(CONFIG_SOFTWARE_EQ)
#define HAS_BQ_API 1
static bool bq_available(void);
#endif

/* The DAC the board config names: every DAC driver may be in the image, but
 * only this one's endpoints are served. */
static bool board_dac_is(board_dac_type_t type) {
  return board_config_get()->dac.type == type;
}

#ifdef CONFIG_HUSB238A
#include "husb238a.h"
#endif

#ifdef CONFIG_DAC_TAS57XX
#include "dac_tas57xx.h"
#endif

/* Sub level-trim (2.1 subwoofer) is a TAS57xx concept: that driver flags one
 * device as the sub and offsets it from the master volume. The TAS58xx driver
 * trims every amplifier independently instead, through /api/bq. */
#if defined(CONFIG_DAC_TAS57XX)
#define DAC_HAS_SUB_OFFSET       1
#define DAC_SUB_OFFSET_MIN_DB    TAS57XX_SUB_OFFSET_MIN_DB
#define DAC_SUB_OFFSET_MAX_DB    TAS57XX_SUB_OFFSET_MAX_DB
#define dac_get_sub_offset_db()  dac_tas57xx_get_sub_offset_db()
#define dac_set_sub_offset_db(x) dac_tas57xx_set_sub_offset_db(x)
/* The trim only moves devices flagged is_sub, which is index > 0, so a
 * single-amplifier board has nothing for it to act on. */
#define dac_has_sub() (dac_tas57xx_get_device_count() > 1)
/* Per-channel level and mute, which only the TAS57xx driver implements. */
#define DAC_HAS_CH_TRIM    1
#define DAC_CH_TRIM_MIN_DB TAS57XX_CH_TRIM_MIN_DB
#define DAC_CH_TRIM_MAX_DB TAS57XX_CH_TRIM_MAX_DB
#endif

static const char *TAG = "web_server";
static httpd_handle_t s_server = NULL;

/* ------------------------------------------------------------------ */
/* Cross-site request guard                                            */
/* ------------------------------------------------------------------ */

/* The API has no login, so a page on any other site that a browser on the
 * LAN opens could otherwise use it: a cross-site POST of a plain-text body
 * needs no preflight, so it would reach the handler, which takes any body.
 * A browser marks such a request with an Origin that is not this device's.
 * The other route is DNS rebinding, where the other site points its own name
 * at this device and the browser treats the device as that site, so the
 * Origin matches; the Host then carries the other site's name. So the API
 * refuses a request whose Host is a name a public domain could hold, and one
 * whose Origin is not http://<Host>. A request with no Origin (curl, scripts,
 * Music Assistant) passes, so neither needs to change. */

// Suffixes home networks and their routers use; .fritz.box is AVM's, which
// AVM holds so that nobody else can.
static const char *const LOCAL_SUFFIXES[] = {
    ".local",    ".lan",         ".home",      ".home.arpa",
    ".internal", ".localdomain", ".fritz.box",
};

// Longer Host or Origin values are refused rather than truncated.
#define GUARD_HDR_MAX 128

static bool host_is_local(const char *host) {
  size_t len = strlen(host);
  if (host[0] == '[') {
    return true; // IPv6 literal
  }
  const char *colon = strrchr(host, ':');
  if (colon) {
    len = (size_t)(colon - host);
  }
  if (len > 0 && host[len - 1] == '.') {
    len--; // fully qualified form
  }
  if (len == 0) {
    return false;
  }

  bool has_dot = false;
  bool ipv4 = true;
  for (size_t i = 0; i < len; i++) {
    if (host[i] == '.') {
      has_dot = true;
    } else if (!isdigit((unsigned char)host[i])) {
      ipv4 = false;
    }
  }
  if (ipv4 || !has_dot) {
    return true; // address, or a single-label name
  }
  for (size_t i = 0; i < sizeof(LOCAL_SUFFIXES) / sizeof(LOCAL_SUFFIXES[0]);
       i++) {
    size_t n = strlen(LOCAL_SUFFIXES[i]);
    if (len > n && strncasecmp(host + len - n, LOCAL_SUFFIXES[i], n) == 0) {
      return true;
    }
  }
  return false;
}

bool web_request_trusted(httpd_req_t *req) {
  char host[GUARD_HDR_MAX] = "";
  char origin[GUARD_HDR_MAX] = "";

  size_t len = httpd_req_get_hdr_value_len(req, "Host");
  if (len > 0) {
    if (len >= sizeof(host) ||
        httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host)) !=
            ESP_OK ||
        !host_is_local(host)) {
      ESP_LOGW(TAG, "Refused %s: Host is not a local name", req->uri);
      return false;
    }
  }

  len = httpd_req_get_hdr_value_len(req, "Origin");
  if (len > 0) {
    static const char http_scheme[] = "http://";
    static const char https_scheme[] = "https://";
    if (len >= sizeof(origin) ||
        httpd_req_get_hdr_value_str(req, "Origin", origin, sizeof(origin)) !=
            ESP_OK) {
      ESP_LOGW(TAG, "Refused %s: bad Origin header", req->uri);
      return false;
    }
    const char *origin_host = NULL;
    if (strncasecmp(origin, http_scheme, sizeof(http_scheme) - 1) == 0) {
      origin_host = origin + sizeof(http_scheme) - 1;
    } else if (strncasecmp(origin, https_scheme, sizeof(https_scheme) - 1) ==
               0) {
      origin_host = origin + sizeof(https_scheme) - 1;
    }
    if (!origin_host || strcasecmp(origin_host, host) != 0) {
      ESP_LOGW(TAG, "Refused %s: Origin %s is another site", req->uri, origin);
      return false;
    }
  }
  return true;
}

typedef esp_err_t (*uri_handler_fn)(httpd_req_t *req);

// More than the server's max_uri_handlers can reach.
#define API_HANDLERS_MAX 96
static uri_handler_fn s_api_handlers[API_HANDLERS_MAX];
static size_t s_api_handler_count;

static esp_err_t api_guard(httpd_req_t *req) {
  if (!web_request_trusted(req)) {
    httpd_resp_send_err(req, HTTPD_403_FORBIDDEN,
                        "Refused: only this device's own pages may use its "
                        "API. Open them by IP address or <name>.local.");
    // Close rather than drain what may be a whole firmware image.
    return ESP_FAIL;
  }
  const uri_handler_fn *handler = (const uri_handler_fn *)req->user_ctx;
  return (*handler)(req);
}

/* Registers a handler, routing everything under /api/ through the guard.
 * The real handler rides in user_ctx, which no handler here uses. */
static void register_uri(httpd_uri_t *uri) {
  if (strncmp(uri->uri, "/api/", 5) == 0) {
    if (s_api_handler_count == API_HANDLERS_MAX) {
      ESP_LOGE(TAG, "No guard slot for %s; not registered", uri->uri);
      return;
    }
    s_api_handlers[s_api_handler_count] = uri->handler;
    uri->user_ctx = (void *)&s_api_handlers[s_api_handler_count++];
    uri->handler = api_guard;
  }
  httpd_register_uri_handler(s_server, uri);
}

#define SPIFFS_CHUNK_SIZE 1024

static esp_err_t serve_spiffs_file(httpd_req_t *req, const char *path,
                                   const char *content_type) {
  // The image only ever stores <path>.gz, so trying the plain name first is
  // what lets a page uploaded over /api/fs replace the one that shipped.
  bool gzipped = false;
  FILE *f = fopen(path, "r");
  if (!f) {
    char gz_path[96];
    snprintf(gz_path, sizeof(gz_path), "%s.gz", path);
    gzipped = true;
    f = fopen(gz_path, "r");
  }
  if (!f) {
    ESP_LOGE(TAG, "Failed to open %s", path);
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "File not found");
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, content_type);
  if (gzipped) {
    httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
  }
  char buf[SPIFFS_CHUNK_SIZE];
  size_t n;
  do {
    n = fread(buf, 1, sizeof(buf), f);
    if (n > 0 && httpd_resp_send_chunk(req, buf, (ssize_t)n) != ESP_OK) {
      fclose(f);
      httpd_resp_send_chunk(req, NULL, 0);
      return ESP_FAIL;
    }
  } while (n == sizeof(buf));
  fclose(f);
  httpd_resp_send_chunk(req, NULL, 0);
  return ESP_OK;
}

/* The settings pages, the log viewer, and the stylesheet and script every
 * page shares. Each is a file in SPIFFS, so it can be replaced on its own
 * over /api/fs/upload. */
typedef struct {
  const char *uri;
  const char *path;
  const char *type;
} static_file_t;

static const static_file_t STATIC_FILES[] = {
    {"/", "/spiffs/www/index.html", "text/html"},
    // Playback and audio settings are on the main page now.
    {"/config", "/spiffs/www/index.html", "text/html"},
    {"/network", "/spiffs/www/network.html", "text/html"},
    // The speed test is part of the Network page now; keep old links working.
    {"/speedtest", "/spiffs/www/network.html", "text/html"},
    {"/logs", "/spiffs/www/logs.html", "text/html"},
    {"/hardware", "/spiffs/www/hardware.html", "text/html"},
    {"/calibrate", "/spiffs/www/calibrate.html", "text/html"},
    {"/app.css", "/spiffs/www/app.css", "text/css; charset=utf-8"},
    {"/shell.js", "/spiffs/www/shell.js", "text/javascript; charset=utf-8"},
};

static esp_err_t static_file_handler(httpd_req_t *req) {
  const static_file_t *file = req->user_ctx;
  return serve_spiffs_file(req, file->path, file->type);
}

// API handlers
static esp_err_t favicon_handler(httpd_req_t *req) {
  httpd_resp_set_status(req, "204 No Content");
  httpd_resp_send(req, NULL, 0);
  return ESP_OK;
}

// Tiny endpoint used by JS for RTT timing. Returns minimal body.
static esp_err_t speedtest_ping_handler(httpd_req_t *req) {
  httpd_resp_set_type(req, "text/plain");
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");
  httpd_resp_send(req, "ok", 2);
  return ESP_OK;
}

// Streams `bytes` octets of filler data so the browser can measure DL speed.
// Capped to avoid pathological requests starving audio.
#define SPEEDTEST_MAX_BYTES ((size_t)16 * 1024 * 1024)
#define SPEEDTEST_CHUNK     2048

static esp_err_t speedtest_download_handler(httpd_req_t *req) {
  size_t bytes = (size_t)1024 * 1024;
  char qbuf[64];
  if (httpd_req_get_url_query_str(req, qbuf, sizeof(qbuf)) == ESP_OK) {
    char val[16];
    if (httpd_query_key_value(qbuf, "bytes", val, sizeof(val)) == ESP_OK) {
      long v = strtol(val, NULL, 10);
      if (v > 0) {
        bytes = (size_t)v;
      }
    }
  }
  if (bytes > SPEEDTEST_MAX_BYTES) {
    bytes = SPEEDTEST_MAX_BYTES;
  }

  // Reuse a single buffer of filler bytes. Static so we don't repeatedly
  // hammer the heap; content is irrelevant but non-zero to thwart any
  // compression along the way.
  static uint8_t filler[SPEEDTEST_CHUNK];
  static bool filler_init = false;
  if (!filler_init) {
    for (size_t i = 0; i < sizeof(filler); i++) {
      filler[i] = (uint8_t)(i * 37);
    }
    filler_init = true;
  }

  httpd_resp_set_type(req, "application/octet-stream");
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");

  size_t remaining = bytes;
  while (remaining > 0) {
    ssize_t n =
        remaining < SPEEDTEST_CHUNK ? (ssize_t)remaining : SPEEDTEST_CHUNK;
    if (httpd_resp_send_chunk(req, (const char *)filler, n) != ESP_OK) {
      return ESP_FAIL;
    }
    remaining -= (size_t)n;
  }
  httpd_resp_send_chunk(req, NULL, 0);
  return ESP_OK;
}

// Consumes a POST body and reports how many bytes were received.
static esp_err_t speedtest_upload_handler(httpd_req_t *req) {
  size_t total = req->content_len;
  size_t got = 0;
  uint8_t buf[SPEEDTEST_CHUNK];
  while (got < total) {
    size_t want = total - got;
    if (want > sizeof(buf)) {
      want = sizeof(buf);
    }
    int r = httpd_req_recv(req, (char *)buf, want);
    if (r <= 0) {
      if (r == HTTPD_SOCK_ERR_TIMEOUT) {
        continue;
      }
      return ESP_FAIL;
    }
    got += (size_t)r;
  }
  char reply[64];
  int n = snprintf(reply, sizeof(reply), "received=%u", (unsigned)got);
  httpd_resp_set_type(req, "text/plain");
  httpd_resp_send(req, reply, n);
  return ESP_OK;
}

// Captive portal detection handlers
// These endpoints are requested by various OS to detect captive portals
static esp_err_t captive_portal_redirect(httpd_req_t *req) {
  // Straight to the Wi-Fi setup: it is what the setup network is for
  httpd_resp_set_status(req, "302 Found");
  httpd_resp_set_hdr(req, "Location", "http://192.168.4.1/network");
  httpd_resp_send(req, NULL, 0);
  return ESP_OK;
}

// Apple devices (iOS/macOS) check these
static esp_err_t captive_apple_handler(httpd_req_t *req) {
  // Apple expects specific response, redirect instead
  return captive_portal_redirect(req);
}

// Android checks this
static esp_err_t captive_android_handler(httpd_req_t *req) {
  // Android expects 204 for no captive portal, anything else triggers portal
  return captive_portal_redirect(req);
}

// Windows checks this
static esp_err_t captive_windows_handler(httpd_req_t *req) {
  return captive_portal_redirect(req);
}

static esp_err_t wifi_scan_handler(httpd_req_t *req) {
  wifi_ap_record_t *ap_list = NULL;
  uint16_t ap_count = 0;

  cJSON *json = cJSON_CreateObject();
  esp_err_t err = wifi_scan(&ap_list, &ap_count);

  if (err == ESP_OK && ap_list) {
    cJSON *networks = cJSON_CreateArray();
    for (uint16_t i = 0; i < ap_count; i++) {
      cJSON *net = cJSON_CreateObject();
      cJSON_AddStringToObject(net, "ssid", (char *)ap_list[i].ssid);
      cJSON_AddNumberToObject(net, "rssi", ap_list[i].rssi);
      cJSON_AddNumberToObject(net, "channel", ap_list[i].primary);
      cJSON_AddItemToArray(networks, net);
    }
    cJSON_AddItemToObject(json, "networks", networks);
    cJSON_AddBoolToObject(json, "success", true);
    free(ap_list);
  } else {
    cJSON_AddBoolToObject(json, "success", false);
    cJSON_AddStringToObject(json, "error", esp_err_to_name(err));
  }

  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);

  return ESP_OK;
}

static esp_err_t wifi_config_handler(httpd_req_t *req) {
  char content[512];
  int ret = httpd_req_recv(req, content, sizeof(content) - 1);
  if (ret <= 0) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  content[ret] = '\0';

  cJSON *json = cJSON_Parse(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *ssid_json = cJSON_GetObjectItem(json, "ssid");
  cJSON *password_json = cJSON_GetObjectItem(json, "password");

  cJSON *response = cJSON_CreateObject();
  bool restart = false;
  if (ssid_json && cJSON_IsString(ssid_json)) {
    const char *ssid = cJSON_GetStringValue(ssid_json);
    const char *password = password_json && cJSON_IsString(password_json)
                               ? cJSON_GetStringValue(password_json)
                               : "";

    esp_err_t err = settings_set_wifi_credentials(ssid, password);
    if (err == ESP_OK) {
      cJSON_AddBoolToObject(response, "success", true);
      restart = true;
    } else {
      cJSON_AddBoolToObject(response, "success", false);
      cJSON_AddStringToObject(response, "error", esp_err_to_name(err));
    }
  } else {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Invalid SSID");
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);

  if (restart) {
    // Only after the reply has gone out: restarting first dropped the
    // connection, so the page reported "Load failed" for a save that worked.
    ESP_LOGI(TAG, "WiFi credentials saved. We are restarting...");
    vTaskDelay(pdMS_TO_TICKS(1000));
    esp_restart();
  }
  return ESP_OK;
}

static esp_err_t device_name_handler(httpd_req_t *req) {
  char content[256];
  int ret = httpd_req_recv(req, content, sizeof(content) - 1);
  if (ret <= 0) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  content[ret] = '\0';

  cJSON *json = cJSON_Parse(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *name_json = cJSON_GetObjectItem(json, "name");
  cJSON *response = cJSON_CreateObject();

  if (name_json && cJSON_IsString(name_json)) {
    const char *name = cJSON_GetStringValue(name_json);
    esp_err_t err = settings_set_device_name(name);
    if (err == ESP_OK) {
      wifi_set_hostname(name);
      ethernet_set_hostname(name);
      cJSON_AddBoolToObject(response, "success", true);
    } else {
      cJSON_AddBoolToObject(response, "success", false);
      cJSON_AddStringToObject(response, "error", esp_err_to_name(err));
    }
  } else {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Invalid name");
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);

  return ESP_OK;
}

/* Copy a JSON string field into a fixed metadata slot. Absent or non-string
 * fields are left zeroed, which listeners treat as "unchanged". */
static void metadata_copy_field(const cJSON *json, const char *key, char *dst) {
  const cJSON *item = cJSON_GetObjectItem(json, key);
  if (cJSON_IsString(item) && item->valuestring != NULL) {
    snprintf(dst, METADATA_STRING_MAX, "%s", item->valuestring);
  }
}

static uint32_t metadata_uint_field(const cJSON *json, const char *key) {
  const cJSON *item = cJSON_GetObjectItem(json, key);
  if (cJSON_IsNumber(item) && item->valuedouble > 0) {
    return (uint32_t)item->valuedouble;
  }
  return 0;
}

/* Push now-playing info from an external source, e.g. a host-side helper
 * feeding metadata for USB audio, which UAC itself cannot carry. */
static esp_err_t metadata_post_handler(httpd_req_t *req) {
  char content[512];
  int ret = httpd_req_recv(req, content, sizeof(content) - 1);
  if (ret <= 0) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  content[ret] = '\0';

  cJSON *json = cJSON_Parse(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  playback_event_data_t data = {0};
  metadata_copy_field(json, "title", data.metadata.title);
  metadata_copy_field(json, "artist", data.metadata.artist);
  metadata_copy_field(json, "album", data.metadata.album);
  metadata_copy_field(json, "genre", data.metadata.genre);
  data.metadata.duration_secs = metadata_uint_field(json, "duration");
  data.metadata.position_secs = metadata_uint_field(json, "position");
  cJSON_Delete(json);

  // Debug/manual injection: attribute it to whichever input owns the display
  // so it is not filtered out, or to AirPlay when the device is idle.
  const playback_source_t active = playback_events_active_source();
  playback_events_emit(active == PLAYBACK_SOURCE_NONE ? PLAYBACK_SOURCE_AIRPLAY
                                                      : active,
                       PLAYBACK_EVENT_METADATA, &data);

  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, "{\"success\":true}", HTTPD_RESP_USE_STRLEN);
  return ESP_OK;
}

static esp_err_t led_brightness_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddNumberToObject(json, "brightness", led_get_brightness());
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t led_brightness_post_handler(httpd_req_t *req) {
  char content[64];
  int ret = httpd_req_recv(req, content, sizeof(content) - 1);
  if (ret <= 0) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  content[ret] = '\0';

  cJSON *json = cJSON_Parse(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "brightness");
  if (val && cJSON_IsNumber(val)) {
    int b = (int)val->valuedouble;
    if (b < 0) {
      b = 0;
    }
    if (b > 255) {
      b = 255;
    }
    esp_err_t err = led_set_brightness((uint8_t)b);
    if (err == ESP_OK) {
      cJSON_AddBoolToObject(response, "success", true);
    } else {
      cJSON_AddBoolToObject(response, "success", false);
      cJSON_AddStringToObject(response, "error", esp_err_to_name(err));
    }
  } else {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error",
                            "Expected {\"brightness\": 0-255}");
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}

/* Read a whole request body into a NUL-terminated heap buffer. httpd_req_recv()
 * can return a short read, so keep going until the declared length arrives. */
static char *recv_body(httpd_req_t *req, size_t max_len) {
  size_t len = req->content_len;
  if (len == 0 || len > max_len) {
    return NULL;
  }
  char *buf = malloc(len + 1);
  if (!buf) {
    return NULL;
  }
  size_t got = 0;
  while (got < len) {
    int r = httpd_req_recv(req, buf + got, len - got);
    if (r <= 0) {
      free(buf);
      return NULL;
    }
    got += (size_t)r;
  }
  buf[len] = '\0';
  return buf;
}

/* True for a JSON number that is a whole value inside [lo, hi]. */
static bool json_int_in_range(const cJSON *v, int lo, int hi) {
  return cJSON_IsNumber(v) && v->valuedouble == (double)v->valueint &&
         v->valueint >= lo && v->valueint <= hi;
}

static esp_err_t channel_mode_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddNumberToObject(json, "mode", audio_output_get_channel_mode());
  cJSON_AddBoolToObject(json, "locked", audio_output_channel_mode_locked());
  cJSON_AddBoolToObject(json, "dsp", audio_output_channel_mode_in_dsp());
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t channel_mode_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "mode");
  if (json_int_in_range(val, AUDIO_CHANNEL_STEREO, AUDIO_CHANNEL_MONO)) {
    audio_output_set_channel_mode((audio_channel_mode_t)val->valueint);
    cJSON_AddBoolToObject(response, "success", true);
    /* Boards with two amplifiers keep stereo whatever was asked for. */
    cJSON_AddNumberToObject(response, "mode", audio_output_get_channel_mode());
    cJSON_AddBoolToObject(response, "locked",
                          audio_output_channel_mode_locked());
  } else {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Expected {\"mode\": 0-3}");
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}

/* The output latency the playout schedule compensates for, part by part, and
 * the user's trim on top of it (audio_latency.h). */
static void add_latency_json(cJSON *json) {
  audio_latency_t latency;
  audio_output_get_latency(&latency);
  const uint32_t dma_us = audio_output_get_hardware_latency_us();
  cJSON_AddNumberToObject(json, "trim_us", latency.trim_us);
  cJSON_AddNumberToObject(json, "min", -AUDIO_LATENCY_TRIM_MAX_US);
  cJSON_AddNumberToObject(json, "max", AUDIO_LATENCY_TRIM_MAX_US);
  cJSON_AddNumberToObject(json, "rate", audio_output_get_rate());
  cJSON_AddNumberToObject(json, "dma_us", dma_us);
  cJSON_AddNumberToObject(json, "fifo_us", latency.fifo_us);
  cJSON_AddNumberToObject(json, "resampler_us", latency.resampler_us);
  cJSON_AddNumberToObject(json, "output_delay_us", latency.channel_us);
  cJSON_AddNumberToObject(json, "dac_us", latency.dac_us);
  cJSON_AddStringToObject(json, "dac_source",
                          dac_delay_source_name(latency.dac_source));
  cJSON_AddStringToObject(json, "dac_preset", dac_output_delay_preset_name());
  cJSON_AddNumberToObject(json, "total_us",
                          (double)((int64_t)dma_us + latency.post_ring_us));
}

static esp_err_t latency_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  add_latency_json(json);
  char *json_str = cJSON_PrintUnformatted(json);
  cJSON_Delete(json);
  if (!json_str) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  return ESP_OK;
}

/* {"trim_us": n}: applied at once (the scheduler eases playout onto it, so
 * nothing jumps) and saved. */
static esp_err_t latency_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }
  const cJSON *trim = cJSON_GetObjectItem(json, "trim_us");
  cJSON *response = cJSON_CreateObject();
  if (json_int_in_range(trim, -AUDIO_LATENCY_TRIM_MAX_US,
                        AUDIO_LATENCY_TRIM_MAX_US)) {
    const int32_t applied = audio_latency_set_trim_us(trim->valueint);
    const esp_err_t err = settings_set_output_latency_trim_us(applied);
    cJSON_AddBoolToObject(response, "success", err == ESP_OK);
    if (err != ESP_OK) {
      cJSON_AddStringToObject(response, "error",
                              "Applied, but could not be saved");
    }
    add_latency_json(response);
  } else {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error",
                            "Expected {\"trim_us\": -50000..50000}");
  }
  cJSON_Delete(json);
  char *json_str = cJSON_PrintUnformatted(response);
  cJSON_Delete(response);
  if (!json_str) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  return ESP_OK;
}

/* AirPlay dB scale, matching playback_control's clamp. */
#define VOLUME_UI_MIN_DB (-30.0f)
#define VOLUME_UI_MAX_DB 0.0f

static esp_err_t volume_get_handler(httpd_req_t *req) {
  float db;
  const bool muted = playback_control_get_active_volume(&db);
  cJSON *json = cJSON_CreateObject();
  cJSON_AddNumberToObject(json, "volume_db", db);
  cJSON_AddNumberToObject(json, "min", VOLUME_UI_MIN_DB);
  cJSON_AddNumberToObject(json, "max", VOLUME_UI_MAX_DB);
  cJSON_AddBoolToObject(json, "muted", muted);
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t volume_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 512);
  if (!content) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid body");
    return ESP_FAIL;
  }
  cJSON *json = cJSON_Parse(content);
  free(content);
  cJSON *val = json ? cJSON_GetObjectItem(json, "volume_db") : NULL;
  if (!val || !cJSON_IsNumber(val)) {
    cJSON_Delete(json);
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Expected volume_db");
    return ESP_FAIL;
  }
  float db = (float)val->valuedouble;
  bool persist = cJSON_IsTrue(cJSON_GetObjectItem(json, "persist"));
  cJSON_Delete(json);
  if (db < VOLUME_UI_MIN_DB) {
    db = VOLUME_UI_MIN_DB;
  }
  if (db > VOLUME_UI_MAX_DB) {
    db = VOLUME_UI_MAX_DB;
  }
  playback_control_set_volume_db(db);
  if (persist) {
    settings_persist_volume();
  }

  cJSON *response = cJSON_CreateObject();
  cJSON_AddBoolToObject(response, "success", true);
  cJSON_AddNumberToObject(response, "volume_db", db);
  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(response);
  return ESP_OK;
}

#ifdef DAC_HAS_SUB_OFFSET
static esp_err_t sub_offset_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddNumberToObject(json, "offset", dac_get_sub_offset_db());
  cJSON_AddNumberToObject(json, "min", DAC_SUB_OFFSET_MIN_DB);
  cJSON_AddNumberToObject(json, "max", DAC_SUB_OFFSET_MAX_DB);
  cJSON_AddBoolToObject(json, "available", dac_has_sub());
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t sub_offset_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 2048);
  if (!content) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid body");
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "offset");
  if (val && cJSON_IsNumber(val)) {
    float off = (float)val->valuedouble;
    if (off < DAC_SUB_OFFSET_MIN_DB) {
      off = DAC_SUB_OFFSET_MIN_DB;
    }
    if (off > DAC_SUB_OFFSET_MAX_DB) {
      off = DAC_SUB_OFFSET_MAX_DB;
    }
    dac_set_sub_offset_db(off);
    if (settings_set_sub_offset(off) == ESP_OK) {
      cJSON_AddBoolToObject(response, "success", true);
    } else {
      cJSON_AddBoolToObject(response, "success", false);
      cJSON_AddStringToObject(response, "error", "Applied but could not save");
    }
  } else {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Expected {\"offset\": dB}");
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}
#endif /* DAC_HAS_SUB_OFFSET */

#ifdef DAC_HAS_CH_TRIM
static void ch_trim_add_state(cJSON *json) {
  cJSON *arr = cJSON_AddArrayToObject(json, "channels");
  for (int ch = 0; ch < TAS57XX_CHANNELS; ch++) {
    cJSON *o = cJSON_CreateObject();
    cJSON_AddNumberToObject(o, "trim", dac_tas57xx_get_channel_trim_db(ch));
    cJSON_AddBoolToObject(o, "mute", dac_tas57xx_get_channel_mute(ch));
    cJSON_AddItemToArray(arr, o);
  }
  cJSON_AddNumberToObject(json, "min", DAC_CH_TRIM_MIN_DB);
  cJSON_AddNumberToObject(json, "max", DAC_CH_TRIM_MAX_DB);
  /* A bridged amp plays both channels as one; the trims are kept but unused. */
  cJSON_AddBoolToObject(json, "bridged", dac_tas57xx_is_bridged());
}

static esp_err_t ch_trim_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  ch_trim_add_state(json);
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t ch_trim_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 512);
  if (!content) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid body");
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  cJSON *arr = json ? cJSON_GetObjectItem(json, "channels") : NULL;
  if (!cJSON_IsArray(arr) || cJSON_GetArraySize(arr) != TAS57XX_CHANNELS) {
    cJSON_Delete(json);
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Expected {\"channels\":[{\"trim\":dB,\"mute\":bool},"
                        "{...}]}");
    return ESP_FAIL;
  }

  /* Mute is a listening aid rather than a setting, so only the trims are
   * written back to NVS. */
  bool trim_changed = false;
  for (int ch = 0; ch < TAS57XX_CHANNELS; ch++) {
    cJSON *o = cJSON_GetArrayItem(arr, ch);
    cJSON *trim = cJSON_GetObjectItem(o, "trim");
    cJSON *mute = cJSON_GetObjectItem(o, "mute");
    if (cJSON_IsNumber(trim)) {
      dac_tas57xx_set_channel_trim_db(ch, (float)trim->valuedouble);
      trim_changed = true;
    }
    if (cJSON_IsBool(mute)) {
      dac_tas57xx_set_channel_mute(ch, cJSON_IsTrue(mute));
    }
  }
  cJSON_Delete(json);

  esp_err_t save_err = ESP_OK;
  if (trim_changed) {
    float saved[TAS57XX_CHANNELS];
    for (int ch = 0; ch < TAS57XX_CHANNELS; ch++) {
      saved[ch] = dac_tas57xx_get_channel_trim_db(ch);
    }
    save_err = settings_set_channel_trim(saved);
  }

  cJSON *response = cJSON_CreateObject();
  ch_trim_add_state(response);
  if (save_err == ESP_OK) {
    cJSON_AddBoolToObject(response, "success", true);
  } else {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Applied but could not save");
  }
  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(response);
  return ESP_OK;
}
#endif /* DAC_HAS_CH_TRIM */

#ifdef CONFIG_DAC_TAS58XX
/* How the primary amplifier is wired: bridged (PBTL) mono or a stereo pair.
 * Available on every TAS58xx board, single- or dual-DAC alike — a bridged
 * primary drives one speaker from the summed L+R. */
static esp_err_t pbtl_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddNumberToObject(json, "devices", dac_tas58xx_get_device_count());
  cJSON_AddBoolToObject(json, "pbtl", dac_tas58xx_get_first_pbtl());
  cJSON_AddBoolToObject(json, "restart_required",
                        dac_tas58xx_get_first_pbtl() !=
                            dac_tas58xx_get_active_first_pbtl());
  cJSON_AddBoolToObject(json, "forced", dac_tas58xx_is_first_pbtl_forced());
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t pbtl_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();

  if (dac_tas58xx_is_first_pbtl_forced()) {
    /* PBTL mode is forced by configuration - reject any changes */
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(
        response, "error",
        "PBTL mode is forced by configuration and cannot be changed");
    cJSON_AddBoolToObject(response, "restart_required", false);
  } else {
    cJSON *val = cJSON_GetObjectItem(json, "pbtl");
    if (!val || !cJSON_IsBool(val)) {
      cJSON_AddBoolToObject(response, "success", false);
      cJSON_AddStringToObject(response, "error", "Expected {\"pbtl\": bool}");
    } else {
      const bool pbtl = cJSON_IsTrue(val);
      dac_tas58xx_set_first_pbtl(pbtl);
      settings_set_first_pbtl(pbtl);
      cJSON_AddBoolToObject(response, "success", true);
      /* PBTL is a control-port setting that can only be changed while the
       * output stage is idle, so the change lands on the next boot. */
      cJSON_AddBoolToObject(response, "restart_required", true);
    }
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}

/* How the second amplifier on a dual-DAC board is wired: bridged (PBTL) mono
 * or a stereo pair. Any crossover between the two is a matter for the biquad
 * chains, so this is the whole of the dual-DAC configuration. */
static esp_err_t dual_mode_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddNumberToObject(json, "devices", dac_tas58xx_get_device_count());
  cJSON_AddBoolToObject(json, "pbtl", dac_tas58xx_get_second_pbtl());
  cJSON_AddBoolToObject(json, "restart_required",
                        dac_tas58xx_get_second_pbtl() !=
                            dac_tas58xx_get_active_second_pbtl());
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t dual_mode_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "pbtl");
  if (!val || !cJSON_IsBool(val)) {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Expected {\"pbtl\": bool}");
  } else {
    const bool pbtl = cJSON_IsTrue(val);
    dac_tas58xx_set_second_pbtl(pbtl);
    settings_set_second_pbtl(pbtl);
    cJSON_AddBoolToObject(response, "success", true);
    /* PBTL is a control-port setting that can only be changed while the
     * output stage is idle, so the change lands on the next boot. */
    cJSON_AddBoolToObject(response, "restart_required", true);
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}

/* The two gains. The digital gain, set by hand, is the level AirPlay's full
 * volume maps to. The analog gain matches the supply where the board can read
 * it ("analog_auto"), so the one that matches each fixed USB-PD voltage
 * comes along. */
static esp_err_t send_digital_gain(httpd_req_t *req) {
  static const int volts[] = {5, 9, 12, 15, 20};
  const int supply_mv = dac_tas58xx_get_supply_mv();
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  cJSON_AddNumberToObject(json, "db", dac_tas58xx_get_full_volume_db());
  cJSON_AddNumberToObject(json, "min_db", TAS58XX_FULL_VOLUME_MIN_DB);
  cJSON_AddStringToObject(
      json, "curve",
      dac_tas58xx_volume_curve_name(dac_tas58xx_get_volume_curve()));
  cJSON *curves = cJSON_AddArrayToObject(json, "curves");
  for (int c = 0; c < TAS58XX_VOLUME_CURVE_COUNT; c++) {
    cJSON_AddItemToArray(curves,
                         cJSON_CreateString(dac_tas58xx_volume_curve_name(c)));
  }
  cJSON_AddNumberToObject(json, "trim_db", dac_tas58xx_get_volume_trim_db());
  cJSON_AddNumberToObject(json, "trim_max_db", TAS58XX_VOLUME_TRIM_MAX_DB);
  cJSON_AddNumberToObject(json, "analog_db", dac_tas58xx_get_analog_gain_db());
  cJSON_AddNumberToObject(json, "analog_min_db", TAS58XX_ANALOG_GAIN_MIN_DB);
  cJSON_AddBoolToObject(json, "analog_auto", dac_tas58xx_get_analog_auto());
  cJSON_AddNumberToObject(json, "supply_mv", supply_mv);
  if (supply_mv > 0) {
    cJSON_AddNumberToObject(json, "clean_db", dac_tas58xx_clean_db(supply_mv));
  }
  cJSON *rec = cJSON_AddArrayToObject(json, "recommended");
  for (size_t i = 0; i < sizeof volts / sizeof volts[0]; i++) {
    cJSON *r = cJSON_CreateObject();
    cJSON_AddNumberToObject(r, "volts", volts[i]);
    cJSON_AddNumberToObject(r, "db", dac_tas58xx_clean_db(volts[i] * 1000));
    cJSON_AddItemToArray(rec, r);
  }
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t digital_gain_get_handler(httpd_req_t *req) {
  return send_digital_gain(req);
}

/* {"db": -11} sets the digital gain. {"analog_db": -11} sets the analog gain
 * by hand; {"analog_auto": true} has it match the supply, and
 * {"analog_auto": false} keeps the one it has reached. */
static esp_err_t digital_gain_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  cJSON *json = cJSON_Parse(content);
  free(content);
  const cJSON *db = json ? cJSON_GetObjectItem(json, "db") : NULL;
  const cJSON *analog = json ? cJSON_GetObjectItem(json, "analog_db") : NULL;
  const cJSON *automatic =
      json ? cJSON_GetObjectItem(json, "analog_auto") : NULL;
  const cJSON *curve = json ? cJSON_GetObjectItem(json, "curve") : NULL;
  const cJSON *trim = json ? cJSON_GetObjectItem(json, "trim_db") : NULL;
  const bool has_curve = curve != NULL && cJSON_IsString(curve);
  const bool has_trim = trim != NULL && cJSON_IsNumber(trim);
  if (has_curve || has_trim) {
    // {"curve": "homepod"} picks the volume curve, {"trim_db": 3} trims it.
    const tas58xx_volume_curve_t picked =
        has_curve ? dac_tas58xx_volume_curve_from_name(curve->valuestring)
                  : dac_tas58xx_get_volume_curve();
    const double trim_db = has_trim ? trim->valuedouble : 0.0;
    cJSON_Delete(json);
    if (picked >= TAS58XX_VOLUME_CURVE_COUNT ||
        fabs(trim_db) > TAS58XX_VOLUME_TRIM_MAX_DB) {
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "Expected {\"curve\": \"standard\"|\"homepod\"} "
                          "or {\"trim_db\": -20..20}");
      return ESP_FAIL;
    }
    esp_err_t saved = ESP_OK;
    if (picked != dac_tas58xx_get_volume_curve()) {
      dac_tas58xx_set_volume_curve(picked);
      saved = settings_set_volume_curve(dac_tas58xx_volume_curve_name(picked));
    }
    if (has_trim) {
      dac_tas58xx_set_volume_trim_db((float)trim_db);
      const esp_err_t err =
          settings_set_volume_trim_db(dac_tas58xx_get_volume_trim_db());
      saved = saved == ESP_OK ? err : saved;
    }
    if (saved != ESP_OK) {
      // In force until the next restart, but not kept: say so.
      httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                          "Applied, but could not be saved");
      return ESP_FAIL;
    }
    return send_digital_gain(req);
  }
  if (cJSON_IsBool(automatic)) {
    const bool on = cJSON_IsTrue(automatic);
    cJSON_Delete(json);
    if (on) {
      dac_tas58xx_set_analog_auto(true);
    } else {
      dac_tas58xx_set_analog_gain_db(dac_tas58xx_get_analog_gain_db());
      settings_set_analog_gain_db(dac_tas58xx_get_analog_gain_db());
    }
    settings_set_analog_auto(on);
    return send_digital_gain(req);
  }
  if (analog != NULL && cJSON_IsNumber(analog)) {
    const double analog_db = analog->valuedouble;
    cJSON_Delete(json);
    if (analog_db > 0.0 || analog_db < TAS58XX_ANALOG_GAIN_MIN_DB) {
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "Expected {\"analog_db\": -15.5..0}");
      return ESP_FAIL;
    }
    dac_tas58xx_set_analog_gain_db((float)analog_db);
    settings_set_analog_gain_db(dac_tas58xx_get_analog_gain_db());
    settings_set_analog_auto(false);
    return send_digital_gain(req);
  }
  if (db == NULL || !cJSON_IsNumber(db) || db->valuedouble > 0.0 ||
      db->valuedouble < TAS58XX_FULL_VOLUME_MIN_DB) {
    cJSON_Delete(json);
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Expected {\"db\": -30..0}, {\"analog_db\": "
                        "-15.5..0} or {\"analog_auto\": bool}");
    return ESP_FAIL;
  }
  const float gain_db = (float)db->valuedouble;
  cJSON_Delete(json);

  dac_tas58xx_set_full_volume_db(gain_db);
  settings_set_full_volume_db(dac_tas58xx_get_full_volume_db());
  return send_digital_gain(req);
}
#endif /* CONFIG_DAC_TAS58XX */

#ifdef CONFIG_HUSB238A
/* The USB-PD trigger: what the charger offers, what it agreed to, and the
 * voltage the board asks it for on every boot. */
static esp_err_t send_usb_pd(httpd_req_t *req) {
  husb238a_status_t status;
  const esp_err_t err = husb238a_get_status(&status);

  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", err == ESP_OK);
  if (err != ESP_OK) {
    cJSON_AddStringToObject(json, "error", esp_err_to_name(err));
  }
  cJSON_AddBoolToObject(json, "attached", status.attached);
  cJSON_AddBoolToObject(json, "pd", status.pd);
  cJSON_AddBoolToObject(json, "auto", settings_get_usb_pd_auto());
  cJSON_AddNumberToObject(json, "volts", status.requested_volts);
  cJSON_AddNumberToObject(json, "max_volts", status.max_volts);
  cJSON_AddNumberToObject(json, "supply_mv", status.supply_mv);
  cJSON *choices = cJSON_AddArrayToObject(json, "choices");
  cJSON *offers = cJSON_AddArrayToObject(json, "offers");
  for (int i = 0; i < HUSB238A_FIXED_PDOS; i++) {
    const int volts = husb238a_fixed_volts[i];
    if (volts <= status.max_volts) {
      cJSON_AddItemToArray(choices, cJSON_CreateNumber(volts));
    }
    if (status.offer_ma[i] > 0) {
      cJSON *offer = cJSON_CreateObject();
      cJSON_AddNumberToObject(offer, "volts", volts);
      cJSON_AddNumberToObject(offer, "ma", status.offer_ma[i]);
      cJSON_AddItemToArray(offers, offer);
    }
  }

  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t usb_pd_get_handler(httpd_req_t *req) {
  return send_usb_pd(req);
}

/* Asking the charger for another voltage takes it a second or two, and the
 * reply waits for it, so it reports the supply that resulted. {"volts": 12}
 * sets one by hand; {"auto": true} asks for the highest the charger offers,
 * now and on every boot; {"auto": false} keeps the one it is running at. */
static esp_err_t usb_pd_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 64);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  cJSON *json = cJSON_Parse(content);
  free(content);
  const cJSON *val = json ? cJSON_GetObjectItem(json, "volts") : NULL;
  const cJSON *automatic = json ? cJSON_GetObjectItem(json, "auto") : NULL;
  if (cJSON_IsBool(automatic)) {
    const bool on = cJSON_IsTrue(automatic);
    cJSON_Delete(json);
    husb238a_status_t status;
    if (!husb238a_present() || husb238a_get_status(&status) != ESP_OK) {
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "This board has no USB-PD trigger");
      return ESP_FAIL;
    }
    if (on) {
      husb238a_request(status.max_volts);
    } else {
      settings_set_usb_pd_volts(status.supply_mv > 0 ? status.supply_mv / 1000
                                                     : status.requested_volts);
    }
    settings_set_usb_pd_auto(on);
    return send_usb_pd(req);
  }
  if (val == NULL || !cJSON_IsNumber(val)) {
    cJSON_Delete(json);
    httpd_resp_send_err(
        req, HTTPD_400_BAD_REQUEST,
        "Expected {\"volts\": 5, 9, 12, 15 or 20} or {\"auto\": bool}");
    return ESP_FAIL;
  }
  const int volts = val->valueint;
  cJSON_Delete(json);

  const esp_err_t err = husb238a_request(volts);
  if (err == ESP_ERR_INVALID_ARG || err == ESP_ERR_INVALID_STATE) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        err == ESP_ERR_INVALID_ARG
                            ? "Not a voltage this board can ask for"
                            : "This board has no USB-PD trigger");
    return ESP_FAIL;
  }
  /* Kept even if this charger cannot give it, for one that can. */
  settings_set_usb_pd_volts(volts);
  settings_set_usb_pd_auto(false);
  return send_usb_pd(req);
}
#endif /* CONFIG_HUSB238A */

static esp_err_t airplay_mode_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "v1", settings_airplay_v1_configured());
  /* The mode the receiver is actually running, which may differ from v1 until
   * a restart after a config change. */
  cJSON_AddBoolToObject(json, "running", settings_airplay_v1());
  cJSON_AddNumberToObject(json, "port", airplay_rtsp_port());
  cJSON_AddBoolToObject(json, "restart_required",
                        settings_airplay_v1_configured() !=
                            settings_airplay_v1());
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t airplay_mode_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "v1");
  if (!val || !cJSON_IsBool(val)) {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Expected {\"v1\": bool}");
  } else {
    const bool v1 = cJSON_IsTrue(val);
    esp_err_t err = settings_set_airplay_v1(v1);
    cJSON_AddBoolToObject(response, "success", err == ESP_OK);
    if (err != ESP_OK) {
      cJSON_AddStringToObject(response, "error", esp_err_to_name(err));
    } else {
      // The mDNS records and the RTSP listener are both built at startup.
      cJSON_AddBoolToObject(response, "restart_required",
                            v1 != settings_airplay_v1());
    }
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}

static esp_err_t airplay_pair_get_handler(httpd_req_t *req) {
  char name[SETTINGS_AIRPLAY_PAIR_NAME_MAX_LEN + 1];
  settings_get_airplay_pair_name_configured(name, sizeof(name));
  bool enabled = settings_airplay_pair_enabled_configured();
  bool leader = settings_airplay_pair_leader_configured();

  cJSON *json = cJSON_CreateObject();
  cJSON_AddStringToObject(json, "role",
                          !enabled ? "off"
                          : leader ? "leader"
                                   : "follower");
  cJSON_AddStringToObject(json, "name", name);
  int index = settings_airplay_pair_index_configured();
  cJSON_AddNumberToObject(json, "index", index > 0 ? index : 1);
  cJSON_AddBoolToObject(json, "restart_required",
                        settings_airplay_pair_restart_required());

  group_member_t members[GROUP_MAX_FOLLOWERS];
  size_t count = group_volume_get_members(members, GROUP_MAX_FOLLOWERS);
  cJSON *list = cJSON_AddArrayToObject(json, "members");
  for (size_t i = 0; i < count; i++) {
    cJSON *item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "name", members[i].name);
    cJSON_AddStringToObject(item, "ip", members[i].ip);
    cJSON_AddNumberToObject(item, "index", members[i].index);
    cJSON_AddBoolToObject(item, "online", members[i].online);
    cJSON_AddItemToArray(list, item);
  }
  cJSON_AddBoolToObject(json, "success", true);

  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t airplay_pair_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 512);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *role = cJSON_GetObjectItem(json, "role");
  cJSON *name = cJSON_GetObjectItem(json, "name");
  cJSON *index = cJSON_GetObjectItem(json, "index");
  cJSON *response = cJSON_CreateObject();
  esp_err_t err = ESP_ERR_INVALID_ARG;

  if (cJSON_IsString(role) && cJSON_IsString(name)) {
    bool off = strcmp(role->valuestring, "off") == 0;
    bool leader = strcmp(role->valuestring, "leader") == 0;
    if (off || leader || strcmp(role->valuestring, "follower") == 0) {
      err = settings_set_airplay_pair(!off, name->valuestring, leader || off,
                                      cJSON_IsNumber(index) ? index->valueint
                                                            : 0);
    }
  }
  cJSON_AddBoolToObject(response, "success", err == ESP_OK);
  if (err == ESP_OK) {
    cJSON_AddBoolToObject(response, "restart_required",
                          settings_airplay_pair_restart_required());
  } else {
    cJSON_AddStringToObject(response, "error", esp_err_to_name(err));
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}

/* The model a sender looks this receiver up by to choose the artwork beside it
 * in its AirPlay list. The default stays the receiver's own name; the other
 * choices in the picker are borrowed Apple identifiers. */
static esp_err_t airplay_model_get_handler(httpd_req_t *req) {
  char model[SETTINGS_AIRPLAY_MODEL_MAX_LEN + 1];
  settings_get_airplay_model(model, sizeof(model));

  cJSON *json = cJSON_CreateObject();
  cJSON_AddStringToObject(json, "model", model);
  cJSON_AddStringToObject(json, "default", SETTINGS_AIRPLAY_MODEL_DEFAULT);
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t airplay_model_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 256);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "model");
  if (!val || !cJSON_IsString(val)) {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Expected {\"model\": string}");
  } else {
    const esp_err_t err = settings_set_airplay_model(val->valuestring);
    cJSON_AddBoolToObject(response, "success", err == ESP_OK);
    if (err == ESP_ERR_INVALID_ARG) {
      cJSON_AddStringToObject(response, "error",
                              "Printable ASCII without spaces, at most 32 "
                              "characters, or \"\" for the default");
    } else if (err != ESP_OK) {
      cJSON_AddStringToObject(response, "error", esp_err_to_name(err));
    } else {
      // Takes effect on the records already published, so no restart and no
      // dropped connection.
      mdns_airplay_refresh();
      char model[SETTINGS_AIRPLAY_MODEL_MAX_LEN + 1];
      settings_get_airplay_model(model, sizeof(model));
      cJSON_AddStringToObject(response, "model", model);
    }
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}
/* HomeKit (Home app) pairing state. GET reports it; POST /reset forgets every
 * controller, after which the speaker can be added to a home afresh. The Home
 * app keeps its own record, so remove the speaker there too. */
static void homekit_add_state(cJSON *json) {
  cJSON_AddNumberToObject(json, "controllers", (double)hap_pairings_count());
  cJSON_AddNumberToObject(json, "admins", (double)hap_pairings_admin_count());
  cJSON_AddBoolToObject(json, "access_control", hap_homekit_access_control());
  cJSON_AddNumberToObject(json, "access_control_level", hap_homekit_acl());
  cJSON_AddStringToObject(json, "pairing_id", hap_get_device_id());
  cJSON_AddStringToObject(json, "pi", hap_get_pi());
}

static esp_err_t homekit_send(httpd_req_t *req, cJSON *json) {
  char *json_str = cJSON_PrintUnformatted(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t homekit_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  homekit_add_state(json);
  return homekit_send(req, json);
}

static esp_err_t homekit_reset_handler(httpd_req_t *req) {
  const esp_err_t err = hap_pairings_clear();
  if (err != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        esp_err_to_name(err));
    return ESP_FAIL;
  }
  ESP_LOGI(TAG, "HomeKit pairings cleared via web interface");
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  homekit_add_state(json);
  return homekit_send(req, json);
}

static esp_err_t ota_update_handler(httpd_req_t *req) {
  if (req->content_len == 0) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "No firmware uploaded");
    return ESP_FAIL;
  }

  // Stop AirPlay and any active sweep to free resources during OTA
  ESP_LOGI(TAG, "Stopping AirPlay for OTA update");
  audio_sweep_stop();
  rtsp_server_stop();

  esp_err_t err = ota_start_from_http(req);

  if (err != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        esp_err_to_name(err));
    return ESP_FAIL;
  }

  // Send response before restarting
  httpd_resp_sendstr(req, "Firmware update complete, rebooting now!\n");
  vTaskDelay(pdMS_TO_TICKS(500));
  esp_restart();

  return ESP_OK;
}

static const char *reset_reason_str(esp_reset_reason_t r) {
  switch (r) {
  case ESP_RST_POWERON:
    return "poweron";
  case ESP_RST_EXT:
    return "external";
  case ESP_RST_SW:
    return "software";
  case ESP_RST_PANIC:
    return "panic";
  case ESP_RST_INT_WDT:
    return "int_wdt";
  case ESP_RST_TASK_WDT:
    return "task_wdt";
  case ESP_RST_WDT:
    return "other_wdt";
  case ESP_RST_DEEPSLEEP:
    return "deepsleep";
  case ESP_RST_BROWNOUT:
    return "brownout";
  case ESP_RST_SDIO:
    return "sdio";
  default:
    return "unknown";
  }
}

static esp_err_t system_info_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON *info = cJSON_CreateObject();

  char ip_str[16] = {0};
  char mac_str[18] = {0};
  char device_name[65] = {0};
  bool wifi_connected = wifi_is_connected();
  bool eth_connected = ethernet_is_connected();

  // Show IP and MAC for the active interface
  if (eth_connected) {
    ethernet_get_ip_str(ip_str, sizeof(ip_str));
    ethernet_get_mac_str(mac_str, sizeof(mac_str));
  } else {
    wifi_get_ip_str(ip_str, sizeof(ip_str));
    wifi_get_mac_str(mac_str, sizeof(mac_str));
  }
  settings_get_device_name(device_name, sizeof(device_name));

  cJSON_AddStringToObject(info, "ip", ip_str);
  cJSON_AddStringToObject(info, "mac", mac_str);
  cJSON_AddStringToObject(info, "device_name", device_name);
  cJSON_AddBoolToObject(info, "wifi_connected", wifi_connected);
  cJSON_AddBoolToObject(info, "eth_connected", eth_connected);
#ifdef CONFIG_ETH_W5500_ENABLED
  cJSON_AddBoolToObject(info, "eth_supported", true);
#else
  cJSON_AddBoolToObject(info, "eth_supported", false);
#endif
  cJSON_AddNumberToObject(info, "free_heap", esp_get_free_heap_size());
  /* free_heap counts PSRAM too, so it says nothing about the internal RAM
   * that tasks, DMA and the USB stack need. The minimum is the low-water mark
   * since boot, which is what shows whether a board has headroom. */
  cJSON_AddNumberToObject(info, "internal_free",
                          heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
  cJSON_AddNumberToObject(info, "internal_min_free",
                          heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
  cJSON_AddNumberToObject(
      info, "internal_largest",
      heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));

  // WiFi link diagnostics (only meaningful when associated as STA)
  if (wifi_connected) {
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
      char ssid_buf[33];
      size_t slen = strnlen((const char *)ap.ssid, sizeof(ap.ssid));
      if (slen > sizeof(ssid_buf) - 1) {
        slen = sizeof(ssid_buf) - 1;
      }
      memcpy(ssid_buf, ap.ssid, slen);
      ssid_buf[slen] = '\0';
      char bssid_buf[18];
      snprintf(bssid_buf, sizeof(bssid_buf), "%02x:%02x:%02x:%02x:%02x:%02x",
               ap.bssid[0], ap.bssid[1], ap.bssid[2], ap.bssid[3], ap.bssid[4],
               ap.bssid[5]);
      const char *phy = "?";
      if (ap.phy_11n) {
        phy = "11n";
      } else if (ap.phy_11g) {
        phy = "11g";
      } else if (ap.phy_11b) {
        phy = "11b";
      } else if (ap.phy_lr) {
        phy = "LR";
      }
      cJSON_AddStringToObject(info, "wifi_ssid", ssid_buf);
      cJSON_AddStringToObject(info, "wifi_bssid", bssid_buf);
      cJSON_AddNumberToObject(info, "wifi_rssi", ap.rssi);
      cJSON_AddNumberToObject(info, "wifi_channel", ap.primary);
      cJSON_AddStringToObject(info, "wifi_phy", phy);
    }
  }
  const esp_app_desc_t *app_desc = esp_app_get_description();
  cJSON_AddStringToObject(info, "firmware_version", app_desc->version);
  cJSON_AddStringToObject(info, "reset_reason",
                          reset_reason_str(esp_reset_reason()));
  const int64_t uptime_s = esp_timer_get_time() / 1000000;
  cJSON_AddNumberToObject(info, "uptime_s", (double)uptime_s);
#ifdef HAS_BQ_API
  cJSON_AddBoolToObject(info, "eq_supported", bq_available());
#else
  cJSON_AddBoolToObject(info, "eq_supported", false);
#endif
#ifdef DAC_HAS_SUB_OFFSET
  cJSON_AddBoolToObject(info, "sub_supported",
                        board_dac_is(BOARD_DAC_TAS57XX) && dac_has_sub());
#else
  cJSON_AddBoolToObject(info, "sub_supported", false);
#endif
#ifdef CONFIG_DAC_TAS58XX
  if (board_dac_is(BOARD_DAC_TAS58XX)) {
    cJSON_AddBoolToObject(info, "dual_supported", true);
    /* As a USB-PD trigger agreed it or a TAS5825M measures it; 0 if
     * unknown. */
    cJSON_AddNumberToObject(info, "supply_mv", dac_tas58xx_get_supply_mv());
  } else {
    cJSON_AddBoolToObject(info, "dual_supported", false);
  }
#else
  cJSON_AddBoolToObject(info, "dual_supported", false);
#endif
#ifdef CONFIG_HUSB238A
  cJSON_AddBoolToObject(info, "usb_pd_supported", husb238a_present());
#else
  cJSON_AddBoolToObject(info, "usb_pd_supported", false);
#endif
#ifdef CONFIG_DAC_TAS57XX
  const bool tas57xx = board_dac_is(BOARD_DAC_TAS57XX);
  /* The /hf page is reachable whenever the part can run a flow, including
   * while it is switched off, or there would be no way to switch it back on.
   * A bridged (PBTL) amp can only run the mono HF4, so it needs that base. */
  /* Any part with a miniDSP gets the page, flow or not: it is where a flow is
   * switched on, and where a missing base is uploaded. */
  cJSON_AddBoolToObject(info, "hf_supported",
                        tas57xx && dac_tas57xx_has_minidsp());
  cJSON_AddBoolToObject(info, "hf1_supported",
                        tas57xx && dac_tas57xx_hf1_available());
  cJSON_AddBoolToObject(info, "hf3_supported",
                        tas57xx && dac_tas57xx_hf3_available());
  cJSON_AddBoolToObject(info, "hf4_supported",
                        tas57xx && dac_tas57xx_hf4_available());
#else
  cJSON_AddBoolToObject(info, "hf_supported", false);
  cJSON_AddBoolToObject(info, "hf1_supported", false);
  cJSON_AddBoolToObject(info, "hf3_supported", false);
  cJSON_AddBoolToObject(info, "hf4_supported", false);
#endif
#ifdef CONFIG_BT_A2DP_ENABLE
  cJSON_AddBoolToObject(info, "bt_supported", true);
  cJSON_AddBoolToObject(info, "bt_enabled", settings_bt_enabled_configured());
  cJSON_AddBoolToObject(info, "bt_active", settings_bt_enabled());
  char bt_pin[SETTINGS_BT_PIN_MAX_LEN + 1];
  settings_get_bt_pin(bt_pin, sizeof(bt_pin));
  cJSON_AddStringToObject(info, "bt_pin", bt_pin);
#else
  cJSON_AddBoolToObject(info, "bt_supported", false);
#endif
#ifdef CONFIG_SENDSPIN_ENABLE
  cJSON_AddBoolToObject(info, "sendspin_supported", true);
  cJSON_AddBoolToObject(info, "sendspin_enabled",
                        settings_sendspin_enabled_configured());
  cJSON_AddBoolToObject(info, "sendspin_active", settings_sendspin_enabled());
  /* The two secrets a server needs to adopt this device: the PIN an operator
   * types into a pairing prompt, and the token a server enrols itself with.
   * Anyone who can read either can pair, so they ride on the same
   * authentication as the rest of this API.  Both read empty while Sendspin
   * is switched off, because no identity has been derived. */
  cJSON_AddStringToObject(info, "sendspin_pairing_token",
                          sendspin_pairing_token());
  cJSON_AddStringToObject(info, "sendspin_pairing_pin", sendspin_pairing_pin());
  cJSON_AddNumberToObject(info, "sendspin_paired", sendspin_paired_count());
#else
  cJSON_AddBoolToObject(info, "sendspin_supported", false);
#endif

  cJSON_AddBoolToObject(info, "sweep_supported", true);
  cJSON_AddItemToObject(json, "info", info);
  cJSON_AddBoolToObject(json, "success", true);

  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);

  return ESP_OK;
}

// The name the services were started with; a saved name differs until the
// next boot.
static char s_boot_name[65];

static const char *source_name(playback_source_t source) {
  switch (source) {
  case PLAYBACK_SOURCE_AIRPLAY:
    return "airplay";
  case PLAYBACK_SOURCE_BLUETOOTH:
    return "bluetooth";
  case PLAYBACK_SOURCE_USB:
    return "usb";
  case PLAYBACK_SOURCE_SENDSPIN:
    return "sendspin";
  case PLAYBACK_SOURCE_SWEEP:
    return "sweep";
  default:
    return "";
  }
}

/* Everything the status strip at the top of each page shows, in one request,
 * so a page polls one endpoint: the link, what is playing, the volume, and
 * the saved settings that wait for a restart. */
static esp_err_t status_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();

  char name[65] = {0};
  settings_get_device_name(name, sizeof(name));
  cJSON_AddStringToObject(json, "name", name);

  char ip_str[16] = {0};
  const char *link = "none";
  if (ethernet_is_connected()) {
    link = "ethernet";
    ethernet_get_ip_str(ip_str, sizeof(ip_str));
  } else if (wifi_is_connected()) {
    link = "wifi";
    wifi_get_ip_str(ip_str, sizeof(ip_str));
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
      cJSON_AddNumberToObject(json, "rssi", ap.rssi);
    }
  }
  cJSON_AddStringToObject(json, "link", link);
  cJSON_AddStringToObject(json, "ip", ip_str);

  const playback_source_t source = playback_events_active_source();
  cJSON_AddStringToObject(json, "source", source_name(source));
  cJSON_AddStringToObject(json, "state",
                          source == PLAYBACK_SOURCE_NONE  ? "idle"
                          : playback_events_any_playing() ? "playing"
                                                          : "connected");
  playback_metadata_t meta;
  if (playback_events_get_metadata(&meta)) {
    cJSON_AddStringToObject(json, "title", meta.title);
    cJSON_AddStringToObject(json, "artist", meta.artist);
    cJSON_AddStringToObject(json, "album", meta.album);
  }

  float db;
  const bool muted = playback_control_get_active_volume(&db);
  cJSON_AddNumberToObject(json, "volume_db", db);
  cJSON_AddNumberToObject(json, "volume_min", VOLUME_UI_MIN_DB);
  cJSON_AddNumberToObject(json, "volume_max", VOLUME_UI_MAX_DB);
  cJSON_AddBoolToObject(json, "muted", muted);

  cJSON *restart = cJSON_AddArrayToObject(json, "restart");
  if (s_boot_name[0] && strcmp(name, s_boot_name) != 0) {
    cJSON_AddItemToArray(restart, cJSON_CreateString("Device name"));
  }
  if (settings_airplay_v1_configured() != settings_airplay_v1()) {
    cJSON_AddItemToArray(restart, cJSON_CreateString("AirPlay mode"));
  }
  if (settings_airplay_pair_restart_required()) {
    cJSON_AddItemToArray(restart, cJSON_CreateString("AirPlay group"));
  }
#ifdef CONFIG_BT_A2DP_ENABLE
  if (settings_bt_enabled_configured() != settings_bt_enabled()) {
    cJSON_AddItemToArray(restart, cJSON_CreateString("Bluetooth"));
  }
#endif
#ifdef CONFIG_SENDSPIN_ENABLE
  if (settings_sendspin_enabled_configured() != settings_sendspin_enabled()) {
    cJSON_AddItemToArray(restart, cJSON_CreateString("Sendspin"));
  }
#endif
  if (board_config_restart_pending()) {
    cJSON_AddItemToArray(restart, cJSON_CreateString("Board"));
  }
#ifdef CONFIG_DAC_TAS58XX
  if (board_dac_is(BOARD_DAC_TAS58XX) &&
      dac_tas58xx_get_first_pbtl() != dac_tas58xx_get_active_first_pbtl()) {
    cJSON_AddItemToArray(restart, cJSON_CreateString("Amplifier wiring"));
  }
  if (board_dac_is(BOARD_DAC_TAS58XX) && dac_tas58xx_get_device_count() > 1 &&
      dac_tas58xx_get_second_pbtl() != dac_tas58xx_get_active_second_pbtl()) {
    cJSON_AddItemToArray(restart,
                         cJSON_CreateString("Second amplifier wiring"));
  }
#endif
  cJSON_AddBoolToObject(json, "success", true);

  char *json_str = cJSON_PrintUnformatted(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

/* ================================================================== */
/*  Board configuration (Hardware page)                                */
/* ================================================================== */

/* The board config's JSON is a few KB at most. */
#define BOARD_POST_MAX 4096

static esp_err_t send_json_response(httpd_req_t *req, cJSON *json) {
  char *str = cJSON_PrintUnformatted(json);
  cJSON_Delete(json);
  if (!str) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");
  httpd_resp_send(req, str, HTTPD_RESP_USE_STRLEN);
  free(str);
  return ESP_OK;
}

/* Add @p json, a board config document, to @p obj as @p key. */
static void add_board_json(cJSON *obj, const char *key, char *json) {
  cJSON *parsed = json ? cJSON_Parse(json) : NULL;
  free(json);
  cJSON_AddItemToObject(obj, key, parsed ? parsed : cJSON_CreateObject());
}

/* What this image can drive, so the page offers only that. */
static void add_board_drivers(cJSON *json) {
  cJSON *drivers = cJSON_AddObjectToObject(json, "drivers");
  cJSON *dacs = cJSON_AddArrayToObject(drivers, "dac");
  cJSON_AddItemToArray(dacs, cJSON_CreateString("none"));
#ifdef CONFIG_DAC_TAS57XX
  cJSON_AddItemToArray(dacs, cJSON_CreateString("tas57xx"));
#endif
#ifdef CONFIG_DAC_TAS58XX
  cJSON_AddItemToArray(dacs, cJSON_CreateString("tas58xx"));
#endif
#ifdef CONFIG_DAC_PCM51XX
  cJSON_AddItemToArray(dacs, cJSON_CreateString("pcm51xx"));
#endif
#ifdef CONFIG_DAC_ES8311
  cJSON_AddItemToArray(dacs, cJSON_CreateString("es8311"));
#endif
#ifdef CONFIG_DAC_ES8388
  cJSON_AddItemToArray(dacs, cJSON_CreateString("es8388"));
#endif
  cJSON *displays = cJSON_AddArrayToObject(drivers, "display");
  cJSON_AddItemToArray(displays, cJSON_CreateString("none"));
#ifdef CONFIG_DISPLAY_OLED
  static const char *const oleds[] = {"ssd1306", "sh1106", "ssd1309", "sh1107"};
  for (size_t i = 0; i < sizeof(oleds) / sizeof(oleds[0]); i++) {
    cJSON_AddItemToArray(displays, cJSON_CreateString(oleds[i]));
  }
#endif
#ifdef CONFIG_DISPLAY_TFT
  cJSON_AddItemToArray(displays, cJSON_CreateString("st7789"));
#endif
#ifdef CONFIG_ETH_W5500_ENABLED
  cJSON_AddBoolToObject(drivers, "ethernet", true);
#else
  cJSON_AddBoolToObject(drivers, "ethernet", false);
#endif
#ifdef CONFIG_HUSB238A
  cJSON_AddBoolToObject(drivers, "usb_pd", true);
#else
  cJSON_AddBoolToObject(drivers, "usb_pd", false);
#endif
#ifdef CONFIG_AUDIO_OUTPUT_I2S
  cJSON_AddBoolToObject(drivers, "spdif", true);
#else
  cJSON_AddBoolToObject(drivers, "spdif", false);
#endif
}

static esp_err_t board_get_handler(httpd_req_t *req) {
  const board_config_t *cfg = board_config_get();
  cJSON *json = cJSON_CreateObject();
  cJSON_AddStringToObject(json, "chip", CONFIG_IDF_TARGET);
  cJSON_AddStringToObject(json, "preset", board_config_preset_id());
  cJSON_AddStringToObject(json, "source", board_config_source());
  cJSON_AddBoolToObject(json, "customised", board_config_is_customised());
  cJSON_AddStringToObject(json, "default", board_preset_default_id());
  cJSON_AddBoolToObject(json, "restart", board_config_restart_pending());
  add_board_json(json, "config", board_config_to_json(cfg, false));

  /* The running config's changes from its preset. */
  board_config_t base;
  board_config_t built;
  char err[96];
  if (board_config_build(board_config_preset_id(), NULL, &base, &built, err,
                         sizeof(err))) {
    add_board_json(json, "overrides", board_config_diff_json(&base, cfg));
  }

  cJSON *presets = cJSON_AddArrayToObject(json, "presets");
  for (size_t i = 0; i < board_preset_count(); i++) {
    cJSON *preset = cJSON_Parse(board_preset_json(i));
    if (!preset) {
      continue;
    }
    cJSON *entry = cJSON_CreateObject();
    cJSON_AddStringToObject(entry, "id", board_preset_id(i));
    const cJSON *name = cJSON_GetObjectItem(preset, "name");
    cJSON_AddStringToObject(entry, "name",
                            cJSON_IsString(name) ? name->valuestring
                                                 : board_preset_id(i));
    cJSON_AddBoolToObject(entry, "generic",
                          cJSON_IsTrue(cJSON_GetObjectItem(preset, "generic")));
    cJSON_AddItemToArray(presets, entry);
    cJSON_Delete(preset);
  }
  add_board_drivers(json);
  cJSON_AddBoolToObject(json, "success", true);
  return send_json_response(req, json);
}

/* GET /api/board/preset?id=<id>: a preset's full config, for the page to
 * start an edit from. */
static esp_err_t board_preset_get_handler(httpd_req_t *req) {
  char query[64];
  char id[BOARD_ID_MAX];
  if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK ||
      httpd_query_key_value(query, "id", id, sizeof(id)) != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing id");
    return ESP_FAIL;
  }
  board_config_t base;
  board_config_t cfg;
  char err[96];
  if (!board_config_build(id, NULL, &base, &cfg, err, sizeof(err))) {
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, err);
    return ESP_FAIL;
  }
  cJSON *json = cJSON_CreateObject();
  cJSON_AddStringToObject(json, "preset", id);
  add_board_json(json, "config", board_config_to_json(&cfg, false));
  cJSON_AddBoolToObject(json, "success", true);
  return send_json_response(req, json);
}

/* POST /api/board {"preset": id, "config": {...}, "check": bool}
 * "config" is applied on top of the preset (the full config, or just the
 * changes: only what differs from the preset is stored). With "check" the
 * result is validated and reported, not stored. Takes effect on restart. */
static esp_err_t board_post_handler(httpd_req_t *req) {
  char *body = recv_body(req, BOARD_POST_MAX);
  if (!body) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Body too large or empty");
    return ESP_FAIL;
  }
  cJSON *in = cJSON_Parse(body);
  free(body);
  if (!in) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }
  const cJSON *preset = cJSON_GetObjectItem(in, "preset");
  const char *id =
      cJSON_IsString(preset) ? preset->valuestring : board_config_preset_id();
  const cJSON *config = cJSON_GetObjectItem(in, "config");
  char *overrides =
      cJSON_IsObject(config) ? cJSON_PrintUnformatted(config) : NULL;
  const bool check_only = cJSON_IsTrue(cJSON_GetObjectItem(in, "check"));

  char err[128] = "";
  board_config_t base;
  board_config_t cfg;
  bool ok = board_config_build(id, overrides, &base, &cfg, err, sizeof(err));
  if (ok && !check_only) {
    ok = board_config_save(id, overrides, err, sizeof(err));
  }
  free(overrides);
  cJSON_Delete(in);

  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", ok);
  if (ok) {
    add_board_json(json, "config", board_config_to_json(&cfg, false));
    cJSON_AddBoolToObject(json, "restart", !check_only);
  } else {
    cJSON_AddStringToObject(json, "error", err);
    httpd_resp_set_status(req, "400 Bad Request");
  }
  return send_json_response(req, json);
}

/* POST /api/board/reset: forget the stored board; the next boot runs this
 * image's default. */
static esp_err_t board_reset_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  const bool ok = board_config_reset();
  cJSON_AddBoolToObject(json, "success", ok);
  cJSON_AddBoolToObject(json, "restart", ok);
  if (!ok) {
    httpd_resp_set_status(req, "500 Internal Server Error");
  }
  return send_json_response(req, json);
}

static esp_err_t system_restart_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);

  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);

  ESP_LOGI(TAG, "Restart requested via web interface");
  vTaskDelay(pdMS_TO_TICKS(500));
  esp_restart();

  return ESP_OK;
}

#ifdef CONFIG_BT_A2DP_ENABLE
static esp_err_t bt_mode_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "enabled", settings_bt_enabled_configured());
  cJSON_AddBoolToObject(json, "restart_required",
                        settings_bt_enabled_configured() !=
                            settings_bt_enabled());
  char pin[SETTINGS_BT_PIN_MAX_LEN + 1];
  settings_get_bt_pin(pin, sizeof(pin));
  cJSON_AddStringToObject(json, "pin", pin);
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t bt_mode_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  // Either field or both: {"enabled": bool}, {"pin": "digits"}.
  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "enabled");
  cJSON *pin = cJSON_GetObjectItem(json, "pin");
  const char *error = NULL;
  if ((!val && !pin) || (val && !cJSON_IsBool(val)) ||
      (pin && !cJSON_IsString(pin))) {
    error = "Expected {\"enabled\": bool} and/or {\"pin\": string}";
  } else if (pin) {
    esp_err_t err = settings_set_bt_pin(pin->valuestring);
    if (err == ESP_ERR_INVALID_ARG) {
      error = "The PIN must be 1 to 16 digits";
    } else if (err != ESP_OK) {
      error = esp_err_to_name(err);
    } else {
      // Live for the next device that pairs; no restart needed.
      bt_a2dp_sink_apply_pin();
    }
  }
  if (!error && val) {
    esp_err_t err = settings_set_bt_enabled(cJSON_IsTrue(val));
    if (err != ESP_OK) {
      error = esp_err_to_name(err);
    }
  }
  cJSON_AddBoolToObject(response, "success", error == NULL);
  if (error) {
    cJSON_AddStringToObject(response, "error", error);
  } else {
    cJSON_AddBoolToObject(response, "restart_required",
                          settings_bt_enabled_configured() !=
                              settings_bt_enabled());
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}
#endif

#ifdef CONFIG_SENDSPIN_ENABLE
static esp_err_t sendspin_mode_get_handler(httpd_req_t *req) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "enabled",
                        settings_sendspin_enabled_configured());
  cJSON_AddBoolToObject(json, "restart_required",
                        settings_sendspin_enabled_configured() !=
                            settings_sendspin_enabled());
  cJSON_AddBoolToObject(json, "success", true);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t sendspin_mode_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 128);
  if (!content) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(content);
  free(content);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  cJSON *response = cJSON_CreateObject();
  cJSON *val = cJSON_GetObjectItem(json, "enabled");
  if (!val || !cJSON_IsBool(val)) {
    cJSON_AddBoolToObject(response, "success", false);
    cJSON_AddStringToObject(response, "error", "Expected {\"enabled\": bool}");
  } else {
    const bool enabled = cJSON_IsTrue(val);
    esp_err_t err = settings_set_sendspin_enabled(enabled);
    cJSON_AddBoolToObject(response, "success", err == ESP_OK);
    if (err != ESP_OK) {
      cJSON_AddStringToObject(response, "error", esp_err_to_name(err));
    } else {
      cJSON_AddBoolToObject(response, "restart_required",
                            enabled != settings_sendspin_enabled());
    }
  }

  char *json_str = cJSON_Print(response);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  cJSON_Delete(response);
  return ESP_OK;
}

static esp_err_t sendspin_unpair_handler(httpd_req_t *req) {
  bool force = false;
  char qbuf[64];
  if (httpd_req_get_url_query_str(req, qbuf, sizeof(qbuf)) == ESP_OK) {
    char val[8];
    if (httpd_query_key_value(qbuf, "force", val, sizeof(val)) == ESP_OK) {
      force = strcmp(val, "1") == 0 || strcmp(val, "true") == 0;
    }
  }

  /* Forgetting only this side leaves the server offering a PSK the board can
   * no longer resolve, and that handshake fails silently at both ends.  While
   * a server is connected it can be unpaired from its own UI, which prunes
   * both records, so send the operator there rather than into the deadlock. */
  if (!force && sendspin_paired_count() > 0 && sendspin_server_connected()) {
    httpd_resp_set_status(req, "409 Conflict");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(
        req,
        "{\"success\":false,\"error\":\"a server is connected; unpair from the "
        "server so both sides forget, or repeat with ?force=1\"}");
    return ESP_OK;
  }

  const esp_err_t err = sendspin_forget_pairings();
  if (err == ESP_ERR_INVALID_STATE) {
    httpd_resp_set_status(req, "409 Conflict");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(
        req, "{\"success\":false,\"error\":\"Sendspin is not running\"}");
    return ESP_OK;
  }
  if (err != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        esp_err_to_name(err));
    return ESP_FAIL;
  }

  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  cJSON_AddNumberToObject(json, "sendspin_paired", sendspin_paired_count());

  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);

  ESP_LOGI(TAG, "Sendspin pairings cleared via web interface");
  return ESP_OK;
}

static esp_err_t sendspin_reset_identity_handler(httpd_req_t *req) {
  const esp_err_t err = sendspin_reset_identity();
  if (err == ESP_ERR_INVALID_STATE) {
    httpd_resp_set_status(req, "409 Conflict");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(
        req, "{\"success\":false,\"error\":\"Sendspin is not running\"}");
    return ESP_OK;
  }
  if (err != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        esp_err_to_name(err));
    return ESP_FAIL;
  }

  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  cJSON_AddStringToObject(json, "sendspin_pairing_token",
                          sendspin_pairing_token());
  cJSON_AddNumberToObject(json, "sendspin_paired", sendspin_paired_count());

  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);

  ESP_LOGI(TAG, "Sendspin identity reset via web interface");
  return ESP_OK;
}
#endif

/* ================================================================== */
/*  SPIFFS File Management API                                         */
/* ================================================================== */

// Allowed path prefixes for file upload (prevent writes outside SPIFFS)
static const char *ALLOWED_PREFIXES[] = {"/spiffs/"};

static bool is_path_allowed(const char *path) {
  for (int i = 0; i < sizeof(ALLOWED_PREFIXES) / sizeof(ALLOWED_PREFIXES[0]);
       i++) {
    if (strncmp(path, ALLOWED_PREFIXES[i], strlen(ALLOWED_PREFIXES[i])) == 0) {
      // Reject path traversal
      if (strstr(path, "..") != NULL) {
        return false;
      }
      return true;
    }
  }
  return false;
}

/* httpd_query_key_value() hands back the value as sent, so a browser's
 * encodeURIComponent() leaves "%2Fspiffs%2F..." where curl sends "/spiffs/".
 * Decoded in place, before the prefix and ".." checks see it. Only %XX: a
 * '+' is a space in a form body, not in a path, and a file may be named
 * with one. */
static void url_decode(char *s) {
  char *out = s;
  for (const char *in = s; *in != '\0'; in++) {
    if (in[0] == '%' && isxdigit((unsigned char)in[1]) &&
        isxdigit((unsigned char)in[2])) {
      char hex[3] = {in[1], in[2], '\0'};
      *out++ = (char)strtol(hex, NULL, 16);
      in += 2;
    } else {
      *out++ = *in;
    }
  }
  *out = '\0';
}

static esp_err_t fs_upload_handler(httpd_req_t *req) {
  // Get target path from query string
  char query[128] = {0};
  char path[64] = {0};

  if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK ||
      httpd_query_key_value(query, "path", path, sizeof(path)) != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Missing 'path' query parameter");
    return ESP_FAIL;
  }
  url_decode(path);

  if (!is_path_allowed(path)) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Path not allowed");
    return ESP_FAIL;
  }

  /* The body is streamed to the file a chunk at a time and never held whole,
   * so this is only here to keep a runaway request from filling the 1.9MB
   * SPIFFS. It has to clear the largest asset we upload, which is the display
   * background at ~110KB. */
  if (req->content_len == 0 || req->content_len > (size_t)(256 * 1024)) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Body required (max 256KB)");
    return ESP_FAIL;
  }

  FILE *f = fopen(path, "wb");
  if (!f) {
    ESP_LOGE(TAG, "Failed to create %s", path);
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                        "Failed to create file");
    return ESP_FAIL;
  }

  char buf[SPIFFS_CHUNK_SIZE];
  size_t remaining = req->content_len;
  while (remaining > 0) {
    size_t to_read = remaining < sizeof(buf) ? remaining : sizeof(buf);
    int received = httpd_req_recv(req, buf, to_read);
    if (received <= 0) {
      fclose(f);
      remove(path);
      httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                          "Receive failed");
      return ESP_FAIL;
    }
    fwrite(buf, 1, (size_t)received, f);
    remaining -= (size_t)received;
  }
  fclose(f);

  ESP_LOGI(TAG, "Uploaded %u bytes to %s", (unsigned)req->content_len, path);

  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  cJSON_AddNumberToObject(json, "size", (double)req->content_len);
  cJSON_AddStringToObject(json, "path", path);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

static esp_err_t fs_delete_handler(httpd_req_t *req) {
  char query[128] = {0};
  char path[64] = {0};

  if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK ||
      httpd_query_key_value(query, "path", path, sizeof(path)) != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Missing 'path' query parameter");
    return ESP_FAIL;
  }
  url_decode(path);

  if (!is_path_allowed(path)) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Path not allowed");
    return ESP_FAIL;
  }

  cJSON *json = cJSON_CreateObject();
  if (remove(path) == 0) {
    ESP_LOGI(TAG, "Deleted %s", path);
    cJSON_AddBoolToObject(json, "success", true);
  } else {
    cJSON_AddBoolToObject(json, "success", false);
    cJSON_AddStringToObject(json, "error", "File not found");
  }
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

/* Pulling a file back off the device is the only way to take an exact copy of
 * a tuned hybrid flow, whose committed coefficients live nowhere else. */
static esp_err_t fs_download_handler(httpd_req_t *req) {
  char query[128] = {0};
  char path[64] = {0};

  if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK ||
      httpd_query_key_value(query, "path", path, sizeof(path)) != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Missing 'path' query parameter");
    return ESP_FAIL;
  }
  url_decode(path);

  if (!is_path_allowed(path)) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Path not allowed");
    return ESP_FAIL;
  }

  FILE *f = fopen(path, "rb");
  if (!f) {
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "File not found");
    return ESP_FAIL;
  }

  httpd_resp_set_type(req, "application/octet-stream");
  char buf[SPIFFS_CHUNK_SIZE];
  size_t n;
  do {
    n = fread(buf, 1, sizeof(buf), f);
    if (n > 0 && httpd_resp_send_chunk(req, buf, (ssize_t)n) != ESP_OK) {
      fclose(f);
      return ESP_FAIL;
    }
  } while (n == sizeof(buf));
  fclose(f);
  httpd_resp_send_chunk(req, NULL, 0);
  return ESP_OK;
}

static esp_err_t fs_list_handler(httpd_req_t *req) {
  char query[128] = {0};
  char dir_path[64] = "/spiffs";

  if (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK) {
    httpd_query_key_value(query, "dir", dir_path, sizeof(dir_path));
  }

  if (!is_path_allowed(dir_path) && strcmp(dir_path, "/spiffs") != 0) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Path not allowed");
    return ESP_FAIL;
  }

  DIR *d = opendir(dir_path);
  cJSON *json = cJSON_CreateObject();
  cJSON *files = cJSON_CreateArray();

  if (d) {
    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
      cJSON *item = cJSON_CreateObject();
      cJSON_AddStringToObject(item, "name", entry->d_name);

      char full_path[320];
      snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, entry->d_name);
      struct stat st;
      if (stat(full_path, &st) == 0) {
        cJSON_AddNumberToObject(item, "size", (double)st.st_size);
      }
      cJSON_AddItemToArray(files, item);
    }
    closedir(d);
    cJSON_AddBoolToObject(json, "success", true);
  } else {
    cJSON_AddBoolToObject(json, "success", false);
    cJSON_AddStringToObject(json, "error", "Cannot open directory");
  }

  cJSON_AddItemToObject(json, "files", files);
  char *json_str = cJSON_Print(json);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  cJSON_Delete(json);
  return ESP_OK;
}

/* ================================================================== */
/*  HybridFlow 1 tuning  (only when TAS57xx DAC is configured)         */
/* ================================================================== */

#ifdef CONFIG_DAC_TAS57XX

/* A float widened to double carries its representation error into the JSON
 * (0.707f becomes 0.707000017166), which then shows up in the UI's inputs. */
static double hf1_round(float v, double scale) {
  return round((double)v * scale) / scale;
}

static void hf1_add_float(cJSON *o, const char *name, float v) {
  cJSON_AddNumberToObject(o, name, hf1_round(v, 1e4));
}

static cJSON *hf1_bq_to_json(const tas57xx_bq_t *bq) {
  cJSON *o = cJSON_CreateObject();
  cJSON_AddNumberToObject(o, "type", (double)bq->type);
  cJSON_AddNumberToObject(o, "sub", (double)bq->subtype);
  hf1_add_float(o, "freq", bq->freq_hz);
  hf1_add_float(o, "q", bq->q);
  hf1_add_float(o, "gain", bq->gain_db);
  cJSON *c = cJSON_AddArrayToObject(o, "coeff");
  for (int i = 0; i < TAS57XX_BQ_WORDS; i++) {
    // 8 places keeps the DSP's 1.23 resolution, which 4 would quantise away.
    cJSON_AddItemToArray(c, cJSON_CreateNumber(hf1_round(bq->coeff[i], 1e8)));
  }
  return o;
}

static void hf1_bq_from_json(const cJSON *o, tas57xx_bq_t *bq) {
  if (!cJSON_IsObject(o)) {
    return;
  }
  const cJSON *v = cJSON_GetObjectItem(o, "type");
  if (json_int_in_range(v, 0, TAS57XX_BQ_TYPE_MAX - 1)) {
    bq->type = (tas57xx_bq_type_t)v->valueint;
  }
  v = cJSON_GetObjectItem(o, "sub");
  if (json_int_in_range(v, 0, TAS57XX_BQ_SUB_MAX - 1)) {
    bq->subtype = (tas57xx_bq_subtype_t)v->valueint;
  }
  v = cJSON_GetObjectItem(o, "freq");
  if (cJSON_IsNumber(v)) {
    bq->freq_hz = (float)v->valuedouble;
  }
  v = cJSON_GetObjectItem(o, "q");
  if (cJSON_IsNumber(v)) {
    bq->q = (float)v->valuedouble;
  }
  v = cJSON_GetObjectItem(o, "gain");
  if (cJSON_IsNumber(v)) {
    bq->gain_db = (float)v->valuedouble;
  }
  v = cJSON_GetObjectItem(o, "coeff");
  if (cJSON_IsArray(v) && cJSON_GetArraySize(v) == TAS57XX_BQ_WORDS) {
    for (int i = 0; i < TAS57XX_BQ_WORDS; i++) {
      const cJSON *n = cJSON_GetArrayItem(v, i);
      if (cJSON_IsNumber(n)) {
        bq->coeff[i] = (float)n->valuedouble;
      }
    }
  }
}

static void hf1_num_from_json(const cJSON *parent, const char *key,
                              float *dst) {
  const cJSON *v = cJSON_GetObjectItem(parent, key);
  if (cJSON_IsNumber(v)) {
    *dst = (float)v->valuedouble;
  }
}

static cJSON *hf1_config_to_json(const tas57xx_hf1_config_t *cfg) {
  cJSON *root = cJSON_CreateObject();
  cJSON_AddBoolToObject(root, "available", dac_tas57xx_hf1_available());
  cJSON_AddNumberToObject(root, "sample_rate", (double)cfg->sample_rate_hz);

  cJSON *eq = cJSON_AddArrayToObject(root, "eq");
  for (int i = 0; i < TAS57XX_HF1_EQ_BANDS; i++) {
    cJSON_AddItemToArray(eq, hf1_bq_to_json(&cfg->eq[i]));
  }

  cJSON *pbe = cJSON_AddObjectToObject(root, "pbe");
  hf1_add_float(pbe, "hpf", cfg->pbe.hpf_hz);
  cJSON_AddNumberToObject(pbe, "harmonic", cfg->pbe.harmonic);
  cJSON_AddNumberToObject(pbe, "effect", cfg->pbe.effect);
  cJSON_AddBoolToObject(pbe, "enabled", cfg->pbe_enabled);

  cJSON *dbe = cJSON_AddObjectToObject(root, "dbe");
  cJSON *hi = cJSON_AddArrayToObject(dbe, "high");
  cJSON *lo = cJSON_AddArrayToObject(dbe, "low");
  for (int i = 0; i < TAS57XX_HF1_DBE_EQ_BANDS; i++) {
    cJSON_AddItemToArray(hi, hf1_bq_to_json(&cfg->dbe_high[i]));
    cJSON_AddItemToArray(lo, hf1_bq_to_json(&cfg->dbe_low[i]));
  }
  hf1_add_float(dbe, "lower_db", cfg->dbe_lower_db);
  hf1_add_float(dbe, "upper_db", cfg->dbe_upper_db);
  hf1_add_float(dbe, "sense_lo", cfg->sense_lower_hz);
  hf1_add_float(dbe, "sense_hi", cfg->sense_upper_hz);
  hf1_add_float(dbe, "window_ms", cfg->sense_window_ms);

  cJSON *drc = cJSON_AddObjectToObject(root, "drc");
  cJSON *cross = cJSON_AddArrayToObject(drc, "cross");
  for (int i = 0; i < TAS57XX_HF1_DRC_CROSS_SECTIONS; i++) {
    cJSON_AddItemToArray(cross, hf1_bq_to_json(&cfg->drc_cross[i]));
  }
  cJSON *mix = cJSON_AddArrayToObject(drc, "mix");
  for (int i = 0; i < TAS57XX_HF1_DRC_BANDS; i++) {
    cJSON_AddItemToArray(mix,
                         cJSON_CreateNumber(hf1_round(cfg->drc_mix[i], 1e4)));
  }
  cJSON *timing = cJSON_AddArrayToObject(drc, "timing");
  for (int i = 0; i < TAS57XX_HF1_DRC_BANDS; i++) {
    cJSON *t = cJSON_CreateObject();
    hf1_add_float(t, "energy", cfg->drc_timing[i].energy_ms);
    hf1_add_float(t, "attack", cfg->drc_timing[i].attack_ms);
    hf1_add_float(t, "decay", cfg->drc_timing[i].decay_ms);
    cJSON_AddItemToArray(timing, t);
  }
  cJSON *regions = cJSON_AddArrayToObject(drc, "regions");
  for (int i = 0; i < TAS57XX_HF1_DRC_REGIONS; i++) {
    cJSON *r = cJSON_CreateObject();
    cJSON_AddNumberToObject(r, "mode", cfg->drc_region[i].mode);
    hf1_add_float(r, "ratio", cfg->drc_region[i].ratio);
    cJSON_AddItemToArray(regions, r);
  }
  hf1_add_float(drc, "thresh1", cfg->drc_thresh1_db);
  hf1_add_float(drc, "thresh2", cfg->drc_thresh2_db);

  hf1_add_float(root, "smooth_clip", cfg->smooth_clip_db);
  hf1_add_float(root, "fine_volume", cfg->fine_volume_db);
  return root;
}

/* Overlays whatever the body supplies onto the current tuning, so a client can
 * send one section without having to echo the rest back correctly. */
static void hf1_config_from_json(const cJSON *root, tas57xx_hf1_config_t *cfg) {
  const cJSON *v = cJSON_GetObjectItem(root, "sample_rate");
  if (json_int_in_range(v, 8000, 192000)) {
    cfg->sample_rate_hz = (uint32_t)v->valueint;
  }

  const cJSON *eq = cJSON_GetObjectItem(root, "eq");
  if (cJSON_IsArray(eq)) {
    int n = cJSON_GetArraySize(eq);
    for (int i = 0; i < n && i < TAS57XX_HF1_EQ_BANDS; i++) {
      hf1_bq_from_json(cJSON_GetArrayItem(eq, i), &cfg->eq[i]);
    }
  }

  const cJSON *pbe = cJSON_GetObjectItem(root, "pbe");
  if (cJSON_IsObject(pbe)) {
    hf1_num_from_json(pbe, "hpf", &cfg->pbe.hpf_hz);
    v = cJSON_GetObjectItem(pbe, "harmonic");
    if (json_int_in_range(v, 0, TAS57XX_HF1_PBE_HARMONIC_MAX)) {
      cfg->pbe.harmonic = v->valueint;
    }
    v = cJSON_GetObjectItem(pbe, "effect");
    if (json_int_in_range(v, TAS57XX_HF1_PBE_EFFECT_MIN,
                          TAS57XX_HF1_PBE_EFFECT_MAX)) {
      cfg->pbe.effect = v->valueint;
    }
    v = cJSON_GetObjectItem(pbe, "enabled");
    if (cJSON_IsBool(v)) {
      cfg->pbe_enabled = cJSON_IsTrue(v);
    }
  }

  const cJSON *dbe = cJSON_GetObjectItem(root, "dbe");
  if (cJSON_IsObject(dbe)) {
    const cJSON *hi = cJSON_GetObjectItem(dbe, "high");
    const cJSON *lo = cJSON_GetObjectItem(dbe, "low");
    for (int i = 0; i < TAS57XX_HF1_DBE_EQ_BANDS; i++) {
      if (cJSON_IsArray(hi)) {
        hf1_bq_from_json(cJSON_GetArrayItem(hi, i), &cfg->dbe_high[i]);
      }
      if (cJSON_IsArray(lo)) {
        hf1_bq_from_json(cJSON_GetArrayItem(lo, i), &cfg->dbe_low[i]);
      }
    }
    hf1_num_from_json(dbe, "lower_db", &cfg->dbe_lower_db);
    hf1_num_from_json(dbe, "upper_db", &cfg->dbe_upper_db);
    hf1_num_from_json(dbe, "sense_lo", &cfg->sense_lower_hz);
    hf1_num_from_json(dbe, "sense_hi", &cfg->sense_upper_hz);
    hf1_num_from_json(dbe, "window_ms", &cfg->sense_window_ms);
  }

  const cJSON *drc = cJSON_GetObjectItem(root, "drc");
  if (cJSON_IsObject(drc)) {
    const cJSON *cross = cJSON_GetObjectItem(drc, "cross");
    if (cJSON_IsArray(cross) &&
        cJSON_GetArraySize(cross) == TAS57XX_HF1_DRC_CROSS_SECTIONS) {
      for (int i = 0; i < TAS57XX_HF1_DRC_CROSS_SECTIONS; i++) {
        hf1_bq_from_json(cJSON_GetArrayItem(cross, i), &cfg->drc_cross[i]);
      }
    }
    const cJSON *mix = cJSON_GetObjectItem(drc, "mix");
    if (cJSON_IsArray(mix) &&
        cJSON_GetArraySize(mix) == TAS57XX_HF1_DRC_BANDS) {
      for (int i = 0; i < TAS57XX_HF1_DRC_BANDS; i++) {
        const cJSON *v = cJSON_GetArrayItem(mix, i);
        if (cJSON_IsNumber(v)) {
          cfg->drc_mix[i] = (float)v->valuedouble;
        }
      }
    }
    const cJSON *timing = cJSON_GetObjectItem(drc, "timing");
    for (int i = 0; cJSON_IsArray(timing) && i < TAS57XX_HF1_DRC_BANDS; i++) {
      const cJSON *t = cJSON_GetArrayItem(timing, i);
      if (cJSON_IsObject(t)) {
        hf1_num_from_json(t, "energy", &cfg->drc_timing[i].energy_ms);
        hf1_num_from_json(t, "attack", &cfg->drc_timing[i].attack_ms);
        hf1_num_from_json(t, "decay", &cfg->drc_timing[i].decay_ms);
      }
    }
    const cJSON *regions = cJSON_GetObjectItem(drc, "regions");
    for (int i = 0; cJSON_IsArray(regions) && i < TAS57XX_HF1_DRC_REGIONS;
         i++) {
      const cJSON *r = cJSON_GetArrayItem(regions, i);
      if (cJSON_IsObject(r)) {
        v = cJSON_GetObjectItem(r, "mode");
        if (json_int_in_range(v, 0, TAS57XX_HF1_DRC_EXPAND)) {
          cfg->drc_region[i].mode = v->valueint;
        }
        hf1_num_from_json(r, "ratio", &cfg->drc_region[i].ratio);
      }
    }
    hf1_num_from_json(drc, "thresh1", &cfg->drc_thresh1_db);
    hf1_num_from_json(drc, "thresh2", &cfg->drc_thresh2_db);
  }

  hf1_num_from_json(root, "smooth_clip", &cfg->smooth_clip_db);
  hf1_num_from_json(root, "fine_volume", &cfg->fine_volume_db);
}

static esp_err_t hf1_send_result(httpd_req_t *req, esp_err_t err) {
  cJSON *resp = cJSON_CreateObject();
  cJSON_AddBoolToObject(resp, "success", err == ESP_OK);
  if (err != ESP_OK) {
    cJSON_AddStringToObject(resp, "error", esp_err_to_name(err));
  }
  char *s = cJSON_PrintUnformatted(resp);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, s, HTTPD_RESP_USE_STRLEN);
  free(s);
  cJSON_Delete(resp);
  return ESP_OK;
}

/* One page for every flow: it asks which one is loaded and shows that, and
 * offers to swap between the bases that are present. A board only ever runs
 * one at a time, so there is no reason to ship the machinery twice. */
static esp_err_t hf_page_handler(httpd_req_t *req) {
  return serve_spiffs_file(req, "/spiffs/www/hf.html", "text/html");
}

static esp_err_t hf1_get_handler(httpd_req_t *req) {
  tas57xx_hf1_config_t cfg;
  if (dac_tas57xx_hf1_get(&cfg) != ESP_OK) {
    return hf1_send_result(req, ESP_ERR_INVALID_STATE);
  }
  cJSON *root = hf1_config_to_json(&cfg);
  char *s = cJSON_PrintUnformatted(root);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, s, HTTPD_RESP_USE_STRLEN);
  free(s);
  cJSON_Delete(root);
  return ESP_OK;
}

static esp_err_t hf1_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 12288);
  if (!content) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Body required (max 8KB)");
    return ESP_FAIL;
  }
  cJSON *root = cJSON_Parse(content);
  free(content);
  if (!root) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  tas57xx_hf1_config_t cfg;
  esp_err_t err = dac_tas57xx_hf1_get(&cfg);
  if (err == ESP_OK) {
    hf1_config_from_json(root, &cfg);
    err = dac_tas57xx_hf1_set(&cfg);
  }
  cJSON_Delete(root);
  return hf1_send_result(req, err);
}

static esp_err_t hf1_commit_handler(httpd_req_t *req) {
  return hf1_send_result(req, dac_tas57xx_hf1_commit());
}

static esp_err_t hf1_revert_handler(httpd_req_t *req) {
  return hf1_send_result(req, dac_tas57xx_hf1_revert());
}

/* HF3 reuses the hf1_* JSON helpers above: a biquad is a biquad, and the two
 * flows differ only in how many of them there are and what they feed. */

static cJSON *hf3_way_to_json(const tas57xx_hf3_config_t *cfg, int w) {
  cJSON *o = cJSON_CreateObject();
  cJSON_AddItemToObject(o, "crossover", hf1_bq_to_json(&cfg->crossover[w]));
  cJSON *eq = cJSON_AddArrayToObject(o, "eq");
  for (int i = 0; i < TAS57XX_HF3_EQ_BANDS; i++) {
    cJSON_AddItemToArray(eq, hf1_bq_to_json(&cfg->eq[w][i]));
  }
  return o;
}

static cJSON *hf3_config_to_json(const tas57xx_hf3_config_t *cfg) {
  cJSON *root = cJSON_CreateObject();
  cJSON_AddBoolToObject(root, "available", dac_tas57xx_hf3_available());
  cJSON_AddNumberToObject(root, "sample_rate", (double)cfg->sample_rate_hz);

  cJSON *ways = cJSON_AddArrayToObject(root, "ways");
  for (int w = 0; w < TAS57XX_HF3_WAYS; w++) {
    cJSON_AddItemToArray(ways, hf3_way_to_json(cfg, w));
  }
  cJSON_AddNumberToObject(root, "high_delay", cfg->high_delay_samples);

  cJSON *pbe = cJSON_AddObjectToObject(root, "pbe");
  hf1_add_float(pbe, "hpf", cfg->pbe.hpf_hz);
  cJSON_AddNumberToObject(pbe, "harmonic", cfg->pbe.harmonic);
  cJSON_AddNumberToObject(pbe, "effect", cfg->pbe.effect);
  cJSON_AddBoolToObject(pbe, "enabled", cfg->pbe_enabled);

  cJSON *dbe = cJSON_AddObjectToObject(root, "dbe");
  cJSON *hi = cJSON_AddArrayToObject(dbe, "high");
  for (int i = 0; i < TAS57XX_HF3_DBE_HL_BANDS; i++) {
    cJSON_AddItemToArray(hi, hf1_bq_to_json(&cfg->dbe_high[i]));
  }
  cJSON *lo = cJSON_AddArrayToObject(dbe, "low");
  for (int i = 0; i < TAS57XX_HF3_DBE_LL_BANDS; i++) {
    cJSON_AddItemToArray(lo, hf1_bq_to_json(&cfg->dbe_low[i]));
  }
  hf1_add_float(dbe, "lower_db", cfg->dbe_lower_db);
  hf1_add_float(dbe, "upper_db", cfg->dbe_upper_db);
  hf1_add_float(dbe, "sense_lo", cfg->sense_lower_hz);
  hf1_add_float(dbe, "sense_hi", cfg->sense_upper_hz);
  hf1_add_float(dbe, "window_ms", cfg->sense_window_ms);

  cJSON *drc = cJSON_AddObjectToObject(root, "drc");
  cJSON_AddItemToObject(drc, "split_low", hf1_bq_to_json(&cfg->drc_split_low));
  cJSON_AddItemToObject(drc, "split_high",
                        hf1_bq_to_json(&cfg->drc_split_high));
  hf1_add_float(drc, "mix_low", cfg->drc_mix_low);
  hf1_add_float(drc, "mix_mid", cfg->drc_mix_mid);
  cJSON *timing = cJSON_AddArrayToObject(drc, "timing");
  for (int i = 0; i < TAS57XX_HF3_DRC_BANDS; i++) {
    cJSON *t = cJSON_CreateObject();
    hf1_add_float(t, "energy", cfg->drc_timing[i].energy_ms);
    hf1_add_float(t, "attack", cfg->drc_timing[i].attack_ms);
    hf1_add_float(t, "decay", cfg->drc_timing[i].decay_ms);
    cJSON_AddItemToArray(timing, t);
  }
  cJSON *regions = cJSON_AddArrayToObject(drc, "regions");
  for (int i = 0; i < TAS57XX_HF3_DRC_REGIONS; i++) {
    cJSON *r = cJSON_CreateObject();
    cJSON_AddNumberToObject(r, "mode", cfg->drc_region[i].mode);
    hf1_add_float(r, "ratio", cfg->drc_region[i].ratio);
    cJSON_AddItemToArray(regions, r);
  }
  hf1_add_float(drc, "thresh1", cfg->drc_thresh1_db);
  hf1_add_float(drc, "thresh2", cfg->drc_thresh2_db);

  hf1_add_float(root, "smooth_clip", cfg->smooth_clip_db);
  return root;
}

/* Overlays whatever the body supplies onto the current tuning. The input mixer
 * is deliberately absent: it selects which channel this speaker plays, and is
 * owned by the channel-mode setting rather than by a tuning. */
static void hf3_config_from_json(const cJSON *root, tas57xx_hf3_config_t *cfg) {
  const cJSON *v = cJSON_GetObjectItem(root, "sample_rate");
  if (json_int_in_range(v, 8000, 192000)) {
    cfg->sample_rate_hz = (uint32_t)v->valueint;
  }
  v = cJSON_GetObjectItem(root, "high_delay");
  if (json_int_in_range(v, 0, TAS57XX_HF3_DELAY_MAX)) {
    cfg->high_delay_samples = v->valueint;
  }

  const cJSON *ways = cJSON_GetObjectItem(root, "ways");
  for (int w = 0; cJSON_IsArray(ways) && w < TAS57XX_HF3_WAYS; w++) {
    const cJSON *way = cJSON_GetArrayItem(ways, w);
    if (!cJSON_IsObject(way)) {
      continue;
    }
    hf1_bq_from_json(cJSON_GetObjectItem(way, "crossover"), &cfg->crossover[w]);
    const cJSON *eq = cJSON_GetObjectItem(way, "eq");
    for (int i = 0; cJSON_IsArray(eq) && i < TAS57XX_HF3_EQ_BANDS; i++) {
      hf1_bq_from_json(cJSON_GetArrayItem(eq, i), &cfg->eq[w][i]);
    }
  }

  const cJSON *pbe = cJSON_GetObjectItem(root, "pbe");
  if (cJSON_IsObject(pbe)) {
    hf1_num_from_json(pbe, "hpf", &cfg->pbe.hpf_hz);
    v = cJSON_GetObjectItem(pbe, "harmonic");
    if (json_int_in_range(v, 0, TAS57XX_HF3_PBE_HARMONIC_MAX)) {
      cfg->pbe.harmonic = v->valueint;
    }
    v = cJSON_GetObjectItem(pbe, "effect");
    if (json_int_in_range(v, TAS57XX_HF3_PBE_EFFECT_MIN,
                          TAS57XX_HF3_PBE_EFFECT_MAX)) {
      cfg->pbe.effect = v->valueint;
    }
    v = cJSON_GetObjectItem(pbe, "enabled");
    if (cJSON_IsBool(v)) {
      cfg->pbe_enabled = cJSON_IsTrue(v);
    }
  }

  const cJSON *dbe = cJSON_GetObjectItem(root, "dbe");
  if (cJSON_IsObject(dbe)) {
    const cJSON *hi = cJSON_GetObjectItem(dbe, "high");
    for (int i = 0; cJSON_IsArray(hi) && i < TAS57XX_HF3_DBE_HL_BANDS; i++) {
      hf1_bq_from_json(cJSON_GetArrayItem(hi, i), &cfg->dbe_high[i]);
    }
    const cJSON *lo = cJSON_GetObjectItem(dbe, "low");
    for (int i = 0; cJSON_IsArray(lo) && i < TAS57XX_HF3_DBE_LL_BANDS; i++) {
      hf1_bq_from_json(cJSON_GetArrayItem(lo, i), &cfg->dbe_low[i]);
    }
    hf1_num_from_json(dbe, "lower_db", &cfg->dbe_lower_db);
    hf1_num_from_json(dbe, "upper_db", &cfg->dbe_upper_db);
    hf1_num_from_json(dbe, "sense_lo", &cfg->sense_lower_hz);
    hf1_num_from_json(dbe, "sense_hi", &cfg->sense_upper_hz);
    hf1_num_from_json(dbe, "window_ms", &cfg->sense_window_ms);
  }

  const cJSON *drc = cJSON_GetObjectItem(root, "drc");
  if (cJSON_IsObject(drc)) {
    hf1_bq_from_json(cJSON_GetObjectItem(drc, "split_low"),
                     &cfg->drc_split_low);
    hf1_bq_from_json(cJSON_GetObjectItem(drc, "split_high"),
                     &cfg->drc_split_high);
    hf1_num_from_json(drc, "mix_low", &cfg->drc_mix_low);
    hf1_num_from_json(drc, "mix_mid", &cfg->drc_mix_mid);
    const cJSON *timing = cJSON_GetObjectItem(drc, "timing");
    for (int i = 0; cJSON_IsArray(timing) && i < TAS57XX_HF3_DRC_BANDS; i++) {
      const cJSON *t = cJSON_GetArrayItem(timing, i);
      if (cJSON_IsObject(t)) {
        hf1_num_from_json(t, "energy", &cfg->drc_timing[i].energy_ms);
        hf1_num_from_json(t, "attack", &cfg->drc_timing[i].attack_ms);
        hf1_num_from_json(t, "decay", &cfg->drc_timing[i].decay_ms);
      }
    }
    const cJSON *regions = cJSON_GetObjectItem(drc, "regions");
    for (int i = 0; cJSON_IsArray(regions) && i < TAS57XX_HF3_DRC_REGIONS;
         i++) {
      const cJSON *r = cJSON_GetArrayItem(regions, i);
      if (cJSON_IsObject(r)) {
        v = cJSON_GetObjectItem(r, "mode");
        if (json_int_in_range(v, 0, TAS57XX_HF3_DRC_EXPAND)) {
          cfg->drc_region[i].mode = v->valueint;
        }
        hf1_num_from_json(r, "ratio", &cfg->drc_region[i].ratio);
      }
    }
    hf1_num_from_json(drc, "thresh1", &cfg->drc_thresh1_db);
    hf1_num_from_json(drc, "thresh2", &cfg->drc_thresh2_db);
  }

  hf1_num_from_json(root, "smooth_clip", &cfg->smooth_clip_db);
}

static esp_err_t hf3_get_handler(httpd_req_t *req) {
  tas57xx_hf3_config_t cfg;
  if (dac_tas57xx_hf3_get(&cfg) != ESP_OK) {
    return hf1_send_result(req, ESP_ERR_INVALID_STATE);
  }
  cJSON *root = hf3_config_to_json(&cfg);
  char *s = cJSON_PrintUnformatted(root);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, s, HTTPD_RESP_USE_STRLEN);
  free(s);
  cJSON_Delete(root);
  return ESP_OK;
}

static esp_err_t hf3_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 12288);
  if (!content) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Body required (max 12KB)");
    return ESP_FAIL;
  }
  cJSON *root = cJSON_Parse(content);
  free(content);
  if (!root) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  tas57xx_hf3_config_t cfg;
  esp_err_t err = dac_tas57xx_hf3_get(&cfg);
  if (err == ESP_OK) {
    hf3_config_from_json(root, &cfg);
    err = dac_tas57xx_hf3_set(&cfg);
  }
  cJSON_Delete(root);
  return hf1_send_result(req, err);
}

static esp_err_t hf3_commit_handler(httpd_req_t *req) {
  return hf1_send_result(req, dac_tas57xx_hf3_commit());
}

static esp_err_t hf3_revert_handler(httpd_req_t *req) {
  return hf1_send_result(req, dac_tas57xx_hf3_revert());
}

/* ---- HybridFlow 4 (mono) tuning ---------------------------------------- */

static cJSON *hf4_config_to_json(const tas57xx_hf4_config_t *cfg) {
  cJSON *root = cJSON_CreateObject();
  cJSON_AddBoolToObject(root, "available", dac_tas57xx_hf4_available());
  cJSON_AddNumberToObject(root, "sample_rate", (double)cfg->sample_rate_hz);
  cJSON *pre = cJSON_AddArrayToObject(root, "pre");
  for (int i = 0; i < TAS57XX_HF4_PRE_BANDS; i++) {
    cJSON_AddItemToArray(pre, hf1_bq_to_json(&cfg->pre[i]));
  }
  cJSON *post = cJSON_AddArrayToObject(root, "post");
  for (int i = 0; i < TAS57XX_HF4_POST_BANDS; i++) {
    cJSON_AddItemToArray(post, hf1_bq_to_json(&cfg->post[i]));
  }
  return root;
}

static void hf4_config_from_json(const cJSON *root, tas57xx_hf4_config_t *cfg) {
  const cJSON *pre = cJSON_GetObjectItem(root, "pre");
  if (cJSON_IsArray(pre)) {
    int n = cJSON_GetArraySize(pre);
    for (int i = 0; i < n && i < TAS57XX_HF4_PRE_BANDS; i++) {
      hf1_bq_from_json(cJSON_GetArrayItem(pre, i), &cfg->pre[i]);
    }
  }
  const cJSON *post = cJSON_GetObjectItem(root, "post");
  if (cJSON_IsArray(post)) {
    int n = cJSON_GetArraySize(post);
    for (int i = 0; i < n && i < TAS57XX_HF4_POST_BANDS; i++) {
      hf1_bq_from_json(cJSON_GetArrayItem(post, i), &cfg->post[i]);
    }
  }
}

static esp_err_t hf4_get_handler(httpd_req_t *req) {
  tas57xx_hf4_config_t cfg;
  if (dac_tas57xx_hf4_get(&cfg) != ESP_OK) {
    return hf1_send_result(req, ESP_ERR_INVALID_STATE);
  }
  cJSON *root = hf4_config_to_json(&cfg);
  char *s = cJSON_PrintUnformatted(root);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, s, HTTPD_RESP_USE_STRLEN);
  free(s);
  cJSON_Delete(root);
  return ESP_OK;
}

static esp_err_t hf4_post_handler(httpd_req_t *req) {
  char *content = recv_body(req, 4096);
  if (!content) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Body required (max 4KB)");
    return ESP_FAIL;
  }
  cJSON *root = cJSON_Parse(content);
  free(content);
  if (!root) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

  tas57xx_hf4_config_t cfg;
  esp_err_t err = dac_tas57xx_hf4_get(&cfg);
  if (err == ESP_OK) {
    hf4_config_from_json(root, &cfg);
    err = dac_tas57xx_hf4_set(&cfg);
  }
  cJSON_Delete(root);
  return hf1_send_result(req, err);
}

static esp_err_t hf4_commit_handler(httpd_req_t *req) {
  return hf1_send_result(req, dac_tas57xx_hf4_commit());
}

static esp_err_t hf4_revert_handler(httpd_req_t *req) {
  return hf1_send_result(req, dac_tas57xx_hf4_revert());
}

/* ---- Flow selection --------------------------------------------------- */

static esp_err_t hf_flow_get_handler(httpd_req_t *req) {
  cJSON *root = cJSON_CreateObject();
  cJSON_AddNumberToObject(root, "active", dac_tas57xx_active_flow());
  cJSON_AddNumberToObject(root, "sample_rate", dac_tas57xx_flow_sample_rate());
  cJSON_AddBoolToObject(root, "bridged", dac_tas57xx_is_bridged());
  cJSON *avail = cJSON_AddArrayToObject(root, "available");
  static const int flows[] = {1, 3, 4};
  for (size_t i = 0; i < sizeof(flows) / sizeof(flows[0]); i++) {
    const int flow = flows[i];
    if (dac_tas57xx_flow_base_available(flow)) {
      cJSON_AddItemToArray(avail, cJSON_CreateNumber(flow));
    }
  }
  cJSON_AddBoolToObject(root, "success", true);
  char *s = cJSON_PrintUnformatted(root);
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, s, HTTPD_RESP_USE_STRLEN);
  free(s);
  cJSON_Delete(root);
  return ESP_OK;
}

static esp_err_t hf_flow_post_handler(httpd_req_t *req) {
  char *body = recv_body(req, 128);
  if (body == NULL) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid body");
    return ESP_FAIL;
  }
  cJSON *root = cJSON_Parse(body);
  free(body);
  cJSON *flow = root ? cJSON_GetObjectItem(root, "flow") : NULL;
  int want = (flow != NULL && cJSON_IsNumber(flow)) ? flow->valueint : -1;
  cJSON_Delete(root);
  if (want != 0 && want != 1 && want != 3 && want != 4) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                        "Expected flow 0, 1, 3 or 4");
    return ESP_FAIL;
  }

  /* Bi-amp hands the two amplifier outputs to a woofer and a tweeter, so the
   * first sound after a switch may be going somewhere it should not. Turn the
   * volume down and leave it down until whoever asked has checked. */
  if (want != dac_tas57xx_active_flow()) {
    playback_control_turn_down();
  }
  return hf1_send_result(req, dac_tas57xx_select_flow(want));
}

#endif /* CONFIG_DAC_TAS57XX */

/* ================================================================== */
/*  Biquad chains  (TAS58xx DSP, or the software EQ on plain DACs)     */
/* ================================================================== */

#ifdef HAS_BQ_API

/* ---------- Parametric biquad chains ---------- */

/* The /bq page drives either the TAS58xx DSP or, on plain DACs, the software
 * EQ. eqb_ops_t is the whole of what the handlers need from either, so the
 * JSON side is shared; the board config picks one at boot. */
/* Both sides hold the same chains: two channels of TAS58XX_BQ_SLOTS. */
#define EQB_CHANNELS 2
#define EQB_SLOTS    TAS58XX_BQ_SLOTS

typedef struct {
  float gain_min_db, gain_max_db;
  int mix_count, mix_stereo;
  int (*devices)(void);
  const char *(*role)(int dev);
  bool (*pbtl)(int dev);
  uint32_t (*rate)(int dev);
  bool (*get_ganged)(int dev);
  void (*set_ganged)(int dev, bool ganged);
  bool (*get_chain)(int dev, int ch, tas58xx_bq_t out[EQB_SLOTS]);
  esp_err_t (*set_chain)(int dev, int ch, const tas58xx_bq_t in[EQB_SLOTS]);
  bool (*check)(const tas58xx_bq_t *bq, const char **why);
  esp_err_t (*commit)(void);
  esp_err_t (*revert)(void);
  float (*get_gain)(int dev, int ch);
  void (*set_gain)(int dev, int ch, float db);
  bool (*get_mute)(int dev, int ch);
  void (*set_mute)(int dev, int ch, bool mute);
  int (*get_mix)(int dev);
  void (*set_mix)(int dev, int mix);
  bool (*can_route)(int dev);
  bool (*preamp_db)(float *db);
} eqb_ops_t;

#ifdef CONFIG_DAC_TAS58XX
_Static_assert(TAS58XX_BQ_CHANNELS == EQB_CHANNELS, "two channels a chain");

static int eqb_dsp_devices(void) {
  return dac_tas58xx_get_device_count();
}

/* Which amplifier a chain belongs to, so the page can label the columns
 * without duplicating the dual-DAC wiring logic. */
static const char *eqb_dsp_role(int dev) {
  if (dev == 0) {
    return dac_tas58xx_get_active_first_pbtl() ? "mono" : "stereo";
  }
  return dac_tas58xx_get_active_second_pbtl() ? "mono" : "stereo";
}

static bool eqb_dsp_pbtl(int dev) {
  return dac_tas58xx_is_pbtl(dev);
}
static uint32_t eqb_dsp_rate(int dev) {
  return dac_tas58xx_bq_device_sample_rate(dev);
}
static bool eqb_dsp_get_ganged(int dev) {
  return dac_tas58xx_bq_get_ganged(dev);
}
static void eqb_dsp_set_ganged(int dev, bool ganged) {
  dac_tas58xx_bq_set_ganged(dev, ganged);
}
static bool eqb_dsp_get_chain(int dev, int ch, tas58xx_bq_t out[EQB_SLOTS]) {
  return dac_tas58xx_bq_get(dev, ch, out);
}
static esp_err_t eqb_dsp_set_chain(int dev, int ch,
                                   const tas58xx_bq_t in[EQB_SLOTS]) {
  return dac_tas58xx_bq_set(dev, ch, in);
}
/* The chip's coefficient words stop at 16, so a boost steep enough to need
 * more is turned away here, with a reason the page can show. */
static bool eqb_dsp_check(const tas58xx_bq_t *bq, const char **why) {
  if (!tas58xx_bq_validate(bq, why)) {
    return false;
  }
  if (!tas58xx_bq_fits(bq)) {
    *why = "too much boost for the amplifier's DSP";
    return false;
  }
  return true;
}
static esp_err_t eqb_dsp_commit(void) {
  return dac_tas58xx_bq_commit();
}
static esp_err_t eqb_dsp_revert(void) {
  return dac_tas58xx_bq_revert();
}
static float eqb_dsp_get_gain(int dev, int ch) {
  return dac_tas58xx_get_gain_db(dev, ch);
}
static bool eqb_dsp_get_mute(int dev, int ch) {
  return dac_tas58xx_get_ch_mute(dev, ch);
}
static int eqb_dsp_get_mix(int dev) {
  return (int)dac_tas58xx_get_mix(dev);
}
static bool eqb_dsp_can_route(int dev) {
  return dac_tas58xx_can_route(dev);
}

static void eqb_dsp_set_gain(int dev, int ch, float db) {
  dac_tas58xx_set_gain_db(dev, ch, db);
  float saved[SETTINGS_AMP_OUTPUTS];
  for (int i = 0; i < SETTINGS_AMP_OUTPUTS; i++) {
    saved[i] = dac_tas58xx_get_gain_db(i / SETTINGS_AMP_CHANNELS,
                                       i % SETTINGS_AMP_CHANNELS);
  }
  settings_set_amp_gain(saved);
}

static void eqb_dsp_set_mute(int dev, int ch, bool mute) {
  dac_tas58xx_set_ch_mute(dev, ch, mute);
  uint8_t saved[SETTINGS_AMP_OUTPUTS];
  for (int i = 0; i < SETTINGS_AMP_OUTPUTS; i++) {
    saved[i] = dac_tas58xx_get_ch_mute(i / SETTINGS_AMP_CHANNELS,
                                       i % SETTINGS_AMP_CHANNELS);
  }
  settings_set_amp_mute(saved);
}

static void eqb_dsp_set_mix(int dev, int mix) {
  dac_tas58xx_set_mix(dev, (tas58xx_mix_t)mix);
  uint8_t saved[SETTINGS_AMPS];
  for (int i = 0; i < SETTINGS_AMPS; i++) {
    saved[i] = (uint8_t)dac_tas58xx_get_mix(i);
  }
  settings_set_amp_mix(saved);
}
/* The DSP's filters have headroom of their own; nothing is turned down. */
static bool eqb_dsp_preamp_db(float *db) {
  (void)db;
  return false;
}

static const eqb_ops_t s_eqb_dsp = {
    .gain_min_db = TAS58XX_GAIN_MIN_DB,
    .gain_max_db = TAS58XX_GAIN_MAX_DB,
    .mix_count = TAS58XX_MIX_COUNT,
    .mix_stereo = TAS58XX_MIX_STEREO,
    .devices = eqb_dsp_devices,
    .role = eqb_dsp_role,
    .pbtl = eqb_dsp_pbtl,
    .rate = eqb_dsp_rate,
    .get_ganged = eqb_dsp_get_ganged,
    .set_ganged = eqb_dsp_set_ganged,
    .get_chain = eqb_dsp_get_chain,
    .set_chain = eqb_dsp_set_chain,
    .check = eqb_dsp_check,
    .commit = eqb_dsp_commit,
    .revert = eqb_dsp_revert,
    .get_gain = eqb_dsp_get_gain,
    .set_gain = eqb_dsp_set_gain,
    .get_mute = eqb_dsp_get_mute,
    .set_mute = eqb_dsp_set_mute,
    .get_mix = eqb_dsp_get_mix,
    .set_mix = eqb_dsp_set_mix,
    .can_route = eqb_dsp_can_route,
    .preamp_db = eqb_dsp_preamp_db,
};
#endif /* CONFIG_DAC_TAS58XX */

#ifdef CONFIG_SOFTWARE_EQ
_Static_assert(AUDIO_EQ_CHANNELS == EQB_CHANNELS, "two channels a chain");
_Static_assert(AUDIO_EQ_SLOTS == EQB_SLOTS, "the DSP's chain length");

/* The page's input routings, in its order, as output channel modes: the
 * software path already has that mixer, so both controls share it. */
static const audio_channel_mode_t eqb_sw_mix_modes[4] = {
    AUDIO_CHANNEL_STEREO,
    AUDIO_CHANNEL_MONO,
    AUDIO_CHANNEL_LEFT,
    AUDIO_CHANNEL_RIGHT,
};

static int eqb_sw_devices(void) {
  return 1;
}
static const char *eqb_sw_role(int dev) {
  (void)dev;
  return "stereo";
}
static bool eqb_sw_pbtl(int dev) {
  (void)dev;
  return false;
}
static uint32_t eqb_sw_rate(int dev) {
  (void)dev;
  return audio_eq_get_rate();
}
static bool eqb_sw_get_ganged(int dev) {
  (void)dev;
  return audio_eq_get_ganged();
}
static void eqb_sw_set_ganged(int dev, bool ganged) {
  (void)dev;
  audio_eq_set_ganged(ganged);
}
static bool eqb_sw_get_chain(int dev, int ch, tas58xx_bq_t out[EQB_SLOTS]) {
  (void)dev;
  return audio_eq_get_chain(ch, out);
}
static esp_err_t eqb_sw_set_chain(int dev, int ch,
                                  const tas58xx_bq_t in[EQB_SLOTS]) {
  (void)dev;
  return audio_eq_set_chain(ch, in);
}
static bool eqb_sw_check(const tas58xx_bq_t *bq, const char **why) {
  return tas58xx_bq_validate(bq, why);
}
static esp_err_t eqb_sw_commit(void) {
  return audio_eq_commit();
}
static esp_err_t eqb_sw_revert(void) {
  return audio_eq_revert();
}
static float eqb_sw_get_gain(int dev, int ch) {
  (void)dev;
  return audio_eq_get_trim_db(ch);
}
static void eqb_sw_set_gain(int dev, int ch, float db) {
  (void)dev;
  audio_eq_set_trim_db(ch, db);
}
static bool eqb_sw_get_mute(int dev, int ch) {
  (void)dev;
  return audio_eq_get_mute(ch);
}
static void eqb_sw_set_mute(int dev, int ch, bool mute) {
  (void)dev;
  audio_eq_set_mute(ch, mute);
}
static int eqb_sw_get_mix(int dev) {
  (void)dev;
  audio_channel_mode_t mode = audio_output_get_channel_mode();
  for (int m = 0; m < 4; m++) {
    if (eqb_sw_mix_modes[m] == mode) {
      return m;
    }
  }
  return 0;
}
static void eqb_sw_set_mix(int dev, int mix) {
  (void)dev;
  audio_output_set_channel_mode(eqb_sw_mix_modes[mix]);
}
static bool eqb_sw_can_route(int dev) {
  (void)dev;
  return true;
}
/* What the software EQ takes off ahead of the filters to fit the boosts. */
static bool eqb_sw_preamp_db(float *db) {
  *db = audio_eq_get_preamp_db();
  return true;
}

static const eqb_ops_t s_eqb_sw = {
    .gain_min_db = AUDIO_EQ_TRIM_MIN_DB,
    .gain_max_db = AUDIO_EQ_TRIM_MAX_DB,
    .mix_count = 4,
    .mix_stereo = 0,
    .devices = eqb_sw_devices,
    .role = eqb_sw_role,
    .pbtl = eqb_sw_pbtl,
    .rate = eqb_sw_rate,
    .get_ganged = eqb_sw_get_ganged,
    .set_ganged = eqb_sw_set_ganged,
    .get_chain = eqb_sw_get_chain,
    .set_chain = eqb_sw_set_chain,
    .check = eqb_sw_check,
    .commit = eqb_sw_commit,
    .revert = eqb_sw_revert,
    .get_gain = eqb_sw_get_gain,
    .set_gain = eqb_sw_set_gain,
    .get_mute = eqb_sw_get_mute,
    .set_mute = eqb_sw_set_mute,
    .get_mix = eqb_sw_get_mix,
    .set_mix = eqb_sw_set_mix,
    .can_route = eqb_sw_can_route,
    .preamp_db = eqb_sw_preamp_db,
};
#endif /* CONFIG_SOFTWARE_EQ */

/* The board's EQ: the TAS58xx's DSP, the software EQ for a plain DAC, or
 * none, in which case the /bq endpoints are not served. */
static const eqb_ops_t *eqb_ops(void) {
#ifdef CONFIG_DAC_TAS58XX
  if (board_dac_is(BOARD_DAC_TAS58XX)) {
    return &s_eqb_dsp;
  }
#endif
#ifdef CONFIG_SOFTWARE_EQ
  if (audio_eq_role() == AUDIO_EQ_ROLE_SOFTWARE) {
    return &s_eqb_sw;
  }
#endif
  return NULL;
}

static bool bq_available(void) {
  return eqb_ops() != NULL;
}

/* What the handlers call: only once bq_available() said yes. */
#define EQB_GAIN_MIN_DB        (eqb_ops()->gain_min_db)
#define EQB_GAIN_MAX_DB        (eqb_ops()->gain_max_db)
#define EQB_MIX_COUNT          (eqb_ops()->mix_count)
#define EQB_MIX_STEREO         (eqb_ops()->mix_stereo)
#define eqb_devices()          eqb_ops()->devices()
#define eqb_role(d)            eqb_ops()->role(d)
#define eqb_pbtl(d)            eqb_ops()->pbtl(d)
#define eqb_rate(d)            eqb_ops()->rate(d)
#define eqb_get_ganged(d)      eqb_ops()->get_ganged(d)
#define eqb_set_ganged(d, g)   eqb_ops()->set_ganged(d, g)
#define eqb_get_chain(d, c, o) eqb_ops()->get_chain(d, c, o)
#define eqb_set_chain(d, c, i) eqb_ops()->set_chain(d, c, i)
#define eqb_check(bq, why)     eqb_ops()->check(bq, why)
#define eqb_commit()           eqb_ops()->commit()
#define eqb_revert()           eqb_ops()->revert()
#define eqb_get_gain(d, c)     eqb_ops()->get_gain(d, c)
#define eqb_set_gain(d, c, db) eqb_ops()->set_gain(d, c, db)
#define eqb_get_mute(d, c)     eqb_ops()->get_mute(d, c)
#define eqb_set_mute(d, c, m)  eqb_ops()->set_mute(d, c, m)
#define eqb_get_mix(d)         eqb_ops()->get_mix(d)
#define eqb_set_mix(d, m)      eqb_ops()->set_mix(d, m)
#define eqb_can_route(d)       eqb_ops()->can_route(d)
#define eqb_preamp_db(db)      eqb_ops()->preamp_db(db)

/* Enough for 15 filters worth of JSON with room for whitespace. */
#define BQ_POST_MAX 6144

static esp_err_t bq_page_handler(httpd_req_t *req) {
  return serve_spiffs_file(req, "/spiffs/www/bq.html", "text/html");
}

static cJSON *bq_to_json(const tas58xx_bq_t *bq) {
  cJSON *o = cJSON_CreateObject();
  cJSON_AddNumberToObject(o, "type", bq->type);
  cJSON_AddNumberToObject(o, "sub", bq->sub);
  cJSON_AddNumberToObject(o, "freq", bq->freq_hz);
  cJSON_AddNumberToObject(o, "q", bq->q);
  cJSON_AddNumberToObject(o, "bw", bq->bandwidth_hz);
  cJSON_AddNumberToObject(o, "gain", bq->gain_db);
  cJSON_AddNumberToObject(o, "ripple", bq->ripple_db);
  cJSON_AddBoolToObject(o, "invert", bq->invert != 0);
  if (bq->type == TAS58XX_BQ_CUSTOM) {
    cJSON *c = cJSON_AddArrayToObject(o, "coeff");
    for (int i = 0; i < 5; i++) {
      cJSON_AddItemToArray(c, cJSON_CreateNumber(bq->coeff[i]));
    }
  }
  return o;
}

/* Missing members keep their default, so the page can send a sparse filter.
 * The values themselves are checked by the driver, which owns the limits. */
static bool bq_from_json(const cJSON *o, tas58xx_bq_t *out) {
  if (!cJSON_IsObject(o)) {
    return false;
  }
  tas58xx_bq_init_bypass(out);

  const cJSON *v = cJSON_GetObjectItem(o, "type");
  if (!json_int_in_range(v, 0, TAS58XX_BQ_TYPE_COUNT - 1)) {
    return false;
  }
  out->type = (uint8_t)v->valueint;

  v = cJSON_GetObjectItem(o, "sub");
  if (v) {
    if (!json_int_in_range(v, 0, TAS58XX_BQ_SUB_COUNT - 1)) {
      return false;
    }
    out->sub = (uint8_t)v->valueint;
  }

  v = cJSON_GetObjectItem(o, "invert");
  if (v) {
    if (!cJSON_IsBool(v)) {
      return false;
    }
    out->invert = cJSON_IsTrue(v) ? 1 : 0;
  }

  static const struct {
    const char *key;
    size_t offset;
  } floats[] = {
      {"freq", offsetof(tas58xx_bq_t, freq_hz)},
      {"q", offsetof(tas58xx_bq_t, q)},
      {"bw", offsetof(tas58xx_bq_t, bandwidth_hz)},
      {"gain", offsetof(tas58xx_bq_t, gain_db)},
      {"ripple", offsetof(tas58xx_bq_t, ripple_db)},
  };
  for (size_t i = 0; i < sizeof(floats) / sizeof(floats[0]); i++) {
    v = cJSON_GetObjectItem(o, floats[i].key);
    if (!v) {
      continue;
    }
    if (!cJSON_IsNumber(v)) {
      return false;
    }
    *(float *)((char *)out + floats[i].offset) = (float)v->valuedouble;
  }

  const cJSON *c = cJSON_GetObjectItem(o, "coeff");
  if (c) {
    if (!cJSON_IsArray(c) || cJSON_GetArraySize(c) != 5) {
      return false;
    }
    for (int i = 0; i < 5; i++) {
      const cJSON *n = cJSON_GetArrayItem(c, i);
      if (!cJSON_IsNumber(n)) {
        return false;
      }
      out->coeff[i] = (float)n->valuedouble;
    }
  }
  return true;
}

static esp_err_t bq_get_handler(httpd_req_t *req) {
  const int devices = eqb_devices();

  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  cJSON_AddNumberToObject(json, "devices", devices);
  cJSON_AddNumberToObject(json, "channels", EQB_CHANNELS);
  cJSON_AddNumberToObject(json, "slots", EQB_SLOTS);
  /* Retain the primary rate for clients predating per-amplifier rates. */
  cJSON_AddNumberToObject(json, "rate", eqb_rate(0));
  cJSON_AddNumberToObject(json, "gain_min", EQB_GAIN_MIN_DB);
  cJSON_AddNumberToObject(json, "gain_max", EQB_GAIN_MAX_DB);
  float preamp_db;
  if (eqb_preamp_db(&preamp_db)) {
    cJSON_AddNumberToObject(json, "preamp_db", preamp_db);
  }
#ifdef CONFIG_SOFTWARE_EQ_AB
  /* Present only where the switch works. Not preamp_db, which would tell
   * the page the board has no DSP. */
  if (audio_eq_role() == AUDIO_EQ_ROLE_AB && eq_ab_available()) {
    cJSON_AddBoolToObject(json, "software_ab", eq_ab_get());
  }
#endif

  /* Per I2S slot, so the board's rather than one amplifier's. */
  cJSON *delay = cJSON_AddObjectToObject(json, "delay");
  cJSON_AddBoolToObject(delay, "supported", audio_output_delay_supported());
  cJSON_AddNumberToObject(delay, "max_us", AUDIO_DELAY_MAX_US);
  cJSON *delay_us = cJSON_AddArrayToObject(delay, "us");
  for (int c = 0; c < AUDIO_DELAY_CHANNELS; c++) {
    cJSON_AddItemToArray(delay_us,
                         cJSON_CreateNumber(audio_output_get_delay_us(c)));
  }

  cJSON *amps = cJSON_AddArrayToObject(json, "amps");
  for (int d = 0; d < devices; d++) {
    cJSON *amp = cJSON_CreateObject();
    cJSON_AddNumberToObject(amp, "index", d);
    cJSON_AddNumberToObject(amp, "rate", eqb_rate(d));
    cJSON_AddStringToObject(amp, "role", eqb_role(d));
    cJSON_AddBoolToObject(amp, "ganged", eqb_get_ganged(d));
    cJSON_AddNumberToObject(amp, "mix", eqb_get_mix(d));
    cJSON_AddBoolToObject(amp, "pbtl", eqb_pbtl(d));
    /* A TAS5805M cannot route its inputs, so it has only the one routing. */
    cJSON_AddBoolToObject(amp, "mix_fixed", !eqb_can_route(d));

    cJSON *gains = cJSON_AddArrayToObject(amp, "gains");
    cJSON *mutes = cJSON_AddArrayToObject(amp, "mutes");
    for (int c = 0; c < EQB_CHANNELS; c++) {
      cJSON_AddItemToArray(gains, cJSON_CreateNumber(eqb_get_gain(d, c)));
      cJSON_AddItemToArray(mutes, cJSON_CreateBool(eqb_get_mute(d, c)));
    }

    cJSON *chans = cJSON_AddArrayToObject(amp, "channels");
    for (int c = 0; c < EQB_CHANNELS; c++) {
      tas58xx_bq_t chain[EQB_SLOTS];
      cJSON *slots = cJSON_CreateArray();
      if (eqb_get_chain(d, c, chain)) {
        for (int i = 0; i < EQB_SLOTS; i++) {
          cJSON_AddItemToArray(slots, bq_to_json(&chain[i]));
        }
      }
      cJSON_AddItemToArray(chans, slots);
    }
    cJSON_AddItemToArray(amps, amp);
  }

  /* Unformatted: the full set already runs to several kilobytes. */
  char *json_str = cJSON_PrintUnformatted(json);
  cJSON_Delete(json);
  if (!json_str) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  return ESP_OK;
}

static esp_err_t bq_post_handler(httpd_req_t *req) {
  char *body = recv_body(req, BQ_POST_MAX);
  if (!body) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Body too large or empty");
    return ESP_FAIL;
  }

  cJSON *json = cJSON_Parse(body);
  free(body);
  if (!json) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
    return ESP_FAIL;
  }

#ifdef CONFIG_SOFTWARE_EQ_AB
  /* Which side plays the chains is the board's, not one amplifier's, so it
   * needs no 'dev' when sent alone. */
  const cJSON *ab = cJSON_GetObjectItem(json, "software_ab");
  if (ab) {
    if (!cJSON_IsBool(ab) || audio_eq_role() != AUDIO_EQ_ROLE_AB ||
        eq_ab_set(cJSON_IsTrue(ab)) != ESP_OK) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "The software EQ cannot stand in here");
      return ESP_FAIL;
    }
    if (!cJSON_GetObjectItem(json, "dev")) {
      cJSON_Delete(json);
      httpd_resp_set_type(req, "application/json");
      httpd_resp_sendstr(req, "{\"success\":true}");
      return ESP_OK;
    }
  }
#endif

  /* A delay holds back an I2S slot, which is the board's, so like the
   * switch above it needs no 'dev' when sent alone. Saved at once, as the
   * levels are. */
  const cJSON *dly = cJSON_GetObjectItem(json, "delay_us");
  if (dly) {
    const cJSON *oc = cJSON_GetObjectItem(json, "out");
    if (!json_int_in_range(oc, 0, AUDIO_DELAY_CHANNELS - 1) ||
        !json_int_in_range(dly, 0, AUDIO_DELAY_MAX_US)) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "Bad 'out' or 'delay_us'");
      return ESP_FAIL;
    }
    /* 0 is always accepted, so a delay can be cleared on any layout. */
    if (dly->valueint != 0 && !audio_output_delay_supported()) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "This layout cannot delay one output on its own");
      return ESP_FAIL;
    }
    if (audio_output_set_delay_us(oc->valueint, (uint32_t)dly->valueint) !=
            ESP_OK &&
        dly->valueint != 0) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR,
                          "Could not save the delay");
      return ESP_FAIL;
    }
    if (!cJSON_GetObjectItem(json, "dev")) {
      cJSON_Delete(json);
      httpd_resp_set_type(req, "application/json");
      httpd_resp_sendstr(req, "{\"success\":true}");
      return ESP_OK;
    }
  }

  const cJSON *v = cJSON_GetObjectItem(json, "dev");
  if (!json_int_in_range(v, 0, eqb_devices() - 1)) {
    cJSON_Delete(json);
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad 'dev'");
    return ESP_FAIL;
  }
  const int dev = v->valueint;

  /* Ganging is applied first: a ganged write only carries the left chain and
   * the driver mirrors it when programming. */
  const cJSON *g = cJSON_GetObjectItem(json, "ganged");
  if (cJSON_IsBool(g)) {
    eqb_set_ganged(dev, cJSON_IsTrue(g));
  }

  /* Level and mute are per output rather than per chain, so they ride along
   * with the chain edits instead of needing an endpoint of their own. */
  const cJSON *gain = cJSON_GetObjectItem(json, "gain");
  const cJSON *mute = cJSON_GetObjectItem(json, "mute");
  if (gain || mute) {
    const cJSON *oc = cJSON_GetObjectItem(json, "out");
    if (!json_int_in_range(oc, 0, EQB_CHANNELS - 1)) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad 'out'");
      return ESP_FAIL;
    }
    if (gain && !cJSON_IsNumber(gain)) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad 'gain'");
      return ESP_FAIL;
    }
    if (mute && !cJSON_IsBool(mute)) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad 'mute'");
      return ESP_FAIL;
    }
    if (gain) {
      eqb_set_gain(dev, oc->valueint, (float)gain->valuedouble);
    }
    if (mute) {
      eqb_set_mute(dev, oc->valueint, cJSON_IsTrue(mute));
    }
  }

  const cJSON *mix = cJSON_GetObjectItem(json, "mix");
  if (mix) {
    if (!json_int_in_range(mix, 0, EQB_MIX_COUNT - 1)) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad 'mix'");
      return ESP_FAIL;
    }
    if (mix->valueint != EQB_MIX_STEREO && !eqb_can_route(dev)) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "This amplifier cannot route its inputs");
      return ESP_FAIL;
    }
    eqb_set_mix(dev, mix->valueint);
  }

  const cJSON *filters = cJSON_GetObjectItem(json, "filters");
  if (filters) {
    v = cJSON_GetObjectItem(json, "ch");
    if (!json_int_in_range(v, 0, EQB_CHANNELS - 1)) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad 'ch'");
      return ESP_FAIL;
    }
    const int ch = v->valueint;

    if (!cJSON_IsArray(filters) || cJSON_GetArraySize(filters) != EQB_SLOTS) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST,
                          "'filters' must hold 15 entries");
      return ESP_FAIL;
    }

    tas58xx_bq_t chain[EQB_SLOTS];
    for (int i = 0; i < EQB_SLOTS; i++) {
      if (!bq_from_json(cJSON_GetArrayItem(filters, i), &chain[i])) {
        cJSON_Delete(json);
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Bad filter entry");
        return ESP_FAIL;
      }
    }

    for (int i = 0; i < EQB_SLOTS; i++) {
      const char *why = NULL;
      if (!eqb_check(&chain[i], &why)) {
        char msg[96];
        snprintf(msg, sizeof(msg), "Filter %d: %s", i + 1,
                 why ? why : "rejected");
        cJSON_Delete(json);
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, msg);
        return ESP_FAIL;
      }
    }

    if (eqb_set_chain(dev, ch, chain) != ESP_OK) {
      cJSON_Delete(json);
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Filter rejected");
      return ESP_FAIL;
    }
  }

  cJSON_Delete(json);
  /* The preamp follows every change, so hand it back for the page to show. */
  char resp[48] = "{\"success\":true}";
  float preamp_db;
  if (eqb_preamp_db(&preamp_db)) {
    snprintf(resp, sizeof(resp), "{\"success\":true,\"preamp_db\":%.1f}",
             (double)preamp_db);
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_sendstr(req, resp);
  return ESP_OK;
}

/* Chain edits stay in RAM until committed, matching the hybrid-flow pages:
 * a tuning can be auditioned and walked away from by rebooting. */
static esp_err_t bq_commit_handler(httpd_req_t *req) {
  if (eqb_commit() != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Write failed");
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_sendstr(req, "{\"success\":true}");
  return ESP_OK;
}

static esp_err_t bq_revert_handler(httpd_req_t *req) {
  if (eqb_revert() != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Revert failed");
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_sendstr(req, "{\"success\":true}");
  return ESP_OK;
}

#ifdef CONFIG_DAC_TAS58XX
static void add_block_hex(cJSON *arr,
                          const uint8_t block[TAS58XX_BQ_COEFF_BYTES]) {
  char hex[TAS58XX_BQ_COEFF_BYTES * 2 + 1];
  for (int i = 0; i < TAS58XX_BQ_COEFF_BYTES; i++) {
    snprintf(&hex[i * 2], 3, "%02x", block[i]);
  }
  cJSON_AddItemToArray(arr, cJSON_CreateString(hex));
}

/* A DSP word as the chip holds it, and its value at @p frac_bits. */
static void add_coeff(cJSON *obj, const char *name, int32_t raw,
                      int frac_bits) {
  cJSON *c = cJSON_AddObjectToObject(obj, name);
  char hex[9];
  snprintf(hex, sizeof(hex), "%08lx", (unsigned long)(uint32_t)raw);
  cJSON_AddStringToObject(c, "raw", hex);
  const double v = ldexp((double)raw, -frac_bits);
  cJSON_AddNumberToObject(c, "value", v);
  if (v > 0.0) {
    cJSON_AddNumberToObject(c, "db", 20.0 * log10(v));
  }
}

/* The amplifier's limiter and clipper, which the driver leaves as it finds
 * them. Only the TAS5805M's map is known here. */
static void add_limits(cJSON *amp, int dev) {
  tas58xx_limit_readback_t lim;
  if (dac_tas58xx_limit_readback(dev, &lim) != ESP_OK) {
    return;
  }
  /* TI's note lists Enable as non-zero yet calls the AGL off by default, so
   * the flag is shown as read rather than as on or off. */
  cJSON *agl = cJSON_AddObjectToObject(amp, "agl");
  add_coeff(agl, "enable", lim.agl_enable, 31);
  add_coeff(agl, "threshold", lim.agl_threshold, 31);
  add_coeff(agl, "attack", lim.agl_attack, 31);
  add_coeff(agl, "release", lim.agl_release, 31);
  add_coeff(agl, "alpha", lim.agl_alpha, 31);
  add_coeff(agl, "omega", lim.agl_omega, 31);
  cJSON *clip = cJSON_AddObjectToObject(amp, "clipper");
  add_coeff(clip, "thd_boost", lim.thd_boost, 23);
  add_coeff(clip, "fine_volume_l", lim.fine_vol[0], 30);
  add_coeff(clip, "fine_volume_r", lim.fine_vol[1], 30);
}

/* Each section as designed next to what the part's coefficient RAM holds, so
 * a chain can be checked end to end. A mismatch only means something while
 * the amplifier is playing, which is when the chain is written. */
static esp_err_t bq_readback_handler(httpd_req_t *req) {
  static const char *const states[] = {"deep sleep", "sleep", "hi-z", "play"};
  tas58xx_bq_readback_t *rb = malloc(sizeof(*rb));
  if (!rb) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }

  cJSON *json = cJSON_CreateObject();
  int total = 0;
  bool ok = true;
  cJSON *amps = cJSON_AddArrayToObject(json, "amps");
  for (int d = 0; d < eqb_devices() && ok; d++) {
    cJSON *amp = cJSON_CreateObject();
    cJSON_AddNumberToObject(amp, "index", d);
    cJSON *chans = cJSON_AddArrayToObject(amp, "channels");
    for (int c = 0; c < EQB_CHANNELS && ok; c++) {
      if (dac_tas58xx_bq_readback(d, c, rb) != ESP_OK) {
        ok = false;
        break;
      }
      if (c == 0) {
        cJSON_AddStringToObject(amp, "state", states[rb->ctrl2 & 0x03]);
        cJSON_AddBoolToObject(amp, "muted", (rb->ctrl2 & 0x08) != 0);
        cJSON_AddBoolToObject(amp, "eq_bypassed", rb->eq_bypassed);
        cJSON_AddNumberToObject(amp, "rate", rb->design_rate_hz);
        add_limits(amp, d);
      }
      cJSON *ch = cJSON_CreateObject();
      cJSON *mismatched = cJSON_AddArrayToObject(ch, "mismatched");
      cJSON *expected = cJSON_AddArrayToObject(ch, "expected");
      cJSON *actual = cJSON_AddArrayToObject(ch, "actual");
      for (int i = 0; i < EQB_SLOTS; i++) {
        add_block_hex(expected, rb->expected[i]);
        add_block_hex(actual, rb->actual[i]);
        if (memcmp(rb->expected[i], rb->actual[i], TAS58XX_BQ_COEFF_BYTES) !=
            0) {
          cJSON_AddItemToArray(mismatched, cJSON_CreateNumber(i));
          total++;
        }
      }
      cJSON_AddItemToArray(chans, ch);
    }
    cJSON_AddItemToArray(amps, amp);
  }
  free(rb);
  cJSON_AddBoolToObject(json, "success", ok);
  cJSON_AddNumberToObject(json, "mismatches", total);

  char *json_str = cJSON_PrintUnformatted(json);
  cJSON_Delete(json);
  if (!json_str) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  if (!ok) {
    httpd_resp_set_status(req, HTTPD_500);
  }
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  return ESP_OK;
}
#endif

#endif /* HAS_BQ_API */

static const char *sweep_channel_name(audio_sweep_channel_t ch) {
  switch (ch) {
  case AUDIO_SWEEP_CH_LEFT:
    return "left";
  case AUDIO_SWEEP_CH_RIGHT:
    return "right";
  default:
    return "both";
  }
}

static cJSON *sweep_status_to_json(const audio_sweep_status_t *st) {
  cJSON *json = cJSON_CreateObject();
  cJSON_AddBoolToObject(json, "success", true);
  cJSON_AddBoolToObject(json, "active", st->active);
  cJSON_AddNumberToObject(json, "rate_hz", st->rate_hz);
  cJSON_AddNumberToObject(json, "f_start", st->f_start_hz);
  cJSON_AddNumberToObject(json, "f_end", st->f_end_hz);
  cJSON_AddNumberToObject(json, "duration_s", st->duration_s);
  cJSON_AddNumberToObject(json, "level_dbfs", st->level_dbfs);
  cJSON_AddStringToObject(json, "channel", sweep_channel_name(st->channel));
  cJSON_AddNumberToObject(json, "amp", st->amp);
  cJSON_AddNumberToObject(json, "pre_silence_ms", st->pre_silence_ms);
  cJSON_AddNumberToObject(json, "post_silence_ms", st->post_silence_ms);
  cJSON_AddNumberToObject(json, "total_ms", st->total_ms);
  cJSON_AddNumberToObject(json, "elapsed_ms", st->elapsed_ms);
  return json;
}

static esp_err_t sweep_get_handler(httpd_req_t *req) {
  audio_sweep_status_t st;
  audio_sweep_get_status(&st);
  cJSON *json = sweep_status_to_json(&st);
  char *json_str = cJSON_PrintUnformatted(json);
  cJSON_Delete(json);
  if (!json_str) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  return ESP_OK;
}

static esp_err_t sweep_post_handler(httpd_req_t *req) {
  audio_sweep_config_t cfg;
  audio_sweep_default_config(&cfg);

  if (req->content_len > 0) {
    char *body = recv_body(req, 512);
    if (!body) {
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Body too large");
      return ESP_FAIL;
    }
    cJSON *json = cJSON_Parse(body);
    free(body);
    if (!json) {
      httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid JSON");
      return ESP_FAIL;
    }
    const cJSON *v = cJSON_GetObjectItem(json, "f_start");
    if (cJSON_IsNumber(v)) {
      cfg.f_start_hz = (float)v->valuedouble;
    }
    v = cJSON_GetObjectItem(json, "f_end");
    if (cJSON_IsNumber(v)) {
      cfg.f_end_hz = (float)v->valuedouble;
    }
    v = cJSON_GetObjectItem(json, "duration_s");
    if (cJSON_IsNumber(v)) {
      cfg.duration_s = (float)v->valuedouble;
    }
    v = cJSON_GetObjectItem(json, "level_dbfs");
    if (cJSON_IsNumber(v)) {
      cfg.level_dbfs = (float)v->valuedouble;
    }
    v = cJSON_GetObjectItem(json, "pre_silence_ms");
    if (cJSON_IsNumber(v) && v->valuedouble >= 0) {
      cfg.pre_silence_ms = (uint32_t)v->valuedouble;
    }
    v = cJSON_GetObjectItem(json, "post_silence_ms");
    if (cJSON_IsNumber(v) && v->valuedouble >= 0) {
      cfg.post_silence_ms = (uint32_t)v->valuedouble;
    }
    v = cJSON_GetObjectItem(json, "isolate_output");
    if (cJSON_IsBool(v)) {
      cfg.isolate_output = cJSON_IsTrue(v);
    }
    v = cJSON_GetObjectItem(json, "amp");
    if (cJSON_IsNumber(v)) {
      int a = (int)v->valuedouble;
      if (a >= -1 && a <= 1) {
        cfg.amp = (int8_t)a;
      }
    }
    v = cJSON_GetObjectItem(json, "channel");
    if (cJSON_IsString(v) && v->valuestring) {
      if (strcasecmp(v->valuestring, "left") == 0 ||
          strcasecmp(v->valuestring, "a") == 0) {
        cfg.channel = AUDIO_SWEEP_CH_LEFT;
      } else if (strcasecmp(v->valuestring, "right") == 0 ||
                 strcasecmp(v->valuestring, "b") == 0) {
        cfg.channel = AUDIO_SWEEP_CH_RIGHT;
      } else {
        cfg.channel = AUDIO_SWEEP_CH_BOTH;
      }
    }
    cJSON_Delete(json);
  }

  audio_sweep_status_t st;
  esp_err_t err = audio_sweep_start(&cfg, &st);
  if (err == ESP_ERR_INVALID_STATE) {
    httpd_resp_set_status(req, "409 Conflict");
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(
        req, "{\"success\":false,\"error\":\"Another audio source or sweep is "
             "already playing. Pause playback first.\"}");
    return ESP_OK;
  }
  if (err != ESP_OK) {
    httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, esp_err_to_name(err));
    return ESP_FAIL;
  }

  cJSON *json = sweep_status_to_json(&st);
  char *json_str = cJSON_PrintUnformatted(json);
  cJSON_Delete(json);
  if (!json_str) {
    httpd_resp_send_500(req);
    return ESP_FAIL;
  }
  httpd_resp_set_type(req, "application/json");
  httpd_resp_set_hdr(req, "Cache-Control", "no-store");
  httpd_resp_send(req, json_str, HTTPD_RESP_USE_STRLEN);
  free(json_str);
  return ESP_OK;
}

static esp_err_t sweep_stop_handler(httpd_req_t *req) {
  audio_sweep_stop();
  httpd_resp_set_type(req, "application/json");
  httpd_resp_sendstr(req, "{\"success\":true}");
  return ESP_OK;
}

esp_err_t web_server_start(uint16_t port) {
  if (s_server) {
    ESP_LOGW(TAG, "Web server already running");
    return ESP_OK;
  }

  httpd_config_t config = HTTPD_DEFAULT_CONFIG();
  config.server_port = port;
  config.max_open_sockets = 3; // Limit to save lwIP socket slots for AirPlay
#ifdef CONFIG_BT_A2DP_ENABLE
  if (settings_bt_enabled()) {
    config.max_open_sockets = 2;   // BT: tighter socket budget
    config.send_wait_timeout = 10; // BT/WiFi coexistence slows TCP drain
  }
#endif
  config.lru_purge_enable = true; // Reclaim stale sockets when all are in use
  // Slots are allocated up front and httpd_register_uri_handler failures are
  // unchecked, so an undercount silently drops whatever registers last, which
  // is log_stream's /ws/logs. Keep these in step with the handlers below.
  config.max_uri_handlers = 56; // 50 here + /ws/logs, plus 5 spare
#ifdef CONFIG_BT_A2DP_ENABLE
  config.max_uri_handlers += 2; // bluetooth mode get/post
#endif
#ifdef CONFIG_SENDSPIN_ENABLE
  config.max_uri_handlers += 5; // /sendspin + mode get/post + unpair + reset
  // The Sendspin server holds its WebSocket open for as long as the speaker
  // exists, so it permanently occupies a slot that the web UI would otherwise
  // reuse.  Without this, opening the config page evicts the audio session.
  config.max_open_sockets += 2;
#endif
#ifdef DAC_HAS_SUB_OFFSET
  config.max_uri_handlers += 2; // sub level get/post
#endif
#ifdef DAC_HAS_CH_TRIM
  config.max_uri_handlers += 2; // per-channel level get/post
#endif
#ifdef CONFIG_DAC_TAS58XX
  // primary + dual DAC wiring and digital gain, get/post each, and the
  // biquad readback
  config.max_uri_handlers += 7;
#endif
#ifdef HAS_BQ_API
  config.max_uri_handlers += 5; // biquad page + get/post/commit/revert
#endif
#ifdef CONFIG_HUSB238A
  config.max_uri_handlers += 2; // USB-PD supply get/post
#endif
#ifdef CONFIG_DAC_TAS57XX
  // tuning page, flow get/post, HF1/HF3/HF4 get/post/commit/revert
  config.max_uri_handlers += 15;
#endif
  config.max_resp_headers = 8;
#ifdef CONFIG_SENDSPIN_OPUS
  /* libopus keeps its CELT scratch on the stack: measured peak is 11.7 KB at
   * 48 kHz stereo, on top of what serving a request already needs. */
  config.stack_size = 16384;
#else
  config.stack_size = 8192;
#endif

  if (!s_boot_name[0]) {
    settings_get_device_name(s_boot_name, sizeof(s_boot_name));
  }

  esp_err_t err = httpd_start(&s_server, &config);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to start web server: %s", esp_err_to_name(err));
    return err;
  }

  // Register handlers (a restarted server registers them all again)
  s_api_handler_count = 0;
  for (size_t i = 0; i < sizeof(STATIC_FILES) / sizeof(STATIC_FILES[0]); i++) {
    httpd_uri_t file_uri = {.uri = STATIC_FILES[i].uri,
                            .method = HTTP_GET,
                            .handler = static_file_handler,
                            .user_ctx = (void *)&STATIC_FILES[i]};
    register_uri(&file_uri);
  }

  httpd_uri_t favicon_uri = {
      .uri = "/favicon.ico", .method = HTTP_GET, .handler = favicon_handler};
  register_uri(&favicon_uri);

  httpd_uri_t speedtest_ping_uri = {.uri = "/api/speedtest/ping",
                                    .method = HTTP_GET,
                                    .handler = speedtest_ping_handler};
  register_uri(&speedtest_ping_uri);

  httpd_uri_t speedtest_dl_uri = {.uri = "/api/speedtest/download",
                                  .method = HTTP_GET,
                                  .handler = speedtest_download_handler};
  register_uri(&speedtest_dl_uri);

  httpd_uri_t speedtest_ul_uri = {.uri = "/api/speedtest/upload",
                                  .method = HTTP_POST,
                                  .handler = speedtest_upload_handler};
  register_uri(&speedtest_ul_uri);

  httpd_uri_t wifi_scan_uri = {.uri = "/api/wifi/scan",
                               .method = HTTP_GET,
                               .handler = wifi_scan_handler};
  register_uri(&wifi_scan_uri);

  httpd_uri_t wifi_config_uri = {.uri = "/api/wifi/config",
                                 .method = HTTP_POST,
                                 .handler = wifi_config_handler};
  register_uri(&wifi_config_uri);

  httpd_uri_t device_name_uri = {.uri = "/api/device/name",
                                 .method = HTTP_POST,
                                 .handler = device_name_handler};
  register_uri(&device_name_uri);

  httpd_uri_t led_brightness_get_uri = {.uri = "/api/led/brightness",
                                        .method = HTTP_GET,
                                        .handler = led_brightness_get_handler};
  register_uri(&led_brightness_get_uri);

  httpd_uri_t led_brightness_post_uri = {.uri = "/api/led/brightness",
                                         .method = HTTP_POST,
                                         .handler =
                                             led_brightness_post_handler};
  register_uri(&led_brightness_post_uri);

  httpd_uri_t channel_mode_get_uri = {.uri = "/api/audio/channel",
                                      .method = HTTP_GET,
                                      .handler = channel_mode_get_handler};
  register_uri(&channel_mode_get_uri);

  httpd_uri_t channel_mode_post_uri = {.uri = "/api/audio/channel",
                                       .method = HTTP_POST,
                                       .handler = channel_mode_post_handler};
  register_uri(&channel_mode_post_uri);

  httpd_uri_t latency_get_uri = {.uri = "/api/audio/latency",
                                 .method = HTTP_GET,
                                 .handler = latency_get_handler};
  register_uri(&latency_get_uri);

  httpd_uri_t latency_post_uri = {.uri = "/api/audio/latency",
                                  .method = HTTP_POST,
                                  .handler = latency_post_handler};
  register_uri(&latency_post_uri);

  httpd_uri_t volume_get_uri = {.uri = "/api/audio/volume",
                                .method = HTTP_GET,
                                .handler = volume_get_handler};
  register_uri(&volume_get_uri);

  httpd_uri_t volume_post_uri = {.uri = "/api/audio/volume",
                                 .method = HTTP_POST,
                                 .handler = volume_post_handler};
  register_uri(&volume_post_uri);

#ifdef DAC_HAS_SUB_OFFSET
  if (board_dac_is(BOARD_DAC_TAS57XX)) {
    httpd_uri_t sub_offset_get_uri = {.uri = "/api/audio/sub",
                                      .method = HTTP_GET,
                                      .handler = sub_offset_get_handler};
    register_uri(&sub_offset_get_uri);

    httpd_uri_t sub_offset_post_uri = {.uri = "/api/audio/sub",
                                       .method = HTTP_POST,
                                       .handler = sub_offset_post_handler};
    register_uri(&sub_offset_post_uri);
  }
#endif

#ifdef DAC_HAS_CH_TRIM
  if (board_dac_is(BOARD_DAC_TAS57XX)) {
    httpd_uri_t ch_trim_get_uri = {.uri = "/api/audio/channels",
                                   .method = HTTP_GET,
                                   .handler = ch_trim_get_handler};
    register_uri(&ch_trim_get_uri);

    httpd_uri_t ch_trim_post_uri = {.uri = "/api/audio/channels",
                                    .method = HTTP_POST,
                                    .handler = ch_trim_post_handler};
    register_uri(&ch_trim_post_uri);
  }
#endif

#ifdef CONFIG_DAC_TAS58XX
  if (board_dac_is(BOARD_DAC_TAS58XX)) {
    httpd_uri_t pbtl_get_uri = {.uri = "/api/audio/pbtl",
                                .method = HTTP_GET,
                                .handler = pbtl_get_handler};
    register_uri(&pbtl_get_uri);

    httpd_uri_t pbtl_post_uri = {.uri = "/api/audio/pbtl",
                                 .method = HTTP_POST,
                                 .handler = pbtl_post_handler};
    register_uri(&pbtl_post_uri);

    httpd_uri_t dual_mode_get_uri = {.uri = "/api/audio/dual",
                                     .method = HTTP_GET,
                                     .handler = dual_mode_get_handler};
    register_uri(&dual_mode_get_uri);

    httpd_uri_t dual_mode_post_uri = {.uri = "/api/audio/dual",
                                      .method = HTTP_POST,
                                      .handler = dual_mode_post_handler};
    register_uri(&dual_mode_post_uri);

    httpd_uri_t digital_gain_get_uri = {.uri = "/api/audio/digital-gain",
                                        .method = HTTP_GET,
                                        .handler = digital_gain_get_handler};
    register_uri(&digital_gain_get_uri);

    httpd_uri_t digital_gain_post_uri = {.uri = "/api/audio/digital-gain",
                                         .method = HTTP_POST,
                                         .handler = digital_gain_post_handler};
    register_uri(&digital_gain_post_uri);
  }
#endif

#ifdef CONFIG_HUSB238A
  httpd_uri_t usb_pd_get_uri = {.uri = "/api/power/usb-pd",
                                .method = HTTP_GET,
                                .handler = usb_pd_get_handler};
  register_uri(&usb_pd_get_uri);

  httpd_uri_t usb_pd_post_uri = {.uri = "/api/power/usb-pd",
                                 .method = HTTP_POST,
                                 .handler = usb_pd_post_handler};
  register_uri(&usb_pd_post_uri);
#endif

  httpd_uri_t board_get_uri = {
      .uri = "/api/board", .method = HTTP_GET, .handler = board_get_handler};
  register_uri(&board_get_uri);

  httpd_uri_t board_post_uri = {
      .uri = "/api/board", .method = HTTP_POST, .handler = board_post_handler};
  register_uri(&board_post_uri);

  httpd_uri_t board_preset_uri = {.uri = "/api/board/preset",
                                  .method = HTTP_GET,
                                  .handler = board_preset_get_handler};
  register_uri(&board_preset_uri);

  httpd_uri_t board_reset_uri = {.uri = "/api/board/reset",
                                 .method = HTTP_POST,
                                 .handler = board_reset_handler};
  register_uri(&board_reset_uri);

  httpd_uri_t airplay_mode_get_uri = {.uri = "/api/airplay/mode",
                                      .method = HTTP_GET,
                                      .handler = airplay_mode_get_handler};
  register_uri(&airplay_mode_get_uri);

  httpd_uri_t airplay_mode_post_uri = {.uri = "/api/airplay/mode",
                                       .method = HTTP_POST,
                                       .handler = airplay_mode_post_handler};
  register_uri(&airplay_mode_post_uri);

  httpd_uri_t airplay_pair_get_uri = {.uri = "/api/airplay/pair",
                                      .method = HTTP_GET,
                                      .handler = airplay_pair_get_handler};
  register_uri(&airplay_pair_get_uri);

  httpd_uri_t airplay_pair_post_uri = {.uri = "/api/airplay/pair",
                                       .method = HTTP_POST,
                                       .handler = airplay_pair_post_handler};
  register_uri(&airplay_pair_post_uri);
  httpd_uri_t airplay_model_get_uri = {.uri = "/api/airplay/model",
                                       .method = HTTP_GET,
                                       .handler = airplay_model_get_handler};
  register_uri(&airplay_model_get_uri);

  httpd_uri_t airplay_model_post_uri = {.uri = "/api/airplay/model",
                                        .method = HTTP_POST,
                                        .handler = airplay_model_post_handler};
  register_uri(&airplay_model_post_uri);

  httpd_uri_t homekit_get_uri = {.uri = "/api/homekit",
                                 .method = HTTP_GET,
                                 .handler = homekit_get_handler};
  register_uri(&homekit_get_uri);

  httpd_uri_t homekit_reset_uri = {.uri = "/api/homekit/reset",
                                   .method = HTTP_POST,
                                   .handler = homekit_reset_handler};
  register_uri(&homekit_reset_uri);

  httpd_uri_t ota_uri = {.uri = "/api/ota/update",
                         .method = HTTP_POST,
                         .handler = ota_update_handler};
  register_uri(&ota_uri);

  httpd_uri_t metadata_uri = {.uri = "/api/metadata",
                              .method = HTTP_POST,
                              .handler = metadata_post_handler};
  register_uri(&metadata_uri);

  httpd_uri_t status_uri = {
      .uri = "/api/status", .method = HTTP_GET, .handler = status_handler};
  register_uri(&status_uri);

  httpd_uri_t system_info_uri = {.uri = "/api/system/info",
                                 .method = HTTP_GET,
                                 .handler = system_info_handler};
  register_uri(&system_info_uri);

  httpd_uri_t system_restart_uri = {.uri = "/api/system/restart",
                                    .method = HTTP_POST,
                                    .handler = system_restart_handler};
  register_uri(&system_restart_uri);

#ifdef CONFIG_BT_A2DP_ENABLE
  httpd_uri_t bt_mode_get_uri = {.uri = "/api/bluetooth/mode",
                                 .method = HTTP_GET,
                                 .handler = bt_mode_get_handler};
  register_uri(&bt_mode_get_uri);

  httpd_uri_t bt_mode_post_uri = {.uri = "/api/bluetooth/mode",
                                  .method = HTTP_POST,
                                  .handler = bt_mode_post_handler};
  register_uri(&bt_mode_post_uri);
#endif

  httpd_uri_t sweep_get_uri = {
      .uri = "/api/sweep", .method = HTTP_GET, .handler = sweep_get_handler};
  register_uri(&sweep_get_uri);

  httpd_uri_t sweep_post_uri = {
      .uri = "/api/sweep", .method = HTTP_POST, .handler = sweep_post_handler};
  register_uri(&sweep_post_uri);

  httpd_uri_t sweep_stop_uri = {.uri = "/api/sweep/stop",
                                .method = HTTP_POST,
                                .handler = sweep_stop_handler};
  register_uri(&sweep_stop_uri);

#ifdef CONFIG_SENDSPIN_ENABLE
  httpd_uri_t sendspin_mode_get_uri = {.uri = "/api/sendspin/mode",
                                       .method = HTTP_GET,
                                       .handler = sendspin_mode_get_handler};
  register_uri(&sendspin_mode_get_uri);

  httpd_uri_t sendspin_mode_post_uri = {.uri = "/api/sendspin/mode",
                                        .method = HTTP_POST,
                                        .handler = sendspin_mode_post_handler};
  register_uri(&sendspin_mode_post_uri);

  httpd_uri_t sendspin_unpair_uri = {.uri = "/api/sendspin/unpair",
                                     .method = HTTP_POST,
                                     .handler = sendspin_unpair_handler};
  register_uri(&sendspin_unpair_uri);

  httpd_uri_t sendspin_reset_identity_uri = {
      .uri = "/api/sendspin/reset-identity",
      .method = HTTP_POST,
      .handler = sendspin_reset_identity_handler};
  register_uri(&sendspin_reset_identity_uri);
#endif

  // File management API
  httpd_uri_t fs_upload_uri = {.uri = "/api/fs/upload",
                               .method = HTTP_POST,
                               .handler = fs_upload_handler};
  register_uri(&fs_upload_uri);

  httpd_uri_t fs_delete_uri = {.uri = "/api/fs/delete",
                               .method = HTTP_POST,
                               .handler = fs_delete_handler};
  register_uri(&fs_delete_uri);

  httpd_uri_t fs_list_uri = {
      .uri = "/api/fs/list", .method = HTTP_GET, .handler = fs_list_handler};
  register_uri(&fs_list_uri);

  httpd_uri_t fs_download_uri = {.uri = "/api/fs/download",
                                 .method = HTTP_GET,
                                 .handler = fs_download_handler};
  register_uri(&fs_download_uri);

  // Captive portal detection endpoints
  // Apple iOS/macOS
  httpd_uri_t apple_captive1 = {.uri = "/hotspot-detect.html",
                                .method = HTTP_GET,
                                .handler = captive_apple_handler};
  register_uri(&apple_captive1);

  httpd_uri_t apple_captive2 = {.uri = "/library/test/success.html",
                                .method = HTTP_GET,
                                .handler = captive_apple_handler};
  register_uri(&apple_captive2);

  // Android
  httpd_uri_t android_captive = {.uri = "/generate_204",
                                 .method = HTTP_GET,
                                 .handler = captive_android_handler};
  register_uri(&android_captive);

  // Windows
  httpd_uri_t windows_captive = {.uri = "/connecttest.txt",
                                 .method = HTTP_GET,
                                 .handler = captive_windows_handler};
  register_uri(&windows_captive);
  windows_captive.uri = "/redirect";
  register_uri(&windows_captive);

#ifdef HAS_BQ_API
  if (bq_available()) {
    httpd_uri_t bq_page_uri = {
        .uri = "/bq", .method = HTTP_GET, .handler = bq_page_handler};
    register_uri(&bq_page_uri);

    httpd_uri_t bq_get_uri = {
        .uri = "/api/bq", .method = HTTP_GET, .handler = bq_get_handler};
    register_uri(&bq_get_uri);

    httpd_uri_t bq_post_uri = {
        .uri = "/api/bq", .method = HTTP_POST, .handler = bq_post_handler};
    register_uri(&bq_post_uri);

    httpd_uri_t bq_commit_uri = {.uri = "/api/bq/commit",
                                 .method = HTTP_POST,
                                 .handler = bq_commit_handler};
    register_uri(&bq_commit_uri);

    httpd_uri_t bq_revert_uri = {.uri = "/api/bq/revert",
                                 .method = HTTP_POST,
                                 .handler = bq_revert_handler};
    register_uri(&bq_revert_uri);

#ifdef CONFIG_DAC_TAS58XX
    if (board_dac_is(BOARD_DAC_TAS58XX)) {
      httpd_uri_t bq_readback_uri = {.uri = "/api/bq/readback",
                                     .method = HTTP_GET,
                                     .handler = bq_readback_handler};
      register_uri(&bq_readback_uri);
    }
#endif
  }
#endif

#ifdef CONFIG_DAC_TAS57XX
  if (board_dac_is(BOARD_DAC_TAS57XX)) {
    httpd_uri_t hf_page_uri = {
        .uri = "/hf", .method = HTTP_GET, .handler = hf_page_handler};
    register_uri(&hf_page_uri);

    httpd_uri_t hf1_get_uri = {
        .uri = "/api/hf1", .method = HTTP_GET, .handler = hf1_get_handler};
    register_uri(&hf1_get_uri);

    httpd_uri_t hf1_post_uri = {
        .uri = "/api/hf1", .method = HTTP_POST, .handler = hf1_post_handler};
    register_uri(&hf1_post_uri);

    httpd_uri_t hf1_commit_uri = {.uri = "/api/hf1/commit",
                                  .method = HTTP_POST,
                                  .handler = hf1_commit_handler};
    register_uri(&hf1_commit_uri);

    httpd_uri_t hf1_revert_uri = {.uri = "/api/hf1/revert",
                                  .method = HTTP_POST,
                                  .handler = hf1_revert_handler};
    register_uri(&hf1_revert_uri);

    httpd_uri_t hf3_get_uri = {
        .uri = "/api/hf3", .method = HTTP_GET, .handler = hf3_get_handler};
    register_uri(&hf3_get_uri);

    httpd_uri_t hf3_post_uri = {
        .uri = "/api/hf3", .method = HTTP_POST, .handler = hf3_post_handler};
    register_uri(&hf3_post_uri);

    httpd_uri_t hf3_commit_uri = {.uri = "/api/hf3/commit",
                                  .method = HTTP_POST,
                                  .handler = hf3_commit_handler};
    register_uri(&hf3_commit_uri);

    httpd_uri_t hf3_revert_uri = {.uri = "/api/hf3/revert",
                                  .method = HTTP_POST,
                                  .handler = hf3_revert_handler};
    register_uri(&hf3_revert_uri);

    httpd_uri_t hf4_get_uri = {
        .uri = "/api/hf4", .method = HTTP_GET, .handler = hf4_get_handler};
    register_uri(&hf4_get_uri);

    httpd_uri_t hf4_post_uri = {
        .uri = "/api/hf4", .method = HTTP_POST, .handler = hf4_post_handler};
    register_uri(&hf4_post_uri);

    httpd_uri_t hf4_commit_uri = {.uri = "/api/hf4/commit",
                                  .method = HTTP_POST,
                                  .handler = hf4_commit_handler};
    register_uri(&hf4_commit_uri);

    httpd_uri_t hf4_revert_uri = {.uri = "/api/hf4/revert",
                                  .method = HTTP_POST,
                                  .handler = hf4_revert_handler};
    register_uri(&hf4_revert_uri);

    httpd_uri_t hf_flow_get_uri = {.uri = "/api/hf/flow",
                                   .method = HTTP_GET,
                                   .handler = hf_flow_get_handler};
    register_uri(&hf_flow_get_uri);

    httpd_uri_t hf_flow_post_uri = {.uri = "/api/hf/flow",
                                    .method = HTTP_POST,
                                    .handler = hf_flow_post_handler};
    register_uri(&hf_flow_post_uri);
  }
#endif

  log_stream_register(s_server);
#ifdef CONFIG_SENDSPIN_ENABLE
  // Returns ESP_ERR_INVALID_STATE when sendspin_init() was skipped, which is
  // the disabled case rather than a failure.
  sendspin_register(s_server);
#endif

  ESP_LOGI(TAG, "Web server started on port %d with captive portal support",
           port);
  return ESP_OK;
}

void web_server_stop(void) {
  if (s_server) {
    httpd_stop(s_server);
    s_server = NULL;
    ESP_LOGI(TAG, "Web server stopped");
  }
}
