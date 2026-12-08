// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * Host tests for components/board_config/board_config.c: which board a boot
 * settles on, and what it leaves stored, against an in-memory NVS.
 */

#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "board_config.h"
#include "nvs.h"

/* ---- The generated preset table, with an image default we can reflash ---- */

static char s_image[BOARD_ID_MAX] = "gen";
const char *const board_preset_default_id_ = s_image;
const char *const board_preset_ids_[] = {"gen", "alpha", "beta"};
const char *const board_preset_jsons_[] = {
    "{\"id\":\"gen\",\"name\":\"Generic\",\"generic\":true,"
    "\"i2s\":{\"bck\":1,\"ws\":2,\"dout\":3}}",
    "{\"id\":\"alpha\",\"name\":\"Alpha\","
    "\"i2s\":{\"bck\":4,\"ws\":5,\"dout\":6}}",
    "{\"id\":\"beta\",\"name\":\"Beta\","
    "\"i2s\":{\"bck\":7,\"ws\":8,\"dout\":9}}",
};
const size_t board_preset_count_ = 3;

static void flash_image(const char *id) {
  snprintf(s_image, sizeof(s_image), "%s", id);
}

/* ---- NVS: one namespace, a handful of keys ---- */

#define HANDLE 0x5A5A
#define SLOTS  8

typedef struct {
  char key[16];
  bool is_str;
  char str[256];
  uint8_t u8;
} entry_t;

static entry_t s_nvs[SLOTS];
static int s_open;      /* handles currently open */
static bool s_fail_open; /* refuse to open for writing, as a full NVS can */

static entry_t *find(const char *key) {
  for (int i = 0; i < SLOTS; i++) {
    if (s_nvs[i].key[0] && strcmp(s_nvs[i].key, key) == 0) {
      return &s_nvs[i];
    }
  }
  return NULL;
}

static entry_t *slot(const char *key) {
  entry_t *e = find(key);
  for (int i = 0; e == NULL && i < SLOTS; i++) {
    if (!s_nvs[i].key[0]) {
      e = &s_nvs[i];
      snprintf(e->key, sizeof(e->key), "%s", key);
    }
  }
  assert(e != NULL);
  return e;
}

esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out) {
  assert(strcmp(ns, "board") == 0);
  if (s_fail_open && mode == NVS_READWRITE) {
    return ESP_ERR_NVS_NOT_ENOUGH_SPACE;
  }
  s_open++;
  *out = HANDLE;
  return ESP_OK;
}

void nvs_close(nvs_handle_t handle) {
  /* Closing a handle that never opened is what the save path got wrong. */
  assert(handle == HANDLE && s_open > 0);
  s_open--;
}

esp_err_t nvs_get_str(nvs_handle_t handle, const char *key, char *out,
                      size_t *len) {
  assert(handle == HANDLE && s_open > 0);
  entry_t *e = find(key);
  if (e == NULL || !e->is_str) {
    return ESP_ERR_NVS_NOT_FOUND;
  }
  size_t need = strlen(e->str) + 1;
  if (out != NULL) {
    assert(*len >= need);
    memcpy(out, e->str, need);
  }
  *len = need;
  return ESP_OK;
}

esp_err_t nvs_set_str(nvs_handle_t handle, const char *key, const char *value) {
  assert(handle == HANDLE && s_open > 0);
  entry_t *e = slot(key);
  e->is_str = true;
  snprintf(e->str, sizeof(e->str), "%s", value);
  return ESP_OK;
}

esp_err_t nvs_get_u8(nvs_handle_t handle, const char *key, uint8_t *out) {
  assert(handle == HANDLE && s_open > 0);
  entry_t *e = find(key);
  if (e == NULL || e->is_str) {
    return ESP_ERR_NVS_NOT_FOUND;
  }
  *out = e->u8;
  return ESP_OK;
}

esp_err_t nvs_set_u8(nvs_handle_t handle, const char *key, uint8_t value) {
  assert(handle == HANDLE && s_open > 0);
  entry_t *e = slot(key);
  e->is_str = false;
  e->u8 = value;
  return ESP_OK;
}

esp_err_t nvs_erase_key(nvs_handle_t handle, const char *key) {
  assert(handle == HANDLE && s_open > 0);
  entry_t *e = find(key);
  if (e == NULL) {
    return ESP_ERR_NVS_NOT_FOUND;
  }
  memset(e, 0, sizeof(*e));
  return ESP_OK;
}

esp_err_t nvs_erase_all(nvs_handle_t handle) {
  assert(handle == HANDLE && s_open > 0);
  memset(s_nvs, 0, sizeof(s_nvs));
  return ESP_OK;
}

esp_err_t nvs_commit(nvs_handle_t handle) {
  assert(handle == HANDLE && s_open > 0);
  return ESP_OK;
}

const char *esp_err_to_name(esp_err_t err) {
  return err == ESP_ERR_NVS_NOT_ENOUGH_SPACE ? "ESP_ERR_NVS_NOT_ENOUGH_SPACE"
                                             : "ESP_ERR";
}

/* ---- Helpers ---- */

static const char *stored_str(const char *key) {
  entry_t *e = find(key);
  return e && e->is_str ? e->str : NULL;
}

static int stored_u8(const char *key) {
  entry_t *e = find(key);
  return e && !e->is_str ? e->u8 : -1;
}

static void erase_flash(void) {
  memset(s_nvs, 0, sizeof(s_nvs));
}

static void boot(void) {
  board_config_init();
  assert(s_open == 0);
}

/* ---- Tests ---- */

static void test_first_boot(void) {
  erase_flash();
  flash_image("gen");
  boot();
  /* A generic image stores nothing, so a later board image can claim it. */
  assert(stored_str("preset") == NULL);
  assert(strcmp(board_config_preset_id(), "gen") == 0);

  flash_image("alpha");
  boot();
  assert(strcmp(stored_str("preset"), "alpha") == 0);
  assert(stored_u8("src") == 0);
  assert(board_config_get()->i2s.bck == 4);
  puts("Passed first boot: a board image stores its default, generic none");
}

static void test_image_switch_drops_changes(void) {
  /* Changes left with an image-sourced board, e.g. by an older release. */
  erase_flash();
  flash_image("alpha");
  boot();
  entry_t *custom = slot("custom");
  custom->is_str = true;
  snprintf(custom->str, sizeof(custom->str), "{\"i2s\":{\"bck\":20}}");
  boot();
  assert(board_config_get()->i2s.bck == 20 && board_config_is_customised());

  /* Another board's image replaces the image default and its changes, and
   * the changes must not come back on the boot after. */
  flash_image("beta");
  boot();
  assert(strcmp(board_config_preset_id(), "beta") == 0);
  assert(board_config_get()->i2s.bck == 7 && !board_config_is_customised());
  assert(stored_str("custom") == NULL);
  boot();
  assert(board_config_get()->i2s.bck == 7 && !board_config_is_customised());
  puts("Passed image switch: the old board's changes are erased with it");
}

static void test_user_choice_survives(void) {
  erase_flash();
  flash_image("alpha");
  boot();
  char err[96] = "";
  assert(board_config_save("beta", "{\"i2s\":{\"bck\":21}}", err, sizeof(err)));
  assert(s_open == 0 && board_config_restart_pending());
  assert(stored_u8("src") == 1);
  assert(strcmp(stored_str("custom"), "{\"i2s\":{\"bck\":21}}") == 0);

  flash_image("alpha"); /* a person's choice outranks any image default */
  boot();
  assert(strcmp(board_config_preset_id(), "beta") == 0);
  assert(board_config_get()->i2s.bck == 21 && board_config_is_customised());

  /* Saving the preset unchanged clears the stored changes. */
  assert(board_config_save("beta", "{}", err, sizeof(err)));
  assert(stored_str("custom") == NULL);
  puts("Passed user choice: kept across a reflash, changes cleared by {}");
}

static void test_save_with_nvs_unavailable(void) {
  erase_flash();
  flash_image("alpha");
  boot();
  s_fail_open = true;
  char err[96] = "";
  /* nvs_close() asserts it is only handed a handle that opened. */
  assert(!board_config_save("beta", NULL, err, sizeof(err)));
  s_fail_open = false;
  assert(s_open == 0);
  assert(strstr(err, "ESP_ERR_NVS_NOT_ENOUGH_SPACE") != NULL);
  assert(strcmp(stored_str("preset"), "alpha") == 0);
  puts("Passed save with NVS unavailable: an error, not a crash");
}

int main(void) {
  test_first_boot();
  test_image_switch_drops_changes();
  test_user_choice_survives();
  test_save_with_nvs_unavailable();
  puts("Board config store tests passed");
  return 0;
}
