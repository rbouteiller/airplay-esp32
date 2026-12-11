// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file board_config_json.c
 * @brief board_config_t <-> JSON, defaults and validation.
 *
 * One table describes every field: its JSON section and key, its type, where
 * it lives in the struct and its range. Parsing, serialising and diffing all
 * walk that table, so a field added there is handled everywhere at once.
 *
 * No ESP-IDF dependency: the host tests compile this file as it is.
 */

#include "board_config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"

/* Enum fields are stored as their C enum type, read and written as int. */
static_assert(sizeof(board_dac_type_t) == sizeof(int), "enum is not int");
static_assert(sizeof(board_support_t) == sizeof(int), "enum is not int");

#define PIN_MAX 127

/* ------------------------------------------------------------------ */
/* Names                                                               */
/* ------------------------------------------------------------------ */

/* Index = enum value. The first name is the canonical one. */
static const char *const k_support_names[] = {"none", "waveshare-s3-lcd154",
                                              NULL};
static const char *const k_output_names[] = {"i2s", "spdif", NULL};
static const char *const k_dac_names[] = {
    "none", "tas57xx", "tas58xx", "pcm51xx", "es8311", "es8388", NULL};
static const char *const k_delay_names[] = {
    "unknown", "pcm510x", "pcm510x-low-latency", "cs434x", "custom", NULL};
static const char *const k_eth_names[] = {"none", "w5500", NULL};
static const char *const k_display_names[] = {
    "none", "ssd1306", "sh1106", "ssd1309", "sh1107", "st7789", NULL};
static const char *const k_bus_names[] = {"i2c", "spi", NULL};

const char *board_dac_type_name(board_dac_type_t type) {
  if ((unsigned)type < (sizeof(k_dac_names) / sizeof(k_dac_names[0])) - 1) {
    return k_dac_names[type];
  }
  return "?";
}

const char *board_display_driver_name(board_display_driver_t driver) {
  if ((unsigned)driver <
      (sizeof(k_display_names) / sizeof(k_display_names[0])) - 1) {
    return k_display_names[driver];
  }
  return "?";
}

bool board_dac_has_dsp(board_dac_type_t type) {
  return type == BOARD_DAC_TAS57XX || type == BOARD_DAC_TAS58XX;
}

bool board_dac_needs_i2c(board_dac_type_t type) {
  return type != BOARD_DAC_NONE;
}

/* ------------------------------------------------------------------ */
/* The field table                                                     */
/* ------------------------------------------------------------------ */

typedef enum {
  F_STR,
  F_BOOL,
  F_PIN,
  F_PIN2, /* int[2]: a pin or an array of up to two */
  F_INT,  /* sized by .size: 1, 2 or 4 bytes, signed per .min < 0 */
  F_ENUM,
} field_type_t;

typedef struct {
  const char *section; /* NULL: top level */
  const char *key;
  field_type_t type;
  size_t offset;
  size_t size;
  long min, max;
  const char *const *names; /* F_ENUM */
} field_t;

#define OFF(m) offsetof(board_config_t, m)
#define SZ(m)  sizeof(((board_config_t *)0)->m)

#define STR(sec, key, m)  {sec, key, F_STR, OFF(m), SZ(m), 0, 0, NULL}
#define BOOL(sec, key, m) {sec, key, F_BOOL, OFF(m), SZ(m), 0, 1, NULL}
#define PIN(sec, key, m)  {sec, key, F_PIN, OFF(m), SZ(m), -1, PIN_MAX, NULL}
#define PIN2(sec, key, m) {sec, key, F_PIN2, OFF(m), SZ(m), -1, PIN_MAX, NULL}
#define INT(sec, key, m, lo, hi) {sec, key, F_INT, OFF(m), SZ(m), lo, hi, NULL}
#define ENUM(sec, key, m, nm)    {sec, key, F_ENUM, OFF(m), SZ(m), 0, 0, nm}

static const field_t k_fields[] = {
    STR(NULL, "id", id),
    STR(NULL, "name", name),
    STR(NULL, "chip", chip),
    BOOL(NULL, "generic", generic),
    ENUM(NULL, "support", support, k_support_names),
    ENUM(NULL, "output", output, k_output_names),

    PIN("i2s", "mclk", i2s.mclk),
    PIN("i2s", "bck", i2s.bck),
    PIN("i2s", "ws", i2s.ws),
    PIN("i2s", "dout", i2s.dout),
    PIN("i2s", "gnd", i2s.gnd),
    PIN("i2s", "vcc", i2s.vcc),
    INT("i2s", "bits", i2s.bits, 16, 32),

    PIN("spdif", "dout", spdif.dout),

    PIN("i2c", "sda", i2c.sda),
    PIN("i2c", "scl", i2c.scl),
    BOOL("i2c", "recover", i2c.recover),

    ENUM("dac", "type", dac.type, k_dac_names),
    PIN("dac", "enable", dac.enable),
    PIN2("dac", "pdn", dac.pdn),
    PIN("dac", "mute", dac.mute),
    BOOL("dac", "mute_active_high", dac.mute_active_high),
    PIN("dac", "fault", dac.fault),
    PIN("dac", "jack", dac.jack),
    INT("dac", "addr", dac.addr, 0, 0x7F),
    BOOL("dac", "pbtl", dac.pbtl),
    INT("dac", "gain_unknown_supply", dac.gain_unknown_supply, -16, 0),
    INT("dac", "max_volume", dac.max_volume, -100, 0),
    ENUM("dac", "delay", dac.delay, k_delay_names),
    INT("dac", "delay_q4", dac.delay_q4, 0, 1L << 20),

    PIN("spi", "clk", spi.clk),
    PIN("spi", "mosi", spi.mosi),
    PIN("spi", "miso", spi.miso),

    ENUM("ethernet", "type", eth.type, k_eth_names),
    PIN("ethernet", "cs", eth.cs),
    PIN("ethernet", "int", eth.irq),
    PIN("ethernet", "rst", eth.rst),

    ENUM("display", "driver", display.driver, k_display_names),
    ENUM("display", "bus", display.bus, k_bus_names),
    INT("display", "width", display.width, 0, 1024),
    INT("display", "height", display.height, 0, 1024),
    INT("display", "gap_x", display.gap_x, -512, 512),
    INT("display", "gap_y", display.gap_y, -512, 512),
    BOOL("display", "flip", display.flip),
    INT("display", "addr", display.addr, 0, 0x7F),
    PIN("display", "sda", display.sda),
    PIN("display", "scl", display.scl),
    PIN("display", "cs", display.cs),
    PIN("display", "dc", display.dc),
    PIN("display", "rst", display.rst),
    PIN("display", "bl", display.bl),

    PIN("led", "status", led.status),
    PIN("led", "error", led.error),
    PIN("led", "rgb", led.rgb),
    BOOL("led", "status_invert", led.status_invert),
    BOOL("led", "error_invert", led.error_invert),
    INT("led", "brightness", led.brightness, 0, 255),

    PIN("buttons", "play_pause", buttons.play_pause),
    PIN("buttons", "volume_up", buttons.volume_up),
    PIN("buttons", "volume_down", buttons.volume_down),
    PIN("buttons", "next", buttons.next),
    PIN("buttons", "prev", buttons.prev),
    PIN("buttons", "rotary_a", buttons.rotary_a),
    PIN("buttons", "rotary_b", buttons.rotary_b),
    BOOL("buttons", "double_click", buttons.double_click),

    PIN("touch", "int", touch.irq),
    PIN("touch", "rst", touch.rst),

    BOOL("usb_pd", "husb238a", usb_pd.husb238a),
    INT("usb_pd", "max_volts", usb_pd.max_volts, 5, 20),
};

#define FIELD_COUNT (sizeof(k_fields) / sizeof(k_fields[0]))

/* ------------------------------------------------------------------ */
/* Raw access                                                          */
/* ------------------------------------------------------------------ */

static void *field_ptr(const board_config_t *cfg, const field_t *f) {
  return (char *)cfg + f->offset;
}

static long get_int(const board_config_t *cfg, const field_t *f) {
  const void *p = field_ptr(cfg, f);
  if (f->type == F_ENUM || f->type == F_PIN) {
    return *(const int *)p;
  }
  if (f->type == F_BOOL) {
    return *(const bool *)p ? 1 : 0;
  }
  bool is_signed = f->min < 0;
  switch (f->size) {
  case 1:
    return is_signed ? *(const int8_t *)p : *(const uint8_t *)p;
  case 2:
    return is_signed ? *(const int16_t *)p : *(const uint16_t *)p;
  default:
    return is_signed ? (long)*(const int32_t *)p : (long)*(const uint32_t *)p;
  }
}

static void set_int(board_config_t *cfg, const field_t *f, long v) {
  void *p = field_ptr(cfg, f);
  if (f->type == F_ENUM || f->type == F_PIN) {
    *(int *)p = (int)v;
    return;
  }
  if (f->type == F_BOOL) {
    *(bool *)p = v != 0;
    return;
  }
  switch (f->size) {
  case 1:
    *(uint8_t *)p = (uint8_t)v;
    break;
  case 2:
    *(uint16_t *)p = (uint16_t)v;
    break;
  default:
    *(uint32_t *)p = (uint32_t)v;
    break;
  }
}

static bool field_equal(const board_config_t *a, const board_config_t *b,
                        const field_t *f) {
  if (f->type == F_STR) {
    return strncmp((const char *)field_ptr(a, f), (const char *)field_ptr(b, f),
                   f->size) == 0;
  }
  if (f->type == F_PIN2) {
    const int *pa = field_ptr(a, f);
    const int *pb = field_ptr(b, f);
    return pa[0] == pb[0] && pa[1] == pb[1];
  }
  return get_int(a, f) == get_int(b, f);
}

/* An error message into @p buf, if there is one. A macro over snprintf():
 * a va_list of our own trips the analyzer on Xtensa. */
#define say(buf, len, ...)                 \
  do {                                     \
    if ((buf) != NULL && (len) > 0) {      \
      snprintf((buf), (len), __VA_ARGS__); \
    }                                      \
  } while (0)

static void full_key(const field_t *f, char *buf, size_t len) {
  if (f->section) {
    snprintf(buf, len, "%s.%s", f->section, f->key);
  } else {
    snprintf(buf, len, "%s", f->key);
  }
}

/* ------------------------------------------------------------------ */
/* Defaults                                                            */
/* ------------------------------------------------------------------ */

void board_config_defaults(board_config_t *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  for (size_t i = 0; i < FIELD_COUNT; i++) {
    const field_t *f = &k_fields[i];
    if (f->type == F_PIN) {
      set_int(cfg, f, BOARD_PIN_NONE);
    } else if (f->type == F_PIN2) {
      int *p = field_ptr(cfg, f);
      p[0] = p[1] = BOARD_PIN_NONE;
    }
  }
  cfg->i2s.bits = 16;
  cfg->dac.gain_unknown_supply = -10;
  cfg->dac.max_volume = -5;
  cfg->dac.delay = BOARD_DAC_DELAY_PCM510X_NORMAL;
  cfg->display.addr = 0x3C;
  cfg->led.status_invert = true; /* LEDs are wired active-low by default */
  cfg->led.error_invert = true;
  cfg->led.brightness = 60;
  cfg->usb_pd.max_volts = 20;
}

/* ------------------------------------------------------------------ */
/* Parse                                                               */
/* ------------------------------------------------------------------ */

static bool parse_pin(const cJSON *v, int *out) {
  if (cJSON_IsNull(v)) {
    *out = BOARD_PIN_NONE;
    return true;
  }
  if (!cJSON_IsNumber(v)) {
    return false;
  }
  double d = v->valuedouble;
  if (d != (double)(int)d || d < -1 || d > PIN_MAX) {
    return false;
  }
  *out = (int)d;
  return true;
}

static bool apply_field(board_config_t *cfg, const field_t *f, const cJSON *v,
                        char *err, size_t err_len) {
  char name[48];
  full_key(f, name, sizeof(name));

  switch (f->type) {
  case F_STR: {
    if (!cJSON_IsString(v)) {
      say(err, err_len, "%s: expected a string", name);
      return false;
    }
    if (strlen(v->valuestring) >= f->size) {
      say(err, err_len, "%s: longer than %u characters", name,
          (unsigned)(f->size - 1));
      return false;
    }
    memcpy(field_ptr(cfg, f), v->valuestring, strlen(v->valuestring) + 1);
    return true;
  }
  case F_BOOL:
    if (!cJSON_IsBool(v)) {
      say(err, err_len, "%s: expected true or false", name);
      return false;
    }
    set_int(cfg, f, cJSON_IsTrue(v));
    return true;
  case F_PIN: {
    int pin;
    if (!parse_pin(v, &pin)) {
      say(err, err_len, "%s: expected a GPIO number or -1", name);
      return false;
    }
    set_int(cfg, f, pin);
    return true;
  }
  case F_PIN2: {
    int *p = field_ptr(cfg, f);
    if (cJSON_IsArray(v)) {
      int n = cJSON_GetArraySize(v);
      if (n > 2) {
        say(err, err_len, "%s: at most two pins", name);
        return false;
      }
      int pins[2] = {BOARD_PIN_NONE, BOARD_PIN_NONE};
      for (int i = 0; i < n; i++) {
        if (!parse_pin(cJSON_GetArrayItem(v, i), &pins[i])) {
          say(err, err_len, "%s: expected GPIO numbers", name);
          return false;
        }
      }
      p[0] = pins[0];
      p[1] = pins[1];
      return true;
    }
    int pin;
    if (!parse_pin(v, &pin)) {
      say(err, err_len, "%s: expected a GPIO number or a list of two", name);
      return false;
    }
    p[0] = pin;
    p[1] = BOARD_PIN_NONE;
    return true;
  }
  case F_INT: {
    if (!cJSON_IsNumber(v) || v->valuedouble != (double)(long)v->valuedouble) {
      say(err, err_len, "%s: expected a whole number", name);
      return false;
    }
    long n = (long)v->valuedouble;
    if (n < f->min || n > f->max) {
      say(err, err_len, "%s: %ld is outside %ld..%ld", name, n, f->min, f->max);
      return false;
    }
    set_int(cfg, f, n);
    return true;
  }
  case F_ENUM: {
    if (!cJSON_IsString(v)) {
      say(err, err_len, "%s: expected a name", name);
      return false;
    }
    for (int i = 0; f->names[i]; i++) {
      if (strcmp(f->names[i], v->valuestring) == 0) {
        set_int(cfg, f, i);
        return true;
      }
    }
    say(err, err_len, "%s: unknown value \"%s\"", name, v->valuestring);
    return false;
  }
  }
  return false;
}

static const field_t *find_field(const char *section, const char *key) {
  for (size_t i = 0; i < FIELD_COUNT; i++) {
    const field_t *f = &k_fields[i];
    bool same_section =
        (section == NULL && f->section == NULL) ||
        (section && f->section && strcmp(section, f->section) == 0);
    if (same_section && strcmp(key, f->key) == 0) {
      return f;
    }
  }
  return NULL;
}

static bool is_section(const char *name) {
  for (size_t i = 0; i < FIELD_COUNT; i++) {
    if (k_fields[i].section && strcmp(k_fields[i].section, name) == 0) {
      return true;
    }
  }
  return false;
}

static void note_unknown(char *unknown, size_t unknown_len, const char *section,
                         const char *key) {
  if (unknown == NULL || unknown_len == 0 || unknown[0] != '\0') {
    return;
  }
  if (section) {
    snprintf(unknown, unknown_len, "%s.%s", section, key);
  } else {
    snprintf(unknown, unknown_len, "%s", key);
  }
}

bool board_config_apply_json(board_config_t *cfg, const char *json,
                             char *unknown, size_t unknown_len, char *err,
                             size_t err_len) {
  if (unknown && unknown_len) {
    unknown[0] = '\0';
  }
  if (err && err_len) {
    err[0] = '\0';
  }
  if (json == NULL) {
    say(err, err_len, "no JSON");
    return false;
  }
  cJSON *root = cJSON_Parse(json);
  if (root == NULL) {
    say(err, err_len, "malformed JSON");
    return false;
  }
  if (!cJSON_IsObject(root)) {
    cJSON_Delete(root);
    say(err, err_len, "expected a JSON object");
    return false;
  }

  bool ok = true;
  const cJSON *item = NULL;
  cJSON_ArrayForEach(item, root) {
    const char *key = item->string;
    if (key[0] == '$' || key[0] == '_') {
      continue; /* "$schema", "_comment": for people, not the firmware */
    }
    if (cJSON_IsObject(item) && is_section(key)) {
      const cJSON *sub = NULL;
      cJSON_ArrayForEach(sub, item) {
        if (sub->string[0] == '_') {
          continue;
        }
        const field_t *f = find_field(key, sub->string);
        if (f == NULL) {
          note_unknown(unknown, unknown_len, key, sub->string);
          continue;
        }
        if (!apply_field(cfg, f, sub, err, err_len)) {
          ok = false;
          break;
        }
      }
    } else {
      const field_t *f = find_field(NULL, key);
      if (f == NULL) {
        note_unknown(unknown, unknown_len, NULL, key);
        continue;
      }
      if (!apply_field(cfg, f, item, err, err_len)) {
        ok = false;
      }
    }
    if (!ok) {
      break;
    }
  }
  cJSON_Delete(root);
  return ok;
}

/* ------------------------------------------------------------------ */
/* Serialise                                                           */
/* ------------------------------------------------------------------ */

static cJSON *field_value(const board_config_t *cfg, const field_t *f) {
  switch (f->type) {
  case F_STR:
    return cJSON_CreateString((const char *)field_ptr(cfg, f));
  case F_BOOL:
    return cJSON_CreateBool(get_int(cfg, f) != 0);
  case F_PIN:
  case F_INT:
    return cJSON_CreateNumber((double)get_int(cfg, f));
  case F_PIN2: {
    const int *p = field_ptr(cfg, f);
    cJSON *arr = cJSON_CreateArray();
    for (int i = 0; i < 2; i++) {
      if (p[i] != BOARD_PIN_NONE) {
        cJSON_AddItemToArray(arr, cJSON_CreateNumber(p[i]));
      }
    }
    return arr;
  }
  case F_ENUM: {
    long v = get_int(cfg, f);
    int n = 0;
    while (f->names[n]) {
      n++;
    }
    return cJSON_CreateString((v >= 0 && v < n) ? f->names[v] : "?");
  }
  }
  return cJSON_CreateNull();
}

/* Build the object; with @p base, only the fields that differ from it. */
static char *serialise(const board_config_t *cfg, const board_config_t *base,
                       bool pretty) {
  cJSON *root = cJSON_CreateObject();
  if (root == NULL) {
    return NULL;
  }
  for (size_t i = 0; i < FIELD_COUNT; i++) {
    const field_t *f = &k_fields[i];
    if (base && field_equal(cfg, base, f)) {
      continue;
    }
    cJSON *parent = root;
    if (f->section) {
      parent = cJSON_GetObjectItemCaseSensitive(root, f->section);
      if (parent == NULL) {
        parent = cJSON_AddObjectToObject(root, f->section);
      }
    }
    cJSON_AddItemToObject(parent, f->key, field_value(cfg, f));
  }
  char *out = pretty ? cJSON_Print(root) : cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  return out;
}

char *board_config_to_json(const board_config_t *cfg, bool pretty) {
  return serialise(cfg, NULL, pretty);
}

char *board_config_diff_json(const board_config_t *base,
                             const board_config_t *cfg) {
  return serialise(cfg, base, false);
}

/* ------------------------------------------------------------------ */
/* Validate                                                            */
/* ------------------------------------------------------------------ */

typedef struct {
  const char *name;
  int pin;
  bool output;
} use_t;

#define MAX_USES 48

typedef struct {
  use_t uses[MAX_USES];
  int count;
} uses_t;

static void use(uses_t *u, const char *name, int pin, bool output) {
  if (pin == BOARD_PIN_NONE || u->count >= MAX_USES) {
    return;
  }
  u->uses[u->count++] = (use_t){name, pin, output};
}

static bool want(bool cond, char *err, size_t err_len, const char *msg) {
  if (!cond) {
    say(err, err_len, "%s", msg);
  }
  return cond;
}

bool board_config_validate(const board_config_t *cfg, uint64_t usable,
                           uint64_t outputs, char *err, size_t err_len) {
  if (err && err_len) {
    err[0] = '\0';
  }

  /* What each feature needs. */
  if (cfg->output == BOARD_OUTPUT_SPDIF) {
    if (!want(cfg->spdif.dout >= 0, err, err_len,
              "S/PDIF output needs spdif.dout")) {
      return false;
    }
  } else if (!want(cfg->i2s.bck >= 0 && cfg->i2s.ws >= 0 && cfg->i2s.dout >= 0,
                   err, err_len,
                   "I2S output needs i2s.bck, i2s.ws and "
                   "i2s.dout")) {
    return false;
  }
  if (!want(cfg->i2s.bits == 16 || cfg->i2s.bits == 32, err, err_len,
            "i2s.bits must be 16 or 32")) {
    return false;
  }
  if (!want(cfg->i2s.bits == 16 || !board_dac_has_dsp(cfg->dac.type), err,
            err_len,
            "32-bit I2S words need a plain DAC; this DAC's "
            "driver sets up 16-bit frames")) {
    return false;
  }
  if (!want(cfg->i2s.bits == 16 || cfg->dac.type != BOARD_DAC_ES8311 ||
                cfg->i2s.mclk >= 0,
            err, err_len,
            "an ES8311 without i2s.mclk takes its clock from BCK, which "
            "it expects at 16-bit words")) {
    return false;
  }
  if (board_dac_needs_i2c(cfg->dac.type) &&
      !want(cfg->i2c.sda >= 0 && cfg->i2c.scl >= 0, err, err_len,
            "this DAC is set up over I2C: set i2c.sda and i2c.scl")) {
    return false;
  }
  if (!want((cfg->i2c.sda >= 0) == (cfg->i2c.scl >= 0), err, err_len,
            "i2c.sda and i2c.scl go together")) {
    return false;
  }
  if (!want(!cfg->dac.pbtl || cfg->dac.type == BOARD_DAC_TAS58XX ||
                cfg->dac.type == BOARD_DAC_TAS57XX,
            err, err_len, "dac.pbtl applies to a TAS57xx or TAS58xx only")) {
    return false;
  }
  if (cfg->eth.type == BOARD_ETH_W5500 &&
      !want(cfg->spi.clk >= 0 && cfg->spi.mosi >= 0 && cfg->spi.miso >= 0 &&
                cfg->eth.cs >= 0,
            err, err_len,
            "W5500 Ethernet needs spi.clk, spi.mosi, spi.miso and "
            "ethernet.cs")) {
    return false;
  }
  if (cfg->display.driver != BOARD_DISPLAY_NONE) {
    if (cfg->display.bus == BOARD_BUS_SPI) {
      if (!want(cfg->spi.clk >= 0 && cfg->spi.mosi >= 0 &&
                    cfg->display.cs >= 0 && cfg->display.dc >= 0,
                err, err_len,
                "an SPI display needs spi.clk, spi.mosi, display.cs and "
                "display.dc")) {
        return false;
      }
    } else {
      if (!want(cfg->display.driver != BOARD_DISPLAY_ST7789, err, err_len,
                "the ST7789 is an SPI display")) {
        return false;
      }
      bool own_bus = cfg->display.sda >= 0 && cfg->display.scl >= 0;
      bool dac_bus = cfg->i2c.sda >= 0 && cfg->i2c.scl >= 0;
      if (!want(own_bus || dac_bus, err, err_len,
                "an I2C display needs display.sda/scl or i2c.sda/scl")) {
        return false;
      }
    }
  }
  if (!want((cfg->buttons.rotary_a >= 0) == (cfg->buttons.rotary_b >= 0), err,
            err_len, "buttons.rotary_a and rotary_b go together")) {
    return false;
  }
  if (!want(cfg->dac.pdn[0] >= 0 || cfg->dac.pdn[1] < 0, err, err_len,
            "dac.pdn: give the first pin before the second")) {
    return false;
  }

  /* Every pin, once. A display on the DAC's I2C bus shares its pins. */
  uses_t u = {.count = 0};
  bool i2s_out = cfg->output == BOARD_OUTPUT_I2S;
  if (i2s_out) {
    use(&u, "i2s.mclk", cfg->i2s.mclk, true);
    use(&u, "i2s.bck", cfg->i2s.bck, true);
    use(&u, "i2s.ws", cfg->i2s.ws, true);
    use(&u, "i2s.dout", cfg->i2s.dout, true);
  } else {
    use(&u, "spdif.dout", cfg->spdif.dout, true);
  }
  use(&u, "i2s.gnd", cfg->i2s.gnd, true);
  use(&u, "i2s.vcc", cfg->i2s.vcc, true);
  use(&u, "i2c.sda", cfg->i2c.sda, true);
  use(&u, "i2c.scl", cfg->i2c.scl, true);
  use(&u, "dac.enable", cfg->dac.enable, true);
  use(&u, "dac.pdn", cfg->dac.pdn[0], true);
  use(&u, "dac.pdn[1]", cfg->dac.pdn[1], true);
  use(&u, "dac.mute", cfg->dac.mute, true);
  use(&u, "dac.fault", cfg->dac.fault, false);
  use(&u, "dac.jack", cfg->dac.jack, false);
  bool spi_bus = cfg->eth.type != BOARD_ETH_NONE ||
                 (cfg->display.driver != BOARD_DISPLAY_NONE &&
                  cfg->display.bus == BOARD_BUS_SPI);
  if (spi_bus) {
    use(&u, "spi.clk", cfg->spi.clk, true);
    use(&u, "spi.mosi", cfg->spi.mosi, true);
    use(&u, "spi.miso", cfg->spi.miso, false);
  }
  if (cfg->eth.type != BOARD_ETH_NONE) {
    use(&u, "ethernet.cs", cfg->eth.cs, true);
    use(&u, "ethernet.int", cfg->eth.irq, false);
    use(&u, "ethernet.rst", cfg->eth.rst, true);
  }
  if (cfg->display.driver != BOARD_DISPLAY_NONE) {
    if (cfg->display.bus == BOARD_BUS_SPI) {
      use(&u, "display.cs", cfg->display.cs, true);
      use(&u, "display.dc", cfg->display.dc, true);
      use(&u, "display.rst", cfg->display.rst, true);
    } else if (cfg->display.sda != cfg->i2c.sda ||
               cfg->display.scl != cfg->i2c.scl) {
      use(&u, "display.sda", cfg->display.sda, true);
      use(&u, "display.scl", cfg->display.scl, true);
    }
    use(&u, "display.bl", cfg->display.bl, true);
  }
  use(&u, "led.status", cfg->led.status, true);
  use(&u, "led.error", cfg->led.error, true);
  use(&u, "led.rgb", cfg->led.rgb, true);
  use(&u, "buttons.play_pause", cfg->buttons.play_pause, false);
  use(&u, "buttons.volume_up", cfg->buttons.volume_up, false);
  use(&u, "buttons.volume_down", cfg->buttons.volume_down, false);
  use(&u, "buttons.next", cfg->buttons.next, false);
  use(&u, "buttons.prev", cfg->buttons.prev, false);
  use(&u, "buttons.rotary_a", cfg->buttons.rotary_a, false);
  use(&u, "buttons.rotary_b", cfg->buttons.rotary_b, false);
  use(&u, "touch.int", cfg->touch.irq, false);
  use(&u, "touch.rst", cfg->touch.rst, true);

  for (int i = 0; i < u.count; i++) {
    const use_t *a = &u.uses[i];
    if (a->pin < 0 || a->pin > 63) {
      say(err, err_len, "%s: GPIO %d does not exist", a->name, a->pin);
      return false;
    }
    uint64_t bit = 1ULL << a->pin;
    if (!(usable & bit)) {
      say(err, err_len, "%s: GPIO %d is not available on this chip", a->name,
          a->pin);
      return false;
    }
    if (a->output && !(outputs & bit)) {
      say(err, err_len, "%s: GPIO %d is input-only", a->name, a->pin);
      return false;
    }
    for (int j = 0; j < i; j++) {
      if (u.uses[j].pin == a->pin) {
        say(err, err_len, "GPIO %d is both %s and %s", a->pin, u.uses[j].name,
            a->name);
        return false;
      }
    }
  }
  return true;
}
