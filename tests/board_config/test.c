// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/*
 * Host tests for board_config_json.c: defaults, parsing, round trips, diffs,
 * validation, and every preset under config/boards/ against its chip.
 *
 * argv[1..]: preset files, each preceded by its chip name.
 */

#include "board_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int s_failures;

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "%s:%d: FAILED: %s\n", __FILE__, __LINE__, #cond);       \
      s_failures++;                                                            \
    }                                                                          \
  } while (0)

#define BIT(n) (1ULL << (n))

/* Valid and output-capable GPIOs (soc_caps.h), less the pins a module with
 * PSRAM keeps for flash and PSRAM. */
typedef struct {
  const char *chip;
  uint64_t usable, outputs;
} chip_t;

static chip_t chip_masks(const char *chip) {
  uint64_t valid = 0, out = 0, reserved = 0;
  if (strcmp(chip, "esp32") == 0) {
    valid = 0xFFFFFFFFFFULL & ~(BIT(24) | BIT(28) | BIT(29) | BIT(30) |
                                BIT(31));
    out = valid & ~(BIT(34) | BIT(35) | BIT(36) | BIT(37) | BIT(38) |
                    BIT(39));
    reserved = 0x0FC0ULL | BIT(16) | BIT(17); /* flash 6-11, PSRAM 16/17 */
  } else if (strcmp(chip, "esp32s2") == 0) {
    valid = 0x7FFFFFFFFFFFULL & ~(BIT(22) | BIT(23) | BIT(24) | BIT(25));
    out = valid & ~BIT(46);
    for (int i = 26; i <= 32; i++) {
      reserved |= BIT(i);
    }
  } else if (strcmp(chip, "esp32s3") == 0) {
    valid = 0x1FFFFFFFFFFFFULL & ~(BIT(22) | BIT(23) | BIT(24) | BIT(25));
    out = valid;
    for (int i = 26; i <= 37; i++) { /* flash, octal PSRAM */
      reserved |= BIT(i);
    }
  } else if (strcmp(chip, "esp32c5") == 0) {
    valid = out = (1ULL << 29) - 1;
  } else if (strcmp(chip, "esp32p4") == 0) {
    valid = out = 0x007FFFFFFFFFFFFFULL;
  } else if (strcmp(chip, "esp32s31") == 0) {
    valid = out = ((1ULL << 62) - 1) & ~(BIT(29) | BIT(41));
  } else {
    valid = out = UINT64_MAX;
  }
  return (chip_t){chip, valid & ~reserved, out & ~reserved};
}

static char *read_file(const char *path) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) {
    return NULL;
  }
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  char *buf = malloc((size_t)n + 1);
  if (buf && fread(buf, 1, (size_t)n, f) != (size_t)n) {
    free(buf);
    buf = NULL;
  }
  if (buf) {
    buf[n] = '\0';
  }
  fclose(f);
  return buf;
}

static bool apply(board_config_t *cfg, const char *json) {
  char err[128], unknown[48];
  bool ok = board_config_apply_json(cfg, json, unknown, sizeof(unknown), err,
                                    sizeof(err));
  if (!ok) {
    fprintf(stderr, "  apply: %s\n", err);
  }
  return ok;
}

static bool valid(const board_config_t *cfg, char *err, size_t len) {
  return board_config_validate(cfg, UINT64_MAX, UINT64_MAX, err, len);
}

static void test_defaults(void) {
  board_config_t c;
  board_config_defaults(&c);
  CHECK(c.i2s.bck == BOARD_PIN_NONE);
  CHECK(c.dac.pdn[0] == BOARD_PIN_NONE && c.dac.pdn[1] == BOARD_PIN_NONE);
  CHECK(c.dac.type == BOARD_DAC_NONE);
  CHECK(c.i2s.bits == 16);
  CHECK(c.display.addr == 0x3C);
  CHECK(c.dac.delay == BOARD_DAC_DELAY_PCM510X_NORMAL);
  CHECK(c.dac.max_volume == -5);
  /* An empty board has no I2S pins: not usable. */
  char err[128];
  CHECK(!valid(&c, err, sizeof(err)));
}

static void test_parse(void) {
  board_config_t c;
  board_config_defaults(&c);
  CHECK(apply(&c, "{\"id\":\"x\",\"name\":\"X\",\"chip\":\"esp32s3\","
                  "\"i2s\":{\"bck\":14,\"ws\":15,\"dout\":16},"
                  "\"dac\":{\"type\":\"tas58xx\",\"pdn\":[18,17],"
                  "\"pbtl\":true,\"gain_unknown_supply\":-16,"
                  "\"max_volume\":-12},"
                  "\"i2c\":{\"sda\":8,\"scl\":9},"
                  "\"display\":{\"driver\":\"sh1106\",\"bus\":\"spi\","
                  "\"cs\":47,\"dc\":38}}"));
  CHECK(strcmp(c.id, "x") == 0);
  CHECK(c.i2s.bck == 14 && c.i2s.ws == 15 && c.i2s.dout == 16);
  CHECK(c.i2s.mclk == BOARD_PIN_NONE);
  CHECK(c.dac.type == BOARD_DAC_TAS58XX);
  CHECK(c.dac.pdn[0] == 18 && c.dac.pdn[1] == 17);
  CHECK(c.dac.pbtl);
  CHECK(c.dac.gain_unknown_supply == -16);
  CHECK(c.dac.max_volume == -12);
  CHECK(c.display.driver == BOARD_DISPLAY_SH1106);
  CHECK(c.display.bus == BOARD_BUS_SPI);

  /* Overrides change only what they name; null unconnects a pin. */
  CHECK(apply(&c, "{\"i2s\":{\"bck\":4,\"ws\":null},\"dac\":{\"pdn\":5}}"));
  CHECK(c.i2s.bck == 4 && c.i2s.ws == BOARD_PIN_NONE && c.i2s.dout == 16);
  CHECK(c.dac.pdn[0] == 5 && c.dac.pdn[1] == BOARD_PIN_NONE);
  CHECK(c.dac.type == BOARD_DAC_TAS58XX);

  /* Unknown keys are reported, not errors; comments are skipped. */
  char err[128], unknown[48];
  CHECK(board_config_apply_json(&c,
                                "{\"_comment\":\"hi\",\"$schema\":\"x\","
                                "\"i2s\":{\"bclk\":3},\"wibble\":1}",
                                unknown, sizeof(unknown), err, sizeof(err)));
  CHECK(strcmp(unknown, "i2s.bclk") == 0);

  /* Wrong types, ranges and names are errors that name the field. */
  board_config_defaults(&c);
  CHECK(!board_config_apply_json(&c, "{\"i2s\":{\"bck\":\"14\"}}", NULL, 0,
                                 err, sizeof(err)));
  CHECK(strstr(err, "i2s.bck") != NULL);
  CHECK(!board_config_apply_json(&c, "{\"i2s\":{\"bck\":200}}", NULL, 0, err,
                                 sizeof(err)));
  CHECK(!board_config_apply_json(&c, "{\"i2s\":{\"bck\":1.5}}", NULL, 0, err,
                                 sizeof(err)));
  CHECK(!board_config_apply_json(&c, "{\"dac\":{\"type\":\"tas9999\"}}", NULL,
                                 0, err, sizeof(err)));
  CHECK(strstr(err, "tas9999") != NULL);
  CHECK(!board_config_apply_json(&c, "{\"dac\":{\"pdn\":[1,2,3]}}", NULL, 0,
                                 err, sizeof(err)));
  CHECK(!board_config_apply_json(&c, "{\"usb_pd\":{\"max_volts\":48}}", NULL,
                                 0, err, sizeof(err)));
  CHECK(!board_config_apply_json(&c, "[1,2]", NULL, 0, err, sizeof(err)));
  CHECK(!board_config_apply_json(&c, "{", NULL, 0, err, sizeof(err)));
  char longname[80];
  memset(longname, 'a', sizeof(longname));
  snprintf(longname, sizeof(longname), "{\"name\":\"%060d\"}", 0);
  CHECK(!board_config_apply_json(&c, longname, NULL, 0, err, sizeof(err)));
}

static bool same(const board_config_t *a, const board_config_t *b) {
  char *ja = board_config_to_json(a, false);
  char *jb = board_config_to_json(b, false);
  bool eq = ja && jb && strcmp(ja, jb) == 0;
  free(ja);
  free(jb);
  return eq;
}

static void test_round_trip_and_diff(void) {
  board_config_t a;
  board_config_defaults(&a);
  CHECK(apply(&a, "{\"id\":\"rt\",\"i2s\":{\"bck\":14,\"ws\":15,\"dout\":16},"
                  "\"dac\":{\"type\":\"pcm51xx\",\"enable\":13,\"addr\":77,"
                  "\"pdn\":[3,4]},\"display\":{\"gap_y\":-35},"
                  "\"buttons\":{\"double_click\":true}}"));
  char *json = board_config_to_json(&a, true);
  CHECK(json != NULL);
  board_config_t b;
  board_config_defaults(&b);
  CHECK(apply(&b, json));
  CHECK(same(&a, &b));
  free(json);

  /* The diff holds what changed and nothing else, and re-applies exactly. */
  board_config_t c = a;
  c.i2s.bck = 4;
  c.dac.pdn[1] = BOARD_PIN_NONE;
  c.display.flip = true;
  char *diff = board_config_diff_json(&a, &c);
  CHECK(diff != NULL);
  CHECK(strstr(diff, "\"bck\":4") != NULL);
  CHECK(strstr(diff, "\"pdn\":[3]") != NULL);
  CHECK(strstr(diff, "\"flip\":true") != NULL);
  CHECK(strstr(diff, "dout") == NULL);
  CHECK(strstr(diff, "\"id\"") == NULL);
  board_config_t d = a;
  CHECK(apply(&d, diff));
  CHECK(same(&c, &d));
  free(diff);

  diff = board_config_diff_json(&a, &a);
  CHECK(diff && strcmp(diff, "{}") == 0);
  free(diff);
}

static board_config_t base_board(void) {
  board_config_t c;
  board_config_defaults(&c);
  apply(&c, "{\"i2s\":{\"bck\":14,\"ws\":15,\"dout\":16}}");
  return c;
}

static void expect_invalid(const board_config_t *c, const char *needle) {
  char err[128];
  bool ok = valid(c, err, sizeof(err));
  CHECK(!ok);
  if (!ok && strstr(err, needle) == NULL) {
    fprintf(stderr, "  expected \"%s\" in \"%s\"\n", needle, err);
    s_failures++;
  }
}

static void test_validate(void) {
  char err[128];
  board_config_t c = base_board();
  CHECK(valid(&c, err, sizeof(err)));

  c.i2s.gnd = 14; /* the S3 devkit's GND pin on a board whose BCK is 14 */
  expect_invalid(&c, "GPIO 14 is both i2s.bck and i2s.gnd");

  c = base_board();
  c.dac.type = BOARD_DAC_TAS58XX;
  expect_invalid(&c, "I2C");
  c.i2c.sda = 8;
  c.i2c.scl = 9;
  CHECK(valid(&c, err, sizeof(err)));
  c.i2s.bits = 32;
  expect_invalid(&c, "32-bit");
  c.i2s.bits = 24;
  expect_invalid(&c, "16 or 32");

  c = base_board();
  c.dac.pbtl = true;
  expect_invalid(&c, "pbtl");
  /* Both TI amplifier families can be bridged in copper. */
  c.i2c.sda = 8;
  c.i2c.scl = 9;
  c.dac.type = BOARD_DAC_TAS57XX;
  CHECK(valid(&c, err, sizeof(err)));
  c.dac.type = BOARD_DAC_TAS58XX;
  CHECK(valid(&c, err, sizeof(err)));

  c = base_board();
  c.eth.type = BOARD_ETH_W5500;
  expect_invalid(&c, "W5500");
  c.spi.clk = 12;
  c.spi.mosi = 11;
  c.spi.miso = 13;
  c.eth.cs = 10;
  CHECK(valid(&c, err, sizeof(err)));
  /* An SPI display shares the Ethernet bus: no clash on clk/mosi. */
  c.display.driver = BOARD_DISPLAY_SH1106;
  c.display.bus = BOARD_BUS_SPI;
  c.display.cs = 47;
  c.display.dc = 38;
  CHECK(valid(&c, err, sizeof(err)));
  c.display.cs = 10;
  expect_invalid(&c, "GPIO 10");

  /* An I2C OLED may share the DAC's bus, pins and all. */
  c = base_board();
  c.dac.type = BOARD_DAC_TAS57XX;
  c.i2c.sda = 27;
  c.i2c.scl = 26;
  c.display.driver = BOARD_DISPLAY_SSD1306;
  c.display.sda = 27;
  c.display.scl = 26;
  CHECK(valid(&c, err, sizeof(err)));
  c.display.driver = BOARD_DISPLAY_ST7789;
  expect_invalid(&c, "SPI display");

  c = base_board();
  c.output = BOARD_OUTPUT_SPDIF;
  expect_invalid(&c, "spdif.dout");
  c.spdif.dout = 15;
  c.i2s.bck = 15; /* unused when the output is S/PDIF */
  CHECK(valid(&c, err, sizeof(err)));

  c = base_board();
  c.buttons.rotary_a = 4;
  expect_invalid(&c, "rotary");

  c = base_board();
  c.dac.pdn[1] = 5;
  expect_invalid(&c, "pdn");

  /* Per-chip pins: input-only, missing, reserved for flash/PSRAM. */
  chip_t esp32 = chip_masks("esp32");
  c = base_board();
  CHECK(!board_config_validate(&c, esp32.usable, esp32.outputs, err,
                               sizeof(err))); /* GPIO 16: WROVER PSRAM */
  c.i2s.bck = 26;
  c.i2s.ws = 25;
  c.i2s.dout = 22;
  CHECK(board_config_validate(&c, esp32.usable, esp32.outputs, err,
                              sizeof(err)));
  c.dac.enable = 35;
  CHECK(!board_config_validate(&c, esp32.usable, esp32.outputs, err,
                               sizeof(err)));
  CHECK(strstr(err, "input-only") != NULL);
  c.dac.enable = -1;
  c.dac.fault = 35; /* an input: fine */
  CHECK(board_config_validate(&c, esp32.usable, esp32.outputs, err,
                              sizeof(err)));
  c.led.status = 7; /* flash */
  CHECK(!board_config_validate(&c, esp32.usable, esp32.outputs, err,
                               sizeof(err)));
  CHECK(strstr(err, "not available") != NULL);
}

static void test_names(void) {
  CHECK(strcmp(board_dac_type_name(BOARD_DAC_PCM51XX), "pcm51xx") == 0);
  CHECK(strcmp(board_display_driver_name(BOARD_DISPLAY_ST7789), "st7789") ==
        0);
  CHECK(board_dac_has_dsp(BOARD_DAC_TAS58XX));
  CHECK(!board_dac_has_dsp(BOARD_DAC_PCM51XX));
  CHECK(board_dac_needs_i2c(BOARD_DAC_ES8311));
  CHECK(!board_dac_needs_i2c(BOARD_DAC_NONE));
}

static void test_preset(const char *chip, const char *path) {
  char *json = read_file(path);
  if (json == NULL) {
    fprintf(stderr, "%s: cannot read\n", path);
    s_failures++;
    return;
  }
  board_config_t c;
  board_config_defaults(&c);
  char err[128], unknown[48];
  if (!board_config_apply_json(&c, json, unknown, sizeof(unknown), err,
                               sizeof(err))) {
    fprintf(stderr, "%s: %s\n", path, err);
    s_failures++;
  } else if (unknown[0]) {
    fprintf(stderr, "%s: unknown key %s\n", path, unknown);
    s_failures++;
  } else {
    chip_t m = chip_masks(chip);
    if (!board_config_validate(&c, m.usable, m.outputs, err, sizeof(err))) {
      fprintf(stderr, "%s: %s\n", path, err);
      s_failures++;
    } else if (strcmp(c.chip, chip) != 0 || c.name[0] == '\0') {
      fprintf(stderr, "%s: needs \"chip\" and \"name\"\n", path);
      s_failures++;
    }
    /* Serialising and re-reading a preset changes nothing. */
    char *out = board_config_to_json(&c, false);
    board_config_t again;
    board_config_defaults(&again);
    if (!out || !apply(&again, out) || !same(&c, &again)) {
      fprintf(stderr, "%s: does not round-trip\n", path);
      s_failures++;
    }
    free(out);
  }
  free(json);
}

int main(int argc, char **argv) {
  test_defaults();
  test_parse();
  test_round_trip_and_diff();
  test_validate();
  test_names();
  int presets = 0;
  for (int i = 1; i + 1 < argc; i += 2) {
    test_preset(argv[i], argv[i + 1]);
    presets++;
  }
  if (s_failures) {
    fprintf(stderr, "%d failure(s)\n", s_failures);
    return 1;
  }
  printf("board_config: all tests passed (%d presets)\n", presets);
  return 0;
}
