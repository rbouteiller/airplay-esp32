// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * @file board_config.h
 * @brief How the board is wired, chosen at run time.
 *
 * One firmware image per chip serves every board built on it. What differs
 * between boards (pins, which DAC, display, Ethernet, buttons, LEDs) is a
 * board_config_t, described by a JSON preset under config/boards/. Every
 * preset for the chip is compiled into the image; NVS records which one this
 * board uses, plus any fields the user changed on top of it.
 *
 * Kconfig still decides what is compiled in (a capability). The board
 * config decides whether and how it is wired.
 *
 * The parse/serialise half (board_config_json.c) has no ESP-IDF
 * dependency, so the host tests run it against every preset.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** A pin that is not connected. Every pin field defaults to this. */
#define BOARD_PIN_NONE (-1)

#define BOARD_ID_MAX   40
#define BOARD_NAME_MAX 48
#define BOARD_CHIP_MAX 12

typedef enum {
  BOARD_OUTPUT_I2S = 0,
  BOARD_OUTPUT_SPDIF,
} board_output_t;

typedef enum {
  BOARD_DAC_NONE = 0, /**< plain I2S DAC or amp; optional enable pin */
  BOARD_DAC_TAS57XX,
  BOARD_DAC_TAS58XX,
  BOARD_DAC_PCM51XX,
  BOARD_DAC_ES8311,
  BOARD_DAC_ES8388,
} board_dac_type_t;

/** Datasheet group delay of a DAC with no driver to report one. */
typedef enum {
  BOARD_DAC_DELAY_UNKNOWN = 0,
  BOARD_DAC_DELAY_PCM510X_NORMAL,
  BOARD_DAC_DELAY_PCM510X_LOW_LATENCY,
  BOARD_DAC_DELAY_CS434X,
  BOARD_DAC_DELAY_CUSTOM,
} board_dac_delay_t;

typedef enum {
  BOARD_ETH_NONE = 0,
  BOARD_ETH_W5500,
} board_eth_t;

typedef enum {
  BOARD_DISPLAY_NONE = 0,
  BOARD_DISPLAY_SSD1306,
  BOARD_DISPLAY_SH1106,
  BOARD_DISPLAY_SSD1309,
  BOARD_DISPLAY_SH1107,
  BOARD_DISPLAY_ST7789,
} board_display_driver_t;

typedef enum {
  BOARD_BUS_I2C = 0,
  BOARD_BUS_SPI,
} board_bus_t;

/** Board-specific code beyond what the common board core does. */
typedef enum {
  BOARD_SUPPORT_NONE = 0,
  BOARD_SUPPORT_WAVESHARE_S3_LCD154, /**< touch, battery, power latch */
} board_support_t;

typedef struct {
  char id[BOARD_ID_MAX];     /**< preset id: the file name, no extension */
  char name[BOARD_NAME_MAX]; /**< what the web UI and the log call it */
  char chip[BOARD_CHIP_MAX]; /**< "esp32s3"; empty for any chip */
  bool generic;              /**< a chip's bare default, not a real board */
  board_support_t support;

  board_output_t output;

  struct {
    int mclk, bck, ws, dout;
    int gnd, vcc; /**< DAC powered from GPIOs (20 mA at most) */
    uint8_t bits; /**< I2S word: 16 or 32 (plain DACs only) */
  } i2s;

  struct {
    int dout;
  } spdif;

  /** The DAC's I2C bus, also shared by a display or touch controller. */
  struct {
    int sda, scl;
    bool recover; /**< clock out a slave holding SDA low at boot */
  } i2c;

  struct {
    board_dac_type_t type;
    int enable; /**< active-high amp enable, high only while playing */
    int pdn[2]; /**< active-low power-down, pulsed once at boot */
    int mute;   /**< static mute pin, released at boot */
    bool mute_active_high;
    int fault;    /**< active-low fault line */
    int jack;     /**< active-low headphone detect: speakers off */
    uint8_t addr; /**< 7-bit I2C address; 0 for the driver's default */
    bool pbtl;    /**< amp bridged in copper (TAS58xx): never stereo */
    int8_t gain_unknown_supply; /**< TAS58xx analog gain (dB), supply unknown */
    int8_t max_volume;          /**< TAS57xx dB at AirPlay full volume */
    board_dac_delay_t delay;    /**< plain DACs: datasheet group delay */
    uint32_t delay_q4;          /**< BOARD_DAC_DELAY_CUSTOM, 1/16 samples */
  } dac;

  /** The SPI bus shared by Ethernet and an SPI display (SPI2). */
  struct {
    int clk, mosi, miso;
  } spi;

  struct {
    board_eth_t type;
    int cs, irq, rst;
  } eth;

  struct {
    board_display_driver_t driver;
    board_bus_t bus;
    uint16_t width, height;
    int16_t gap_x, gap_y;
    bool flip;
    uint8_t addr; /**< I2C OLED address */
    int sda, scl; /**< I2C OLED on its own bus; NONE shares the DAC's */
    int cs, dc, rst, bl;
  } display;

  struct {
    int status, error, rgb;
    bool status_invert, error_invert;
    uint8_t brightness; /**< LED duty, 0-255 */
  } led;

  struct board_buttons {
    int play_pause, volume_up, volume_down, next, prev;
    int rotary_a, rotary_b; /**< a quadrature encoder: volume */
    bool double_click; /**< play/pause: a double click cycles channel mode */
  } buttons;

  struct {
    int irq, rst;
  } touch;

  struct {
    bool husb238a;
    uint8_t max_volts;
  } usb_pd;
} board_config_t;

/* ------------------------------------------------------------------ */
/* JSON (no ESP-IDF dependency)                                        */
/* ------------------------------------------------------------------ */

/** Every pin unconnected, every feature off: an empty board. */
void board_config_defaults(board_config_t *cfg);

/**
 * Apply a JSON document on top of @p cfg. Only the keys present change, so
 * a preset followed by a user's overrides gives the effective config.
 *
 * @param unknown  if not NULL, receives the first key it did not recognise
 *                 (as "section.key"), or an empty string. Unknown keys are
 *                 skipped, not errors, so a page newer than the firmware
 *                 still saves what this firmware understands.
 * @return false on malformed JSON or a value of the wrong type or range;
 *         @p err then holds the reason. @p cfg may be partly updated.
 */
bool board_config_apply_json(board_config_t *cfg, const char *json,
                             char *unknown, size_t unknown_len, char *err,
                             size_t err_len);

/**
 * Check a config for wiring a chip cannot do: a pin used twice, a pin the
 * chip does not have or keeps for flash/PSRAM, an input-only pin driven as an
 * output, a DAC needing I2C without SDA/SCL, and so on.
 *
 * @param usable   bit n set if GPIO n may be used at all
 * @param outputs  bit n set if GPIO n can drive an output
 *                 (UINT64_MAX for both skips the per-pin tests)
 * @return true if it is usable; otherwise @p err says why.
 */
bool board_config_validate(const board_config_t *cfg, uint64_t usable,
                           uint64_t outputs, char *err, size_t err_len);

/**
 * Serialise the full config. The result is malloc'd; free() it.
 * @param pretty  indent for people; compact for NVS.
 */
char *board_config_to_json(const board_config_t *cfg, bool pretty);

/**
 * Serialise only the fields where @p cfg differs from @p base: what the user
 * changed on top of a preset, and all NVS needs to keep. malloc'd; free() it.
 * Returns "{}" when they match.
 */
char *board_config_diff_json(const board_config_t *base,
                             const board_config_t *cfg);

const char *board_dac_type_name(board_dac_type_t type);
const char *board_display_driver_name(board_display_driver_t driver);

/** True for a DAC with its own DSP (no software EQ, hardware volume). */
bool board_dac_has_dsp(board_dac_type_t type);

/** True if the DAC is set up over I2C (needs i2c.sda/scl). */
bool board_dac_needs_i2c(board_dac_type_t type);

/* ------------------------------------------------------------------ */
/* Presets and the stored choice (firmware only)                       */
/* ------------------------------------------------------------------ */

/** Number of presets compiled in for this chip. */
size_t board_preset_count(void);

/** The id and JSON of preset @p index, or NULL past the end. */
const char *board_preset_id(size_t index);
const char *board_preset_json(size_t index);

/** The JSON of preset @p id, or NULL if this image has no such preset. */
const char *board_preset_find(const char *id);

/** The preset this image was built to default to. */
const char *board_preset_default_id(void);

/**
 * Load the board config: the preset NVS names (or this image's default),
 * then the user's overrides. Call once, after nvs_flash_init() and before
 * any hardware is touched. Never fails: an unusable stored config falls
 * back to the image's default, and that to an empty board.
 */
void board_config_init(void);

/** The config the board is running with. Valid after board_config_init(). */
const board_config_t *board_config_get(void);

/** The preset id the running config is built on. */
const char *board_config_preset_id(void);

/** True if the running config carries user overrides on top of the preset. */
bool board_config_is_customised(void);

/** Where the running config came from, for the log and the web UI. */
const char *board_config_source(void);

/**
 * Store a new choice, for the next boot: preset @p id plus @p overrides_json
 * (NULL or "{}" for none). Validated first; nothing is stored on failure and
 * @p err says why. The running config does not change until a restart.
 */
bool board_config_save(const char *id, const char *overrides_json, char *err,
                       size_t err_len);

/**
 * What board_config_save() would store, without storing it: preset @p id in
 * @p base, with @p overrides_json (may be NULL) on top in @p out, validated
 * against this chip. For the web page's check before it saves.
 */
bool board_config_build(const char *id, const char *overrides_json,
                        board_config_t *base, board_config_t *out, char *err,
                        size_t err_len);

/** board_config_validate() against this chip's usable pins. */
bool board_config_check(const board_config_t *cfg, char *err, size_t err_len);

/** Forget the stored choice: the next boot uses this image's default. */
bool board_config_reset(void);

/** True once a saved (or reset) choice differs from the running one. */
bool board_config_restart_pending(void);

#ifdef __cplusplus
}
#endif
