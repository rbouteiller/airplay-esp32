// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

typedef enum {
  DAC_POWER_ON = 0,
  DAC_POWER_STANDBY,
  DAC_POWER_OFF,
} dac_power_mode_t;

/**
 * DAC driver operations — each DAC driver provides one of these.
 * NULL function pointers are treated as no-ops.
 */
typedef struct {
  esp_err_t (*init)(void *i2c_bus);
  esp_err_t (*deinit)(void);
  void (*set_volume)(float volume_db);
  void (*set_power_mode)(dac_power_mode_t mode);
  void (*on_i2s_stopping)(void);
  void (*on_i2s_started)(uint32_t sample_rate_hz);
  void (*enable_speaker)(bool enable);
  void (*enable_line_out)(bool enable);
  /**
   * The DAC's own output delay at @p sample_rate_hz: its interpolation
   * filter's group delay, plus any resampling or DSP ahead of it, from the
   * I2S input to the analog output, in 1/16 sample periods (Q4).  Return
   * DAC_OUTPUT_DELAY_UNKNOWN when the configured mode has no published
   * figure.  NULL is the same as unknown, and lets the plain-DAC preset
   * (dac_hw_t.plain_delay) stand in.  Called from the playback task on
   * every block, so it must read cached state only: no bus traffic, no
   * locks, no logging.
   */
  uint32_t (*output_delay_q4)(uint32_t sample_rate_hz);
} dac_ops_t;

/** output_delay_q4(): no figure for this DAC in its current mode. */
#define DAC_OUTPUT_DELAY_UNKNOWN UINT32_MAX

/** Datasheet group delay of a plain I2S DAC, which has no driver. */
typedef enum {
  DAC_PLAIN_DELAY_UNKNOWN = 0,
  DAC_PLAIN_DELAY_PCM510X_NORMAL,      /**< TI PCM510xA, FLT low: 22 tS */
  DAC_PLAIN_DELAY_PCM510X_LOW_LATENCY, /**< FLT high: 3.5 tS */
  DAC_PLAIN_DELAY_CS434X,              /**< Cirrus CS4344/5/8: 10/Fs */
  DAC_PLAIN_DELAY_CUSTOM,              /**< plain_delay_q4 */
} dac_plain_delay_t;

/**
 * How the DAC is wired, for a driver that needs to know: the board fills it
 * in before dac_init(). Pins are -1 when not connected.
 */
typedef struct {
  int enable_gpio; /**< amp enable/unmute, high only while playing */
  int fault_gpio;  /**< active-low fault line; -1: the driver polls */
  int mclk_gpio;   /**< I2S MCLK, or -1: the DAC derives it from BCK */
  int bck_gpio;
  int ws_gpio;
  uint8_t i2c_addr;              /**< 7-bit; 0 for the driver's default */
  bool force_pbtl;               /**< bridged in copper: never stereo */
  int8_t gain_unknown_supply_db; /**< analog gain until the supply is known */
  int8_t max_volume_db;          /**< TAS57xx: DAC level of AirPlay 0 dB */
  dac_plain_delay_t plain_delay; /**< for a DAC with no driver figure */
  uint32_t plain_delay_q4;       /**< DAC_PLAIN_DELAY_CUSTOM */
} dac_hw_t;

#define DAC_HW_DEFAULT                            \
  {.enable_gpio = -1,                             \
   .fault_gpio = -1,                              \
   .mclk_gpio = -1,                               \
   .bck_gpio = -1,                                \
   .ws_gpio = -1,                                 \
   .i2c_addr = 0,                                 \
   .force_pbtl = false,                           \
   .gain_unknown_supply_db = -10,                 \
   .max_volume_db = -5,                           \
   .plain_delay = DAC_PLAIN_DELAY_PCM510X_NORMAL, \
   .plain_delay_q4 = 0}

/** Record how the DAC is wired. Call before dac_init(); copied. */
void dac_set_hw(const dac_hw_t *hw);

/** How the DAC is wired (DAC_HW_DEFAULT until dac_set_hw()). Never NULL. */
const dac_hw_t *dac_hw(void);

/**
 * True if the registered driver sets the volume in hardware, so the output
 * path must not attenuate the samples as well.
 */
bool dac_controls_volume(void);

/** Where dac_get_output_delay_q4() took its figure from. */
typedef enum {
  DAC_DELAY_FROM_DRIVER = 0, /**< the registered driver reported it */
  DAC_DELAY_FROM_PRESET,     /**< the board's plain I2S DAC preset */
  DAC_DELAY_UNKNOWN,         /**< neither: taken as 0 */
} dac_delay_source_t;

/**
 * Register a DAC driver. Must be called before dac_init().
 */
void dac_register(const dac_ops_t *ops);

/**
 * Initialize the registered DAC driver.
 *
 * @param i2c_bus  I2C master bus handle (may be NULL if the driver
 *                 does not use an externally-provided bus)
 */
esp_err_t dac_init(void *i2c_bus);

/**
 * Deinitialize the DAC
 */
esp_err_t dac_deinit(void);

/**
 * Set the DAC output volume (AirPlay dB scale: -30 to 0)
 */
void dac_set_volume(float volume_db);

/**
 * Set the DAC/amplifier power mode
 */
void dac_set_power_mode(dac_power_mode_t mode);

/**
 * Notify the DAC driver that the I2S clocks are about to stop for a retune,
 * so it can quiet its outputs first. dac_on_i2s_started() follows once they
 * run again.
 */
void dac_on_i2s_stopping(void);

/**
 * Notify the DAC driver that the I2S master clock and bit clocks are active,
 * and at what rate they are running.
 */
void dac_on_i2s_started(uint32_t sample_rate_hz);

/**
 * The output delay of the DAC, in 1/16 sample periods at @p sample_rate_hz:
 * the registered driver's figure, else the board's plain I2S DAC preset
 * (a board with no driver, or one whose driver has no figure), else 0.
 * @p source, if not NULL, says which.  Cheap enough for the playback task.
 */
uint32_t dac_get_output_delay_q4(uint32_t sample_rate_hz,
                                 dac_delay_source_t *source);

/** A short name for the plain I2S DAC preset, for logs. */
const char *dac_output_delay_preset_name(void);

/** "driver", "preset" or "unknown". */
const char *dac_delay_source_name(dac_delay_source_t source);

/**
 * Enable or disable the speaker output
 */
void dac_enable_speaker(bool enable);

/**
 * Enable or disable the line output
 */
void dac_enable_line_out(bool enable);
