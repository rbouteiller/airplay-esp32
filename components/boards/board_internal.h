// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * @file board_internal.h
 * @brief The building blocks board_core.c brings a board up with.
 *
 * Every function takes its pins as arguments, from the board config: nothing
 * here knows which board it is on.
 */

#include "board_config.h"
#include "dac.h"
#include "driver/i2c_master.h"
#include "esp_err.h"
#include <stdbool.h>

/* ---- board_bus.c ---- */

/**
 * Clock out a slave holding SDA low (NXP UM10204 §3.1.16): up to nine SCL
 * pulses and a STOP, by hand, before the I2C driver owns the pins. A DAC with
 * no reset line stays powered through an MCU-only reset and can be left
 * mid-transaction.
 */
void board_i2c_recover(int sda, int scl);

/** A new I2C master bus on any free port, internal pull-ups on. */
esp_err_t board_i2c_bus_new(int sda, int scl, i2c_master_bus_handle_t *bus);

/** The shared SPI bus on BOARD_SPI_HOST. @p miso may be -1. */
esp_err_t board_spi_bus_init(int clk, int mosi, int miso);
esp_err_t board_spi_bus_free(void);

/**
 * UART0 owns its TX/RX pins through the GPIO matrix. Detach them if @p a or
 * @p b is one, so another peripheral can claim it; the serial console on that
 * pin ends there.
 */
void board_release_uart0_pins(int a, int b);

/* ---- board_gpio.c ---- */

/** Configure the static mute pin, released (not muted). */
esp_err_t board_mute_init(int pin, bool active_high);

/** Drive the static mute pin to mute (shutdown, panic). */
void board_mute_assert(void);

/**
 * Pulse the DAC power-down pins low then release them, so the chips answer on
 * I2C in a known state even after a soft reset left them powered.
 */
esp_err_t board_pdn_cycle(const int pdn[2]);

/**
 * Driver for a DAC with no control but an enable pin (MAX98357A SD_MODE, a
 * TPA3110's UNMUTE): the pin is high only while playing. Uses
 * dac_hw()->enable_gpio.
 */
extern const dac_ops_t board_enable_pin_dac_ops;

/* ---- board_monitor.c ---- */

/**
 * Watch the active-low fault and headphone-jack lines: a fault mutes the
 * speakers and lights the error LED until it clears; a headphone turns the
 * speakers off while it is in. @p tas58xx: the TAS58xx fault line also
 * drops when the I2S clocks stop, so ask the chip whether the fault is real.
 */
esp_err_t board_monitor_start(int fault_pin, int jack_pin, bool tas58xx);
void board_monitor_stop(void);

/* ---- support_*.c: code for one board only ---- */

#if CONFIG_IDF_TARGET_ESP32S3
void waveshare_s3_lcd154_early_init(void);
esp_err_t waveshare_s3_lcd154_late_init(const board_config_t *cfg,
                                        i2c_master_bus_handle_t bus);
void waveshare_s3_lcd154_lvgl_init(void);
void waveshare_s3_lcd154_power_off(void);
bool waveshare_s3_lcd154_battery_read(int *percent, bool *charging);
void waveshare_s3_lcd154_deinit(void);
#endif
