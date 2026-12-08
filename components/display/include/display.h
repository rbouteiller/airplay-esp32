// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * Display module: track metadata, playback position and a progress bar, on
 * whichever display the board config names ("display"). Registers as a
 * playback event observer to receive metadata updates automatically.
 */

/**
 * Bring up the board config's display, if it has one and this image has its
 * driver (CONFIG_DISPLAY_OLED, CONFIG_DISPLAY_TFT).
 *
 * @param bus  The board's bus for the display (iot_board_get_handle()):
 *             - I2C: an i2c_master_bus_handle_t
 *             - SPI: (void*)(intptr_t)spi_host_device_t
 *             NULL leaves the display off.
 */
void display_init(void *bus);
