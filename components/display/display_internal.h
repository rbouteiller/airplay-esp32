// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "board_config.h"
#include "display.h"

/** u8g2 OLEDs on I2C or SPI (display.c). */
void display_oled_init(const board_config_t *board, void *bus);

/** The ST7789 TFT, with LVGL (display_st7789.c). */
void display_st7789_init(const board_config_t *board, void *bus);
