// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdbool.h>

typedef int esp_err_t;
#define ESP_OK 0

#define ESP_LOGI(tag, ...) ((void)(tag))

// rtsp_events.h, without the HAP headers it pulls in.
#define RTSP_EVENTS_CMD_PLAY_PAUSE 2
#define RTSP_EVENTS_CMD_NEXT       4
#define RTSP_EVENTS_CMD_PREVIOUS   5
bool rtsp_events_send_command(unsigned int command);
bool rtsp_events_send_volume(double unit_volume);
