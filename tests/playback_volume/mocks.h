// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdbool.h>

#include <stddef.h>

// One task here, so the lock only has to balance.
typedef int StaticSemaphore_t;
typedef StaticSemaphore_t *SemaphoreHandle_t;
#define portMAX_DELAY 0
SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t *storage);
void xSemaphoreTake(SemaphoreHandle_t lock, int wait);
void xSemaphoreGive(SemaphoreHandle_t lock);

typedef int esp_err_t;
#define ESP_OK 0

#define ESP_LOGI(tag, ...) ((void)(tag))

// rtsp_events.h, without the HAP headers it pulls in.
#define RTSP_EVENTS_CMD_PLAY_PAUSE 2
#define RTSP_EVENTS_CMD_NEXT       4
#define RTSP_EVENTS_CMD_PREVIOUS   5
bool rtsp_events_send_command(unsigned int command);
void rtsp_events_send_volume(double unit_volume);
void rtsp_events_cancel_volume(void);

// usb_hid_control.h
#define USB_HID_KEY_PLAY_PAUSE  0
#define USB_HID_KEY_VOLUME_UP   1
#define USB_HID_KEY_VOLUME_DOWN 2
#define USB_HID_KEY_NEXT        3
#define USB_HID_KEY_PREV        4
#define USB_HID_KEY_MUTE        5
void usb_hid_control_send(int key);
