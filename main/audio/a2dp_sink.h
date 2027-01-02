// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "esp_err.h"
#include <stdbool.h>

/**
 * Bluetooth A2DP Sink - receive audio from phones/tablets via Bluetooth.
 *
 * Supports SBC codec (built-in Bluedroid decoder).
 * Only available on ESP32 (original) which supports Classic Bluetooth.
 *
 * When a Bluetooth device connects, AirPlay services are disabled.
 * When it disconnects, AirPlay services are re-enabled.
 */

/**
 * Callback invoked when A2DP connection state changes.
 * @param connected true on connect, false on disconnect
 */
typedef void (*bt_a2dp_state_cb_t)(bool connected);

/**
 * Initialize and start the Bluetooth A2DP Sink.
 *
 * Sets up BT controller, Bluedroid, GAP (discoverable/connectable),
 * A2DP sink profile with SBC decoder, and AVRCP controller + target.
 *
 * @param device_name Bluetooth device name visible to phones
 * @param state_cb    Callback for connection state changes (may be NULL)
 * @return ESP_OK on success
 */
esp_err_t bt_a2dp_sink_init(const char *device_name,
                            bt_a2dp_state_cb_t state_cb);

/**
 * Hand the Bluetooth controller's and Bluedroid's static memory to the heap.
 *
 * For a boot with Bluetooth switched off in settings: call it instead of
 * bt_a2dp_sink_init(), and early, before Wi-Fi has carved up internal RAM.
 * Irreversible until restart, after which no Bluetooth API may be called; the
 * functions below then do nothing, since the sink was never started.
 */
esp_err_t bt_a2dp_sink_release_memory(void);

/**
 * Hand the stored pairing PIN (settings_get_bt_pin()) to the running stack,
 * for the next device that pairs.  Devices already paired keep their link
 * keys.  Asynchronous; does nothing if the sink never started, and while the
 * radio is suspended the resume applies it instead.
 */
void bt_a2dp_sink_apply_pin(void);

/**
 * Check if a Bluetooth A2DP audio session is active.
 */
bool bt_a2dp_sink_is_connected(void);

/**
 * Disconnect the currently connected Bluetooth A2DP source device, if any.
 * Asynchronous; triggers the normal disconnect callback once torn down.
 */
esp_err_t bt_a2dp_sink_disconnect(void);

/**
 * Enable or disable Bluetooth discoverability/connectability.
 * Saves the desired state — applied immediately if BT is running,
 * or deferred until the next bt_a2dp_sink_start().
 *
 * @param discoverable true to allow new BT connections, false to block them
 */
void bt_a2dp_sink_set_discoverable(bool discoverable);

/**
 * Suspend the Bluetooth radio: disables Bluedroid and the BT controller so the
 * WiFi/BT coexistence arbiter hands all radio airtime to WiFi.  Memory is
 * retained, so bt_a2dp_sink_resume() restores BT without a reboot.  Used to
 * free the radio for WiFi while AirPlay is the active source.
 * No-op if already suspended; refuses if a BT device is currently connected.
 */
esp_err_t bt_a2dp_sink_suspend(void);

/**
 * Resume the Bluetooth radio after bt_a2dp_sink_suspend(), restoring the
 * previously saved discoverable/connectable state.  No-op if not suspended.
 */
esp_err_t bt_a2dp_sink_resume(void);

/**
 * @return true while the BT radio is suspended (see bt_a2dp_sink_suspend()).
 */
bool bt_a2dp_sink_is_suspended(void);

/**
 * AVRCP passthrough commands for hardware button control.
 * These send commands to the connected BT source device.
 */
void bt_a2dp_send_playpause(void);
void bt_a2dp_send_next(void);
void bt_a2dp_send_prev(void);
void bt_a2dp_send_volume_up(void);
void bt_a2dp_send_volume_down(void);

/**
 * Set the Bluetooth volume in AirPlay dB (-30..0) and tell the source device.
 */
void bt_a2dp_set_volume_db(float db);
