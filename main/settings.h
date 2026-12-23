// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

/**
 * Persistent settings storage (NVS)
 */

// Default device name (used if none configured)
#define SETTINGS_DEFAULT_DEVICE_NAME "ESP32 AirPlay"

/**
 * Initialize settings module (call once at startup)
 */
esp_err_t settings_init(void);

/**
 * Get saved volume in dB, falling back to the built-in default
 * @param volume_db Output: volume in dB (0 = max, -30 = mute)
 * @return ESP_OK unless volume_db is NULL
 */
esp_err_t settings_get_volume(float *volume_db);

/**
 * Apply volume (updates cached value and DAC, does NOT write to NVS).
 * @param volume_db Volume in dB (0 = max, -30 = mute)
 */
esp_err_t settings_set_volume(float volume_db);

/**
 * Persist the current cached volume to NVS.
 *
 * Call at a pause or at the end of a session, not on every change: a volume
 * ramp is dozens of distinct levels and each one would be a flash write.
 * Does nothing if the level has not moved since the last persist.
 */
esp_err_t settings_persist_volume(void);

#ifdef CONFIG_BT_A2DP_ENABLE
/**
 * Get saved Bluetooth volume (AVRC 0-127 scale).
 * @param volume Output: 0 (mute) to 127 (max)
 * @return ESP_OK if found, ESP_ERR_NOT_FOUND if no saved value
 */
esp_err_t settings_get_bt_volume(uint8_t *volume);

/**
 * Update cached Bluetooth volume (does NOT write to NVS).
 * Caller is responsible for calling dac_set_volume().
 * @param volume 0 (mute) to 127 (max)
 */
esp_err_t settings_set_bt_volume(uint8_t volume);

/**
 * Persist the current cached BT volume to NVS.
 * Call once at session disconnect rather than on every change.
 */
esp_err_t settings_persist_bt_volume(void);
#endif

/**
 * Get saved WiFi SSID
 * @param ssid Output buffer for SSID
 * @param len Size of SSID buffer
 * @return ESP_OK if found, ESP_ERR_NOT_FOUND if no saved value
 */
esp_err_t settings_get_wifi_ssid(char *ssid, size_t len);

/**
 * Get saved WiFi password
 * @param password Output buffer for password
 * @param len Size of password buffer
 * @return ESP_OK if found, ESP_ERR_NOT_FOUND if no saved value
 */
esp_err_t settings_get_wifi_password(char *password, size_t len);

/**
 * Save WiFi credentials to persistent storage
 * @param ssid WiFi SSID
 * @param password WiFi password
 */
esp_err_t settings_set_wifi_credentials(const char *ssid, const char *password);

/**
 * Check if WiFi credentials are stored
 * @return true if credentials exist, false otherwise
 */
bool settings_has_wifi_credentials(void);

/**
 * Get device name (returns default if none saved)
 * @param name Output buffer for device name
 * @param len Size of name buffer
 * @return ESP_OK (always returns a valid name)
 */
esp_err_t settings_get_device_name(char *name, size_t len);

/**
 * Save device name to persistent storage
 * @param name Device name
 */
esp_err_t settings_set_device_name(const char *name);

/** AirPlay device model override (mDNS m/model). Empty means build default. */
#define MAX_AIRPLAY_MODEL_LEN 32
esp_err_t settings_get_airplay_model(char *model, size_t len);
esp_err_t settings_set_airplay_model(const char *model);

/**
 * Derive a DNS/DHCP-safe hostname from a device name.
 *
 * Host names are restricted to ASCII letters, digits and hyphens (RFC 1123),
 * so the UTF-8 device name cannot be used verbatim. Alphanumerics are kept,
 * every other byte collapses into a single hyphen, and the result is
 * truncated to fit @p len. Names with no usable ASCII (for example Cyrillic
 * or CJK) fall back to "esp32-airplay-<mac>", which stays unique per device.
 *
 * The device name itself must keep its original UTF-8 form wherever it is
 * shown to the user (mDNS service instance names, AirPlay metadata).
 *
 * @param name    Device name (UTF-8, may be NULL)
 * @param out     Output buffer for the hostname
 * @param out_len Size of @p out, must be at least 2
 */
void settings_device_name_to_hostname(const char *name, char *out,
                                      size_t out_len);

// ---- AirPlay protocol mode ----

/**
 * Whether the receiver presents itself as a classic AirPlay 1 (RAOP) device.
 *
 * This is the mode the running services were built around, fixed at
 * settings_init(). The RTSP and mDNS paths must use it rather than the
 * configured value, or a mid-session change would leave the TXT record and
 * the listening port disagreeing. Defaults to AirPlay 2.
 */
bool settings_airplay_v1(void);

/**
 * The AirPlay mode held in storage, which takes effect on the next boot.
 * Differs from settings_airplay_v1() only after a change that needs a restart.
 */
bool settings_airplay_v1_configured(void);

/**
 * Save the AirPlay protocol mode to persistent storage.
 *
 * Takes effect on restart: the advertised services and the RTSP port are both
 * fixed while the receiver is running.
 *
 * @param v1 true for classic AirPlay 1 (RAOP), false for AirPlay 2
 */
esp_err_t settings_set_airplay_v1(bool v1);

#ifdef CONFIG_SENDSPIN_ENABLE
// ---- Sendspin ----

/**
 * Whether the Sendspin player role was started this boot.
 *
 * Fixed at settings_init() for the same reason as settings_airplay_v1(): the
 * WebSocket endpoint, the mDNS record and the playout timeline are all built
 * once at startup, and the timeline is most of a megabyte that a disabled
 * board should not be paying for. Defaults to off.
 */
bool settings_sendspin_enabled(void);

/**
 * The Sendspin setting held in storage, which takes effect on the next boot.
 * Differs from settings_sendspin_enabled() only after a change.
 */
bool settings_sendspin_enabled_configured(void);

/**
 * Save whether to run the Sendspin player role. Takes effect on restart.
 */
esp_err_t settings_set_sendspin_enabled(bool enabled);
#endif

// ---- LED settings ----

/**
 * Get saved LED brightness (0–255). Returns compile-time default if not set.
 */
esp_err_t settings_get_led_brightness(uint8_t *brightness);

/**
 * Save LED brightness (0–255) to persistent storage.
 */
esp_err_t settings_set_led_brightness(uint8_t brightness);

/**
 * Get the meter scale: floor in tenths of dBFS, the weighting preference, and
 * the movement preset.  The ceiling is not stored - it is always full scale.
 * The weighting preference is kept whatever the movement is, so switching back
 * to a VU movement restores what the user last chose.
 */
esp_err_t settings_get_led_vu(int *floor_db10, int *weight, int *ballistics);

/** Save the meter shaping. Values are expected to be already clamped. */
esp_err_t settings_set_led_vu(int floor_db10, int weight, int ballistics);

/**
 * Get the per-state LED colours as 0x00RRGGBB, indexed by led_color_slot_t
 * (standby, playing, paused).  A slot holding LED_COLOR_UNSET was never set and
 * falls back to the compile-time default - that is the only thing separating
 * "the user asked for dark" (0) from "nothing stored".
 */
esp_err_t settings_get_led_colors(uint32_t colors[3]);

/** Save all three slots at once. LED_COLOR_UNSET clears a slot back to the
 *  default. Takes effect immediately; the caller repaints. */
esp_err_t settings_set_led_colors(const uint32_t colors[3]);

// ---- AirPlay latency tunables ----
//
// On the buffered AAC path the sender fills the timeline and keeps it full, so
// the depth limit *is* the end-to-end delay.  These three are runtime knobs
// because finding the shallowest depth that still survives this link takes
// listening, not a 12-minute rebuild.

/** Timeline depth limit in milliseconds of PCM (300–4460). */
esp_err_t settings_get_timeline_depth_ms(int32_t *depth_ms);
esp_err_t settings_set_timeline_depth_ms(int32_t depth_ms);

/** Pre-roll the scheduler wants before it starts playing (40–500 ms). */
esp_err_t settings_get_preroll_ms(int32_t *preroll_ms);
esp_err_t settings_set_preroll_ms(int32_t preroll_ms);

/** Audio buffer size advertised to the sender in SETUP (32–1024 KB). */
esp_err_t settings_get_ap2_buffer_kb(int32_t *kb);
esp_err_t settings_set_ap2_buffer_kb(int32_t kb);

// ---- Output channel mode ----

/**
 * Get saved output channel mode (audio_channel_mode_t value).
 * @param mode Output: channel mode enum value
 * @return ESP_OK if found, error otherwise
 */
esp_err_t settings_get_channel_mode(uint8_t *mode);

/**
 * Save output channel mode to persistent storage.
 * @param mode audio_channel_mode_t value
 */
esp_err_t settings_set_channel_mode(uint8_t mode);

// ---- Sub level offset ----

/**
 * Get saved sub level offset in dB (relative to master volume).
 * @param offset_db Output: offset in dB
 * @return ESP_OK if found, error otherwise
 */
esp_err_t settings_get_sub_offset(float *offset_db);

/**
 * Save sub level offset (dB) to persistent storage.
 */
esp_err_t settings_set_sub_offset(float offset_db);

// ---- Per-output level and mute (dual-DAC boards) ----
// The software EQ keeps its two output trims and mutes in A0 and B0.

/** Amplifiers whose outputs can be levelled against each other. */
#define SETTINGS_AMPS 2
/** Outputs (A, B) per amplifier. */
#define SETTINGS_AMP_CHANNELS 2
/** Total addressable outputs, ordered amp-major: A0, B0, A1, B1. */
#define SETTINGS_AMP_OUTPUTS (SETTINGS_AMPS * SETTINGS_AMP_CHANNELS)

/**
 * Get the saved per-output levels in dB, relative to the master volume.
 */
esp_err_t settings_get_amp_gain(float gain_db[SETTINGS_AMP_OUTPUTS]);

/**
 * Save the per-output levels (dB) to persistent storage.
 */
esp_err_t settings_set_amp_gain(const float gain_db[SETTINGS_AMP_OUTPUTS]);

/**
 * Get the saved per-output mute flags.
 */
esp_err_t settings_get_amp_mute(uint8_t mute[SETTINGS_AMP_OUTPUTS]);

/**
 * Save the per-output mute flags to persistent storage.
 */
esp_err_t settings_set_amp_mute(const uint8_t mute[SETTINGS_AMP_OUTPUTS]);

/**
 * Get the saved per-amplifier input routing (values of tas58xx_mix_t).
 */
esp_err_t settings_get_amp_mix(uint8_t mix[SETTINGS_AMPS]);

/**
 * Save the per-amplifier input routing to persistent storage.
 */
esp_err_t settings_set_amp_mix(const uint8_t mix[SETTINGS_AMPS]);

// ---- Per-output delay (audio_delay.h) ----

#define SETTINGS_DELAY_OUTPUTS 2

/** Get the saved per-output delays in microseconds. */
esp_err_t settings_get_output_delay_us(uint16_t us[SETTINGS_DELAY_OUTPUTS]);

/** Save the per-output delays in microseconds. */
esp_err_t
settings_set_output_delay_us(const uint16_t us[SETTINGS_DELAY_OUTPUTS]);

// ---- Per-channel level trim (TAS57xx) ----

/** The two amplifier output channels, A and B. */
#define SETTINGS_CHANNELS 2

/**
 * Get the saved per-channel level trims in dB (relative to master volume).
 * @return ESP_OK if found, error otherwise
 */
esp_err_t settings_get_channel_trim(float trim_db[SETTINGS_CHANNELS]);

/**
 * Save the per-channel level trims (dB) to persistent storage.
 */
esp_err_t settings_set_channel_trim(const float trim_db[SETTINGS_CHANNELS]);

// ---- Primary amplifier wiring ----

/**
 * Get whether the primary amplifier is bridged (PBTL) mono.
 * @param pbtl Output: true = bridged mono, false = stereo pair
 * @return ESP_OK if found, error otherwise
 */
esp_err_t settings_get_first_pbtl(bool *pbtl);

/**
 * Save whether the primary amplifier is bridged (PBTL) mono.
 */
esp_err_t settings_set_first_pbtl(bool pbtl);

// ---- Dual DAC (second amplifier) wiring ----

/**
 * Get whether the second amplifier is bridged (PBTL) mono.
 * @param pbtl Output: true = bridged mono, false = stereo pair
 * @return ESP_OK if found, error otherwise
 */
esp_err_t settings_get_second_pbtl(bool *pbtl);

/**
 * Save whether the second amplifier is bridged (PBTL) mono.
 */
esp_err_t settings_set_second_pbtl(bool pbtl);

// ---- Digital gain ----

/**
 * Get the digital gain AirPlay's full volume maps to, in dB.
 * @return ESP_OK if one is stored
 */
esp_err_t settings_get_full_volume_db(float *db);

/** Save the digital gain in dB (-60..0, kept to 0.5 dB). */
esp_err_t settings_set_full_volume_db(float db);

/**
 * Get the amplifier's analog gain in dB.
 * @return ESP_OK if one is stored
 */
esp_err_t settings_get_analog_gain_db(float *db);

/** Save the analog gain in dB (-15.5..0, kept to 0.5 dB). */
esp_err_t settings_set_analog_gain_db(float db);

// ---- USB-PD supply ----

/**
 * Get the voltage to ask a USB-PD charger for.
 * @param volts Output: one of 5, 9, 12, 15 or 20
 * @return ESP_OK if found, error otherwise
 */
esp_err_t settings_get_usb_pd_volts(int *volts);

/**
 * Save the voltage to ask a USB-PD charger for.
 */
esp_err_t settings_set_usb_pd_volts(int volts);

/**
 * Whether the board asks the charger for the highest voltage it offers
 * rather than the one saved with settings_set_usb_pd_volts(). On until
 * turned off, unless a voltage was saved before this choice existed.
 */
bool settings_get_usb_pd_auto(void);
esp_err_t settings_set_usb_pd_auto(bool on);

/**
 * Whether the analog gain matches the supply rather than the one saved with
 * settings_set_analog_gain_db(). On until turned off, unless a gain was
 * saved before this choice existed.
 */
bool settings_get_analog_auto(void);
esp_err_t settings_set_analog_auto(bool on);

/**
 * Whether a TAS58xx board plays its EQ on the ESP32 rather than the
 * amplifier's DSP (CONFIG_SOFTWARE_EQ_AB). Off until turned on.
 */
bool settings_get_software_eq_ab(void);
esp_err_t settings_set_software_eq_ab(bool on);
