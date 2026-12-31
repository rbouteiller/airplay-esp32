// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Source-agnostic playback controller.
 *
 * For AirPlay:
 *   - Play/Pause, Next/Prev: sent to the source via DACP (AirPlay 1) or as
 *     MediaRemote commands on the AirPlay 2 event channel (rtsp_events.c;
 *     iOS sends no DACP headers in AirPlay 2 mode).  Without either,
 *     play/pause falls back to muting the DAC locally.
 *   - Volume: adjusted locally (DAC + NVS persistence) and mirrored
 *     to the source via DACP or the event channel when available.
 *
 * For Bluetooth:
 *   - All commands sent as AVRCP passthrough to source device
 *   - Source device controls playback and sends volume back
 *
 * Volume: this file is the only one that sets the DAC's volume once the board
 * is up, and it computes the software gain beside it, so a board with a volume
 * control and one without always agree. The network sources (AirPlay and
 * Sendspin) share the device's level; Bluetooth and USB each carry their own.
 * Mute is a set of flags beside the level and never a level itself, so what
 * unmuting restores, and what is saved, is always a level somebody chose.
 */

#include "playback_control.h"

#include "dac.h"
#include "dacp_client.h"
#include "group_volume.h"
#include "playback_events.h"
#include "rtsp_events.h"
#include "rtsp_server.h"
#include "settings.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include <math.h>
#include <stdatomic.h>

#ifdef CONFIG_BT_A2DP_ENABLE
#include "a2dp_sink.h"
#endif

#ifdef CONFIG_USB_AUDIO_SINK
#include "usb_audio_sink.h"
#include "usb_hid_control.h"
#endif

#ifdef CONFIG_SENDSPIN_ENABLE
#include "sendspin.h"
#endif

static const char *TAG = "playback_ctrl";

#define VOLUME_STEP_DB 3.0f
#define VOLUME_MIN_DB  (-30.0f)
#define VOLUME_MAX_DB  0.0f
#define VOLUME_MUTE_DB (-144.0f) // AirPlay's own value for mute

// Guards state and DAC writes. s_effect_lock additionally keeps sender
// notifications and playback events in the order of the state changes. The RTSP
// task waits for it, so nothing done under it may wait for the network: both
// ways of telling the sender only queue.
static SemaphoreHandle_t s_lock;
static StaticSemaphore_t s_lock_storage;
static SemaphoreHandle_t s_effect_lock;
static StaticSemaphore_t s_effect_lock_storage;

static volatile playback_source_t s_source = PLAYBACK_SOURCE_NONE;

// Why the network sources are silent; any one of them is enough.
static volatile bool s_muted;        // here: a button, or a Sendspin server
static volatile bool s_sender_muted; // by the AirPlay sender, for its session
static volatile bool s_group_muted;  // by the group's leader, until it unmutes
// s_muted came from a Sendspin server, which mutes this player and no other
static bool s_player_mute;
// What the followers were last sent; NAN until something was
static float s_relayed_db = NAN;

// Bluetooth and USB bring a level of their own
typedef struct {
  float db;
  bool muted;
} stream_volume_t;
static stream_volume_t s_streams[PLAYBACK_SOURCE_COUNT] = {
    [PLAYBACK_SOURCE_BLUETOOTH] = {.db = VOLUME_MIN_DB},
    [PLAYBACK_SOURCE_USB] = {.db = VOLUME_MIN_DB},
};

// The network sources' gain. Read by the playback task, which must not wait
// for a DAC write.
static _Atomic int32_t s_gain_q15;

static void lock(void) {
  xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void) {
  xSemaphoreGive(s_lock);
}

static void lock_effect(void) {
  xSemaphoreTake(s_effect_lock, portMAX_DELAY);
}

static void unlock_effect(void) {
  xSemaphoreGive(s_effect_lock);
}

static bool has_own_volume(playback_source_t source) {
  return source == PLAYBACK_SOURCE_BLUETOOTH || source == PLAYBACK_SOURCE_USB;
}

static float clamp_volume(float db) {
  if (!(db >= VOLUME_MIN_DB)) { // NAN too
    return VOLUME_MIN_DB;
  }
  return db > VOLUME_MAX_DB ? VOLUME_MAX_DB : db;
}

// The device's level, mute aside
static float get_level(void) {
  float db = VOLUME_MIN_DB;
  (void)settings_get_volume(&db);
  return clamp_volume(db);
}

static bool network_muted(void) {
  return s_muted || s_sender_muted || s_group_muted;
}

static bool output_muted(playback_source_t source) {
  return network_muted() ||
         (source == PLAYBACK_SOURCE_SENDSPIN && s_player_mute);
}

static void update_gain(void) {
  int32_t gain = 0;
  const bool own = has_own_volume(s_source);
  const bool muted = own ? s_streams[s_source].muted : output_muted(s_source);
  const float db = own ? s_streams[s_source].db : get_level();
  if (!muted) {
    // Map -30..0 dB to 0..1, then square it for a perceptual curve.
    const float level = (db - VOLUME_MIN_DB) / (VOLUME_MAX_DB - VOLUME_MIN_DB);
    gain = (int32_t)(level * level * 32768.0f);
  }
  atomic_store(&s_gain_q15, gain);
}

// Bring the software gain and the DAC in line with the state. Caller holds the
// lock.
static void apply_output(void) {
  update_gain();
  const bool own = has_own_volume(s_source);
  const bool muted = own ? s_streams[s_source].muted : output_muted(s_source);
  const float db = own ? s_streams[s_source].db : get_level();
  dac_set_volume(muted ? VOLUME_MUTE_DB : db);
}

static float relay_level(void) {
  return s_sender_muted || s_muted ? VOLUME_MUTE_DB : get_level();
}

// Pass what the group should play at on to the followers. Caller holds the
// lock, which keeps the levels in order.
static void relay_to_group(void) {
  s_relayed_db = relay_level();
  group_volume_relay(s_relayed_db);
}

// Bluetooth and USB report for themselves, and a network mute does not silence
// them. Only report a transition in the effective output state.
static void emit_output_mute_transition(playback_source_t source,
                                        bool was_muted, bool is_muted) {
  if (!has_own_volume(source) && was_muted != is_muted) {
    playback_events_emit(
        source, is_muted ? PLAYBACK_EVENT_PAUSED : PLAYBACK_EVENT_PLAYING,
        NULL);
  }
}

esp_err_t playback_control_init(void) {
  s_lock = xSemaphoreCreateMutexStatic(&s_lock_storage);
  s_effect_lock = xSemaphoreCreateMutexStatic(&s_effect_lock_storage);
  update_gain(); // the DAC gets its first level as the board starts it
  dacp_init();
  ESP_LOGI(TAG, "Playback control initialized");
  return ESP_OK;
}

void playback_control_set_source(playback_source_t source) {
  lock_effect();
  rtsp_events_cancel_volume();
  lock();
  // A mute made here belongs to the source on its way out. No playing event:
  // the source coming in reports for itself. The leader's mute stays, since
  // only the leader knows when it ends.
  const bool lifted = s_muted;
  const bool sender_lifted =
      source == PLAYBACK_SOURCE_SENDSPIN && s_sender_muted;
  s_muted = false;
  if (source == PLAYBACK_SOURCE_SENDSPIN) {
    // Sendspin only gets the output once the AirPlay session is over.
    s_sender_muted = false;
  }
  s_source = source;
  apply_output();
  // The followers hear of a lifted mute, and of a level Sendspin changed here
  // without them once AirPlay is back.
  if ((lifted || sender_lifted || source == PLAYBACK_SOURCE_AIRPLAY) &&
      relay_level() != s_relayed_db) {
    relay_to_group();
  }
  unlock();
  unlock_effect();
  settings_persist_volume();
  ESP_LOGI(TAG, "Source set to %d", source);
}

playback_source_t playback_control_get_source(void) {
  lock();
  const playback_source_t source = s_source;
  unlock();
  return source;
}

// ============================================================================
// AirPlay local volume helpers
// ============================================================================

// Convert AirPlay dB (-30..0) to DACP percent (0..100)
static float db_to_dacp_percent(float db) {
  if (db <= VOLUME_MIN_DB) {
    return 0.0f;
  }
  if (db >= VOLUME_MAX_DB) {
    return 100.0f;
  }
  return ((db - VOLUME_MIN_DB) / (VOLUME_MAX_DB - VOLUME_MIN_DB)) * 100.0f;
}

static float dacp_percent_to_db(float percent) {
  if (percent <= 0.0f) {
    return VOLUME_MIN_DB;
  }
  if (percent >= 100.0f) {
    return VOLUME_MAX_DB;
  }
  return VOLUME_MIN_DB + (percent / 100.0f) * (VOLUME_MAX_DB - VOLUME_MIN_DB);
}

// A level set on this device (buttons, web UI). An AirPlay session has to hear
// about it as well as the DAC, so the sender's slider follows. That slider
// leaving the bottom is also what ends the sender's own mute.
static bool set_local_level_locked(float db) {
  settings_set_volume(db);
  s_sender_muted = false;
  apply_output();
  relay_to_group();
  return s_source == PLAYBACK_SOURCE_AIRPLAY && !s_group_muted;
}

static void set_local_level(float db) {
  lock_effect();
  lock();
  const bool report = set_local_level_locked(db);
  unlock();

  if (report) {
    airplay_set_volume(db);
    // Notify the AirPlay client (best-effort, don't block local action):
    // DACP for AirPlay 1, a volume notification on the event channel for
    // AirPlay 2. The sender's slider is linear in dB, so percent / 100.
    if (dacp_is_active()) {
      dacp_send_volume(db_to_dacp_percent(db));
    } else {
      rtsp_events_send_volume(db_to_dacp_percent(db) / 100.0);
    }
  }
  unlock_effect();
}

static void local_adjust_volume(float step_db) {
  lock_effect();
  lock();
  // The sender's mute is its slider at the bottom, so step up from there
  // rather than jump back to the level it had before.
  const float current_db = s_sender_muted ? VOLUME_MIN_DB : get_level();
  const float new_db = clamp_volume(current_db + step_db);
  ESP_LOGI(TAG, "Volume: %.1f -> %.1f dB%s", current_db, new_db,
           s_muted || s_group_muted ? " (muted)" : "");
  const bool report = set_local_level_locked(new_db);
  unlock();

  if (report) {
    airplay_set_volume(new_db);
    if (dacp_is_active()) {
      dacp_send_volume(db_to_dacp_percent(new_db));
    } else {
      rtsp_events_send_volume(db_to_dacp_percent(new_db) / 100.0);
    }
  }
  unlock_effect();
}

static void set_muted_state(bool muted, bool player, bool toggle) {
  lock_effect();
  lock();
  const bool current = player ? s_player_mute : s_muted;
  const bool requested = toggle ? !current : muted;
  if (requested == current) {
    unlock();
    unlock_effect();
    return;
  }
  const playback_source_t source = s_source;
  const bool was_muted = output_muted(source);
  if (player) {
    s_player_mute = requested;
  } else {
    s_muted = requested;
  }
  apply_output();
  const bool is_muted = output_muted(source);
  if (!player) {
    relay_to_group();
  }
  unlock();
  emit_output_mute_transition(source, was_muted, is_muted);
  unlock_effect();
  ESP_LOGI(TAG, "%s locally (level %.1f dB)", requested ? "Muted" : "Unmuted",
           get_level());
}

static void set_muted(bool muted, bool player) {
  set_muted_state(muted, player, false);
}

static void toggle_muted(bool player) {
  set_muted_state(false, player, true);
}

// ============================================================================
// Public API
// ============================================================================

void playback_control_play_pause(void) {
  lock();
  const playback_source_t source = s_source;
  unlock();

  switch (source) {
  case PLAYBACK_SOURCE_AIRPLAY: {
    if (dacp_is_active()) {
      // Tell the source to toggle playback — it will FLUSH the stream
      // on pause and RECORD on resume, so we don't need local muting.
      // Signal the v1 grace period loop (if active) so it sends the
      // DACP command at the right time and keeps waiting for reconnect.
      // If not in a grace period, the flag is harmless.
      rtsp_server_request_resume();
      dacp_send_playpause();
      ESP_LOGI(TAG, "AirPlay play/pause sent via DACP");
    } else if (rtsp_events_send_command(RTSP_EVENTS_CMD_PLAY_PAUSE)) {
      // AirPlay 2: the source pauses or resumes and reports it back
      ESP_LOGI(TAG, "AirPlay play/pause sent via event channel");
    } else {
      // Fallback: mute/unmute the DAC locally when no DACP session
      toggle_muted(false);
    }
    break;
  }
#ifdef CONFIG_BT_A2DP_ENABLE
  case PLAYBACK_SOURCE_BLUETOOTH:
    bt_a2dp_send_playpause();
    break;
#endif
#ifdef CONFIG_USB_AUDIO_SINK
  case PLAYBACK_SOURCE_USB:
    usb_hid_control_send(USB_HID_KEY_PLAY_PAUSE);
    break;
#endif
#ifdef CONFIG_SENDSPIN_ENABLE
  case PLAYBACK_SOURCE_SENDSPIN:
    // The protocol has no toggle, so pick the command from what the server
    // last said the group was doing.
    if (!sendspin_send_command(sendspin_is_playing() ? SENDSPIN_CMD_PAUSE
                                                     : SENDSPIN_CMD_PLAY)) {
      toggle_muted(false);
    }
    break;
#endif
  default:
    ESP_LOGI(TAG, "Play/pause: no active source (source=%d)", source);
    break;
  }
}

void playback_control_volume_up(void) {
  const playback_source_t source = playback_control_get_source();
  switch (source) {
  case PLAYBACK_SOURCE_AIRPLAY:
  case PLAYBACK_SOURCE_SENDSPIN:
    local_adjust_volume(VOLUME_STEP_DB);
    break;
#ifdef CONFIG_BT_A2DP_ENABLE
  case PLAYBACK_SOURCE_BLUETOOTH:
    bt_a2dp_send_volume_up();
    break;
#endif
#ifdef CONFIG_USB_AUDIO_SINK
  case PLAYBACK_SOURCE_USB:
    usb_hid_control_send(USB_HID_KEY_VOLUME_UP);
    break;
#endif
  default:
    break;
  }
}

void playback_control_volume_down(void) {
  const playback_source_t source = playback_control_get_source();
  switch (source) {
  case PLAYBACK_SOURCE_AIRPLAY:
  case PLAYBACK_SOURCE_SENDSPIN:
    local_adjust_volume(-VOLUME_STEP_DB);
    break;
#ifdef CONFIG_BT_A2DP_ENABLE
  case PLAYBACK_SOURCE_BLUETOOTH:
    bt_a2dp_send_volume_down();
    break;
#endif
#ifdef CONFIG_USB_AUDIO_SINK
  case PLAYBACK_SOURCE_USB:
    usb_hid_control_send(USB_HID_KEY_VOLUME_DOWN);
    break;
#endif
  default:
    break;
  }
}

void playback_control_next(void) {
  const playback_source_t source = playback_control_get_source();
  switch (source) {
  case PLAYBACK_SOURCE_AIRPLAY:
    if (dacp_is_active()) {
      dacp_send_next();
      ESP_LOGI(TAG, "AirPlay next track via DACP");
    } else if (rtsp_events_send_command(RTSP_EVENTS_CMD_NEXT)) {
      ESP_LOGI(TAG, "AirPlay next track via event channel");
    }
    break;
#ifdef CONFIG_BT_A2DP_ENABLE
  case PLAYBACK_SOURCE_BLUETOOTH:
    bt_a2dp_send_next();
    break;
#endif
#ifdef CONFIG_USB_AUDIO_SINK
  case PLAYBACK_SOURCE_USB:
    usb_hid_control_send(USB_HID_KEY_NEXT);
    break;
#endif
#ifdef CONFIG_SENDSPIN_ENABLE
  case PLAYBACK_SOURCE_SENDSPIN:
    sendspin_send_command(SENDSPIN_CMD_NEXT);
    break;
#endif
  default:
    break;
  }
}

void playback_control_prev(void) {
  const playback_source_t source = playback_control_get_source();
  switch (source) {
  case PLAYBACK_SOURCE_AIRPLAY:
    if (dacp_is_active()) {
      dacp_send_prev();
      ESP_LOGI(TAG, "AirPlay prev track via DACP");
    } else if (rtsp_events_send_command(RTSP_EVENTS_CMD_PREVIOUS)) {
      ESP_LOGI(TAG, "AirPlay prev track via event channel");
    }
    break;
#ifdef CONFIG_BT_A2DP_ENABLE
  case PLAYBACK_SOURCE_BLUETOOTH:
    bt_a2dp_send_prev();
    break;
#endif
#ifdef CONFIG_USB_AUDIO_SINK
  case PLAYBACK_SOURCE_USB:
    usb_hid_control_send(USB_HID_KEY_PREV);
    break;
#endif
#ifdef CONFIG_SENDSPIN_ENABLE
  case PLAYBACK_SOURCE_SENDSPIN:
    sendspin_send_command(SENDSPIN_CMD_PREVIOUS);
    break;
#endif
  default:
    break;
  }
}

void playback_control_set_muted(bool muted) {
  set_muted(muted, false);
}

void playback_control_set_player_muted(bool muted) {
  set_muted(muted, true);
}

bool playback_control_player_muted(void) {
  return s_player_mute || network_muted();
}

void playback_control_set_volume_db(float db) {
  db = clamp_volume(db);
  const playback_source_t source = playback_control_get_source();
  switch (source) {
#ifdef CONFIG_BT_A2DP_ENABLE
  case PLAYBACK_SOURCE_BLUETOOTH:
    bt_a2dp_set_volume_db(db);
    break;
#endif
#ifdef CONFIG_USB_AUDIO_SINK
  case PLAYBACK_SOURCE_USB:
    usb_audio_sink_set_volume_db(db);
    break;
#endif
  default:
    set_local_level(db);
    break;
  }
  ESP_LOGI(TAG, "Volume set to %.1f dB%s", db,
           playback_control_is_muted() ? " (muted)" : "");
}

void playback_control_set_sender_volume(float db) {
  const bool mute = !(db >= VOLUME_MIN_DB);
  lock_effect();
  // A level not sent yet is older than this one
  rtsp_events_cancel_volume();
  lock();
  const playback_source_t source = s_source;
  const bool was_muted = output_muted(source);
  s_sender_muted = mute;
  if (!mute) {
    settings_set_volume(clamp_volume(db));
    if (db > VOLUME_MIN_DB) {
      s_muted = false;
    }
  }
  apply_output();
  const bool is_muted = output_muted(source);
  relay_to_group();
  unlock();
  if (!mute) {
    emit_output_mute_transition(source, was_muted, is_muted);
  }
  unlock_effect();
}

void playback_control_sender_ended(void) {
  lock_effect();
  rtsp_events_cancel_volume();
  lock();
  if (s_sender_muted) {
    s_sender_muted = false;
    apply_output();
    relay_to_group();
  }
  unlock();
  unlock_effect();
}

void playback_control_apply_group_volume(float db) {
  const bool mute = !(db >= VOLUME_MIN_DB);
  lock_effect();
  // A level not sent yet is older than this one
  rtsp_events_cancel_volume();
  lock();
  const playback_source_t source = s_source;
  const bool was_muted = output_muted(source);
  s_group_muted = mute;
  if (!mute) {
    // The leader speaks for the sender, and for the group as a whole
    settings_set_volume(clamp_volume(db));
    s_sender_muted = false;
    s_muted = false;
  }
  apply_output();
  const bool is_muted = output_muted(source);
  unlock();
  // Keeps the level this session reports to its sender current
  airplay_set_volume(mute ? VOLUME_MUTE_DB : clamp_volume(db));
  if (!mute) {
    emit_output_mute_transition(source, was_muted, is_muted);
  }
  unlock_effect();
}

void playback_control_set_volume_percent(int percent) {
  const float db = clamp_volume(dacp_percent_to_db((float)percent));
  lock();
  settings_set_volume(db);
  apply_output();
  unlock();
  // Not persisted here: a server dragging a slider sends a command per step.
  // The level is committed at the next pause or when the session ends.
  ESP_LOGI(TAG, "Volume set to %d%% (%.1f dB)%s", percent, db,
           network_muted() ? " (muted)" : "");
}

void playback_control_set_stream_volume(playback_source_t source, float db,
                                        bool muted) {
  if (!has_own_volume(source)) {
    return;
  }
  lock();
  s_streams[source].db = clamp_volume(db);
  s_streams[source].muted = muted;
  if (s_source == source) {
    apply_output();
  }
  unlock();
}

void playback_control_turn_down(void) {
  lock();
  settings_set_volume(VOLUME_MIN_DB);
  s_streams[PLAYBACK_SOURCE_BLUETOOTH].db = VOLUME_MIN_DB;
  s_streams[PLAYBACK_SOURCE_USB].db = VOLUME_MIN_DB;
  apply_output();
  unlock();
}

void playback_control_toggle_mute(void) {
  lock_effect();
  lock();
  const playback_source_t source = s_source;
  if (source == PLAYBACK_SOURCE_AIRPLAY || source == PLAYBACK_SOURCE_SENDSPIN) {
    const bool was_muted = output_muted(source);
    if (s_sender_muted) {
      s_muted = false;
      s_sender_muted = false;
    } else {
      s_muted = !s_muted;
    }
    apply_output();
    const bool is_muted = output_muted(source);
    relay_to_group();
    const float db = get_level();
    unlock();

    emit_output_mute_transition(source, was_muted, is_muted);
    if (source == PLAYBACK_SOURCE_AIRPLAY && !is_muted) {
      airplay_set_volume(db);
      if (dacp_is_active()) {
        dacp_send_volume(db_to_dacp_percent(db));
      } else {
        rtsp_events_send_volume(db_to_dacp_percent(db) / 100.0);
      }
    }
    unlock_effect();
    return;
  }

  unlock();
#ifdef CONFIG_BT_A2DP_ENABLE
  if (source == PLAYBACK_SOURCE_BLUETOOTH) {
    // Bluetooth uses AVRCP absolute volume — no dedicated mute. Log.
    ESP_LOGI(TAG, "Bluetooth: mute toggle not supported (use source device)");
    unlock_effect();
    return;
  }
#endif
#ifdef CONFIG_USB_AUDIO_SINK
  if (source == PLAYBACK_SOURCE_USB) {
    usb_hid_control_send(USB_HID_KEY_MUTE);
    unlock_effect();
    return;
  }
#endif
  ESP_LOGI(TAG, "Toggle mute: no active source (source=%d)", source);
  unlock_effect();
}

bool playback_control_get_active_volume(float *db) {
  lock();
  const bool own = has_own_volume(s_source);
  const bool muted = own ? s_streams[s_source].muted : output_muted(s_source);
  if (db) {
    *db = own ? s_streams[s_source].db : get_level();
  }
  unlock();
  return muted;
}

bool playback_control_is_muted(void) {
  return playback_control_get_active_volume(NULL);
}

int playback_control_get_volume_percent(void) {
  float db;
  if (playback_control_get_active_volume(&db)) {
    return 0;
  }
  return (int)(db_to_dacp_percent(db) + 0.5f);
}

int32_t playback_control_get_volume_q15(void) {
  return atomic_load(&s_gain_q15);
}

int playback_control_get_level_percent(void) {
  return (int)(db_to_dacp_percent(get_level()) + 0.5f);
}
