// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// The real playback_control.c against a DAC, a settings store, a sender and a
// group that only record what they are told. After every step the DAC level and
// the software gain are both checked: a board has one or the other, and they
// must say the same thing.

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "a2dp_sink.h"
#include "dac.h"
#include "dacp_client.h"
#include "group_volume.h"
#include "playback_control.h"
#include "rtsp_events.h"
#include "rtsp_server.h"
#include "settings.h"
#include "usb_audio_sink.h"
#include "usb_hid_control.h"

#define MUTE (-144.0f)

static float s_level_db;
static float s_saved_db;
static float s_dac_db;
static float s_relay_db;
static int s_relays;
static float s_session_db; // what the AirPlay connection reports
static double s_sender_unit;
static int s_sender_notes;    // times the sender was told a level
static bool s_sender_waiting; // the last of them is not sent yet
static float s_bt_db;
static float s_usb_db;
static playback_event_t s_event;
static int s_events;
static int s_locked;
static int s_failures;

static SemaphoreHandle_t s_state_handle;
static SemaphoreHandle_t s_effect_handle;
static int s_lock_creates;
static int s_effect_locks;

SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t *storage) {
  if (s_lock_creates++ == 0) {
    s_state_handle = storage;
  } else {
    s_effect_handle = storage;
  }
  return storage;
}
void xSemaphoreTake(SemaphoreHandle_t lock, int wait) {
  (void)lock;
  (void)wait;
  if (lock == s_state_handle) {
    if (s_locked++) {
      printf("FAIL: the state lock was taken twice\n");
      s_failures++;
    }
  } else if (lock == s_effect_handle) {
    s_effect_locks++;
  }
}
void xSemaphoreGive(SemaphoreHandle_t lock) {
  if (lock == s_state_handle) {
    s_locked--;
  } else if (lock == s_effect_handle) {
    s_effect_locks--;
  }
}

// Anything that leaves this module, and could block or call back, must not
// happen under the lock.
static void outside_lock(const char *what) {
  if (s_locked) {
    printf("FAIL: %s with the lock held\n", what);
    s_failures++;
  }
}

esp_err_t settings_get_volume(float *volume_db) {
  *volume_db = s_level_db;
  return ESP_OK;
}
esp_err_t settings_set_volume(float volume_db) {
  if (!(volume_db >= -30.0f && volume_db <= 0.0f)) {
    printf("FAIL: %.1f dB stored as the level\n", volume_db);
    s_failures++;
  }
  s_level_db = volume_db;
  return ESP_OK;
}
esp_err_t settings_persist_volume(void) {
  s_saved_db = s_level_db;
  return ESP_OK;
}
void dac_set_volume(float volume_db) {
  s_dac_db = volume_db;
}
void airplay_set_volume(float volume_db) {
  outside_lock("session level");
  s_session_db = volume_db;
}
void rtsp_server_request_resume(void) {
}
bool rtsp_events_send_command(unsigned int command) {
  (void)command;
  return false;
}
void rtsp_events_send_volume(double unit_volume) {
  outside_lock("sender notification");
  s_sender_unit = unit_volume;
  s_sender_waiting = true;
  s_sender_notes++;
}
void rtsp_events_cancel_volume(void) {
  s_sender_waiting = false;
}
void dacp_init(void) {
}
bool dacp_is_active(void) {
  return false;
}
void dacp_send_playpause(void) {
}
void dacp_send_next(void) {
}
void dacp_send_prev(void) {
}
void dacp_send_volume(float volume_percent) {
  (void)volume_percent;
}
void group_volume_relay(float volume_db) {
  s_relay_db = volume_db;
  s_relays++;
}
void playback_events_emit(playback_source_t source, playback_event_t event,
                          const playback_event_data_t *data) {
  (void)source;
  (void)data;
  outside_lock("playback event");
  s_event = event;
  s_events++;
}

void usb_hid_control_send(int key) {
  (void)key;
}
void bt_a2dp_send_playpause(void) {
}
void bt_a2dp_send_next(void) {
}
void bt_a2dp_send_prev(void) {
}
void bt_a2dp_send_volume_up(void) {
}
void bt_a2dp_send_volume_down(void) {
}
// Both sinks apply a level and report it back, as the real ones do.
void bt_a2dp_set_volume_db(float db) {
  outside_lock("Bluetooth volume");
  s_bt_db = db;
  playback_control_set_stream_volume(PLAYBACK_SOURCE_BLUETOOTH, db, false);
}
void usb_audio_sink_set_volume_db(float db) {
  outside_lock("USB volume");
  s_usb_db = db;
  playback_control_set_stream_volume(PLAYBACK_SOURCE_USB, db, false);
}

static void expect_db(const char *what, float got, float want) {
  if (fabsf(got - want) > 0.01f) {
    printf("FAIL: %s: %.1f dB, expected %.1f dB\n", what, got, want);
    s_failures++;
  }
}

static void expect_int(const char *what, int got, int want) {
  if (got != want) {
    printf("FAIL: %s: %d, expected %d\n", what, got, want);
    s_failures++;
  }
}

static void expect_gain(const char *what, float db) {
  const float unit = db < -30.0f ? 0.0f : (db + 30.0f) / 30.0f;
  const int want = (int)(unit * unit * 32768.0f);
  const int got = (int)playback_control_get_volume_q15();
  if (got - want > 1 || want - got > 1) {
    printf("FAIL: %s: gain %d, expected %d\n", what, got, want);
    s_failures++;
  }
}

// What a network source plays at, with and without a DAC that has a volume.
static void expect_out(const char *what, float db) {
  expect_db(what, s_dac_db, db);
  expect_gain(what, db);
  expect_int(what, playback_control_is_muted(), db < -30.0f);
}

static void expect_relay(const char *what, float want) {
  expect_db(what, s_relay_db, want);
}

// Back to a speaker playing AirPlay at -15 dB with nothing muted.
static void reset(void) {
  playback_control_apply_group_volume(-15.0f);
  playback_control_set_source(PLAYBACK_SOURCE_AIRPLAY);
  playback_control_set_sender_volume(-15.0f);
  s_relays = 0;
  s_sender_notes = 0;
  s_events = 0;
}

static void test_levels(void) {
  expect_gain("the gain before anything is set", -24.0f);

  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  playback_control_set_volume_percent(100);
  expect_out("Sendspin at 100 %", 0.0f);
  playback_control_set_volume_percent(50);
  expect_out("Sendspin at 50 %", -15.0f);
  playback_control_set_volume_percent(0);
  expect_out("Sendspin at 0 %", -30.0f);

  playback_control_set_volume_db(-15.0f);
  expect_out("web UI at -15 dB", -15.0f);
  expect_relay("a local level", -15.0f);
  playback_control_volume_up();
  expect_out("a button step up", -12.0f);
  expect_relay("a button level", -12.0f);
  playback_control_volume_down();
  expect_out("a button step back down", -15.0f);
  playback_control_set_volume_db(NAN);
  expect_out("not a number", -30.0f);
}

static void test_local_mute(void) {
  reset();
  playback_control_set_muted(true);
  expect_out("muted", MUTE);
  expect_relay("local mute", MUTE);
  expect_int("mute event", s_event, PLAYBACK_EVENT_PAUSED);
  playback_control_set_volume_percent(100);
  expect_out("a level set while muted", MUTE);
  playback_control_set_volume_db(-12.0f);
  expect_out("a web level set while muted", MUTE);
  expect_relay("a web level while muted", MUTE);
  playback_control_set_muted(false);
  expect_out("unmuted at the level set meanwhile", -12.0f);
  expect_relay("local unmute", -12.0f);
  expect_int("unmute event", s_event, PLAYBACK_EVENT_PLAYING);

  playback_control_set_muted(true);
  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  expect_out("a hand-over lifts the mute", -12.0f);
  expect_relay("and the followers' with it", -12.0f);
  expect_db("saved at the hand-over", s_saved_db, -12.0f);
}

static void test_sender_mute(void) {
  reset();
  playback_control_set_sender_volume(MUTE);
  expect_out("the sender's mute", MUTE);
  expect_relay("the sender's mute", MUTE);
  settings_persist_volume();
  expect_db("saved under the sender's mute", s_saved_db, -15.0f);
  // The mute may come ahead of the stream that takes the output
  playback_control_set_source(PLAYBACK_SOURCE_AIRPLAY);
  expect_out("the sender's mute as its stream starts", MUTE);
  expect_int("the sender is not told its own volume", s_sender_notes, 0);

  playback_control_volume_up();
  expect_out("a step up from the sender's mute", -27.0f);
  expect_int("the sender hears of it", s_sender_notes, 1);
  playback_control_set_sender_volume(0.0f);
  expect_out("the sender's full volume", 0.0f);

  playback_control_set_sender_volume(MUTE);
  playback_control_toggle_mute();
  expect_out("the mute button under the sender's mute", 0.0f);
  expect_int("the sender hears of that too", s_sender_notes, 2);

  playback_control_set_muted(true);
  playback_control_set_sender_volume(MUTE);
  playback_control_toggle_mute();
  expect_out("the mute button clears local and sender mute", 0.0f);
  expect_int("the sender hears of the combined mute recovery", s_sender_notes,
             3);

  playback_control_set_volume_db(-15.0f);
  playback_control_set_sender_volume(MUTE);
  playback_control_sender_ended();
  expect_out("the sender's mute ends with its session", -15.0f);
  expect_relay("and the followers' with it", -15.0f);

  playback_control_set_muted(true);
  playback_control_set_sender_volume(-30.0f);
  expect_out("the sender's slider at the bottom keeps a local mute", MUTE);
  playback_control_set_sender_volume(-9.0f);
  expect_out("the sender's volume lifts a local mute", -9.0f);
  expect_relay("for the group too", -9.0f);
}

static void test_group_mute(void) {
  reset();
  playback_control_apply_group_volume(MUTE);
  expect_out("a group mute", MUTE);
  expect_db("the session's level", s_session_db, MUTE);
  expect_int("a group mute raises no event", s_events, 0);

  playback_control_set_muted(true);
  expect_out("a local mute under it", MUTE);
  playback_control_set_muted(false);
  expect_out("a local unmute under it", MUTE);
  playback_control_set_volume_percent(80);
  expect_out("a Sendspin level under it", MUTE);
  playback_control_set_volume_db(-3.0f);
  expect_out("a web level under it", MUTE);
  expect_db("the session's level under it", s_session_db, MUTE);
  expect_int("nothing to tell the sender", s_sender_notes, 0);
  playback_control_volume_up();
  expect_out("a button under it", MUTE);
  playback_control_set_sender_volume(-6.0f);
  expect_out("a sender's level under it", MUTE);
  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  expect_out("a hand-over under it", MUTE);
  expect_db("saved under it", s_saved_db, -6.0f);
  playback_control_apply_group_volume(-12.0f);
  expect_out("a group level", -12.0f);

  playback_control_set_sender_volume(MUTE);
  playback_control_apply_group_volume(-12.0f);
  expect_out("the leader lifts the sender's mute", -12.0f);
  playback_control_set_muted(true);
  playback_control_apply_group_volume(-9.0f);
  expect_out("the leader lifts a local mute", -9.0f);
}

// A Sendspin server addresses one player, so a leader keeps it to itself.
static void test_player(void) {
  reset();
  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  playback_control_set_muted(true);
  expect_int("the local mute emits pause", s_events, 1);
  s_events = 0;
  playback_control_set_player_muted(true);
  playback_control_set_player_muted(false);
  expect_out("a player unmute does not lift local mute", MUTE);
  expect_relay("a player unmute does not clear local mute from the group",
               MUTE);
  expect_int("player mute changes do not emit while locally muted", s_events,
             0);
  playback_control_set_muted(false);
  expect_out("the local unmute restores the level", -15.0f);
  expect_int("the local unmute leaves no network mute",
             playback_control_player_muted(), 0);
  expect_int("the local unmute emits play", s_events, 1);
  s_relays = 0;
  playback_control_set_volume_percent(50);
  playback_control_set_player_muted(true);
  expect_out("a server's mute", MUTE);
  expect_int("reported to the server", playback_control_player_muted(), 1);
  playback_control_set_player_muted(false);
  expect_out("a server's unmute", -15.0f);
  playback_control_set_volume_percent(80);
  playback_control_set_player_muted(true);
  playback_control_set_source(PLAYBACK_SOURCE_NONE);
  s_events = 0;
  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  playback_control_set_player_muted(true);
  expect_int("player mute is ignored outside Sendspin", s_events, 0);
  playback_control_set_volume_db(-9.0f);
  expect_out("a web level under a server's mute", MUTE);
  expect_relay("is still the group's level", -9.0f);
  playback_control_set_player_muted(false);
  playback_control_set_volume_percent(20);
  s_relays = 0;
  playback_control_set_source(PLAYBACK_SOURCE_AIRPLAY);
  expect_int("AirPlay brings the followers up to date", s_relays, 1);
  expect_relay("at the level Sendspin left", -24.0f);
  playback_control_set_source(PLAYBACK_SOURCE_AIRPLAY);
  expect_int("once", s_relays, 1);
}

static void test_stream(playback_source_t source, const float *told) {
  float db;
  reset();
  playback_control_set_stream_volume(source, -21.0f, false);
  expect_out("a stream's level without the output", -15.0f);

  playback_control_set_muted(true);
  playback_control_apply_group_volume(MUTE);
  playback_control_set_source(PLAYBACK_SOURCE_NONE);
  playback_control_set_source(source);
  expect_db("the stream takes the DAC", s_dac_db, -21.0f);
  expect_gain("the stream takes software gain", -21.0f);
  expect_int("a network mute is not its", playback_control_is_muted(), 0);
  expect_int("but still the network's", playback_control_player_muted(), 1);
  playback_control_apply_group_volume(-3.0f);
  expect_db("the leader does not move it", s_dac_db, -21.0f);
  playback_control_set_volume_percent(90);
  expect_db("nor does a Sendspin server", s_dac_db, -21.0f);
  s_events = 0;
  playback_control_set_player_muted(true);
  expect_db("nor its mute", s_dac_db, -21.0f);
  expect_int("nor the amplifier's power", s_events, 0);

  s_relays = 0;
  playback_control_set_volume_db(-6.0f);
  expect_db("the web UI sets the stream", *told, -6.0f);
  expect_db("and its DAC", s_dac_db, -6.0f);
  expect_int("not the group", s_relays, 0);
  expect_int("display", playback_control_get_volume_percent(), 80);
  playback_control_set_stream_volume(source, -6.0f, true);
  expect_db("the stream's mute", s_dac_db, MUTE);
  expect_int("is shown", playback_control_get_active_volume(&db), 1);
  expect_db("with its level", db, -6.0f);

  playback_control_set_source(PLAYBACK_SOURCE_AIRPLAY);
  expect_out("AirPlay gets its own level back", -3.0f);
}

static void test_handover_relay(void) {
  reset();
  playback_control_set_sender_volume(MUTE);
  expect_relay("sender mute reaches followers", MUTE);
  s_relays = 0;
  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  expect_int("Sendspin handover relays sender-mute clearance", s_relays, 1);
  expect_relay("followers hear the restored level", -15.0f);
}

// A level the sender has not been sent yet must not follow a newer one, or
// reach the next session.
static void test_stale_note(void) {
  reset();
  playback_control_set_volume_db(-9.0f);
  playback_control_volume_up();
  expect_int("a local level waits for the sender", s_sender_waiting, 1);
  expect_db("the newest one", (float)s_sender_unit * 30.0f - 30.0f, -6.0f);
  playback_control_set_volume_percent(40);
  expect_int("a Sendspin server's level leaves it", s_sender_waiting, 1);
  playback_control_set_sender_volume(-12.0f);
  expect_int("the sender's own level withdraws it", s_sender_waiting, 0);
  playback_control_set_volume_db(-9.0f);
  playback_control_apply_group_volume(-12.0f);
  expect_int("so does the leader's", s_sender_waiting, 0);
  playback_control_set_volume_db(-9.0f);
  playback_control_sender_ended();
  expect_int("and the end of the session", s_sender_waiting, 0);
  playback_control_set_volume_db(-9.0f);
  playback_control_set_source(PLAYBACK_SOURCE_BLUETOOTH);
  expect_int("and a hand-over", s_sender_waiting, 0);
}

static void test_turn_down(void) {
  reset();
  playback_control_set_stream_volume(PLAYBACK_SOURCE_BLUETOOTH, 0.0f, false);
  playback_control_set_stream_volume(PLAYBACK_SOURCE_USB, 0.0f, false);
  playback_control_turn_down();
  expect_out("turned down", -30.0f);
  playback_control_set_source(PLAYBACK_SOURCE_BLUETOOTH);
  expect_db("Bluetooth turned down", s_dac_db, -30.0f);
  playback_control_set_source(PLAYBACK_SOURCE_USB);
  expect_db("USB turned down", s_dac_db, -30.0f);
}

int main(void) {
  s_level_db = -24.0f;
  playback_control_init();
  test_levels();
  test_local_mute();
  test_sender_mute();
  test_group_mute();
  test_player();
  test_handover_relay();
  test_stream(PLAYBACK_SOURCE_BLUETOOTH, &s_bt_db);
  test_stream(PLAYBACK_SOURCE_USB, &s_usb_db);
  test_stale_note();
  test_turn_down();

  expect_int("the effect lock balances", s_effect_locks, 0);
  if (s_failures) {
    return 1;
  }
  printf("PASS\n");
  return 0;
}
