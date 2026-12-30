// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// There is no RTSP connection anywhere in here, as when only Sendspin plays,
// and dac_set_volume() does nothing, as on a DAC with no volume control.

#include <stdio.h>

#include "dac.h"
#include "dacp_client.h"
#include "group_volume.h"
#include "playback_control.h"
#include "rtsp_events.h"
#include "rtsp_server.h"
#include "settings.h"

static float s_level_db = -24.0f;
static float s_relay_db = 0.0f;
static float s_dac_db = 0.0f;
static int s_failures;

esp_err_t settings_get_volume(float *volume_db) {
  *volume_db = s_level_db;
  return ESP_OK;
}
esp_err_t settings_set_volume(float volume_db) {
  s_level_db = volume_db;
  return ESP_OK;
}
esp_err_t settings_persist_volume(void) {
  return ESP_OK;
}
void dac_set_volume(float volume_db) {
  s_dac_db = volume_db;
}
void airplay_set_volume(float volume_db) {
  (void)volume_db;
}
void rtsp_server_request_resume(void) {
}
bool rtsp_events_send_command(unsigned int command) {
  (void)command;
  return false;
}
bool rtsp_events_send_volume(double unit_volume) {
  (void)unit_volume;
  return false;
}
void dacp_init(void) {
}
bool dacp_is_active(void) {
  return false;
}

void group_volume_relay(float volume_db) {
  s_relay_db = volume_db;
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
void playback_events_emit(playback_source_t source, playback_event_t event,
                          const playback_event_data_t *data) {
  (void)source;
  (void)event;
  (void)data;
}

static void expect_gain(const char *what, int32_t want) {
  const int32_t got = playback_control_get_volume_q15();
  const int32_t diff = got > want ? got - want : want - got;
  if (diff > 1) {
    printf("FAIL: %s: gain %d, expected %d\n", what, (int)got, (int)want);
    s_failures++;
  }
}

static void expect_relay(const char *what, float want) {
  if (s_relay_db != want) {
    printf("FAIL: %s: relayed %.1f dB, expected %.1f dB\n", what, s_relay_db,
           want);
    s_failures++;
  }
}

int main(void) {
  expect_gain("the default level", 1310); // 20 %, squared

  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  playback_control_set_volume_percent(100);
  expect_gain("Sendspin at 100 %", 32768);
  playback_control_set_volume_percent(50);
  expect_gain("Sendspin at 50 %", 8192);
  playback_control_set_volume_percent(0);
  expect_gain("Sendspin at 0 %", 0);

  playback_control_set_volume_db(-15.0f);
  expect_gain("web UI at -15 dB", 8192);
  expect_relay("a local level", -15.0f);
  playback_control_volume_up();
  expect_gain("a button step up to -12 dB", 11796);
  expect_relay("a button level", -12.0f);
  playback_control_volume_down();
  expect_gain("a button step back down", 8192);

  playback_control_set_muted(true);
  expect_gain("muted", 0);
  expect_relay("local mute", -144.0f);
  playback_control_set_volume_percent(100);
  expect_gain("a level set while muted", 0);
  playback_control_set_volume_db(-12.0f);
  expect_gain("a web level set while muted", 0);
  expect_relay("a web level while muted", -144.0f);
  playback_control_set_muted(false);
  expect_gain("unmuted at the level set meanwhile", 11796);
  expect_relay("local unmute", -12.0f);

  playback_control_set_volume_percent(50);
  playback_control_set_muted(true);
  playback_control_set_source(PLAYBACK_SOURCE_AIRPLAY);
  expect_gain("a hand-over lifts the mute", 8192);

  // What an AirPlay sender does, through rtsp_conn_set_volume(). Its mute is
  // -144, below the bottom of the scale.
  settings_set_volume(-144.0f);
  expect_gain("the sender's mute", 0);
  settings_set_volume(0.0f);
  expect_gain("the sender's full volume", 32768);

  playback_control_apply_group_volume(-144.0f);
  expect_gain("a group mute", 0);
  if (s_dac_db != -144.0f) {
    printf("FAIL: group mute DAC level: got %.1f dB, expected -144.0 dB\n",
           s_dac_db);
    s_failures++;
  }
  playback_control_set_source(PLAYBACK_SOURCE_SENDSPIN);
  if (s_dac_db != -144.0f) {
    printf("FAIL: source hand-over changed group mute: got %.1f dB\n",
           s_dac_db);
    s_failures++;
  }
  playback_control_apply_group_volume(-12.0f);
  expect_gain("a group level", 11796);

  if (s_failures) {
    return 1;
  }
  printf("PASS\n");
  return 0;
}
