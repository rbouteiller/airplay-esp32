// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "esp_err.h"
#include "playback_events.h"
#include <stdbool.h>
#include <stdint.h>

/**
 * Source-agnostic playback controller.
 *
 * Routes hardware button actions to the correct backend (AirPlay or
 * Bluetooth) and notifies the remote client of changes.
 *
 * For AirPlay: applies volume/pause locally, then sends DACP commands
 * to the iOS/macOS client so its UI stays in sync.
 *
 * For Bluetooth: sends AVRCP passthrough commands to the source device,
 * which controls playback and sends volume back via absolute volume.
 */

/**
 * Initialize playback control module.
 */
esp_err_t playback_control_init(void);

/**
 * Set the current audio source. Called by main.c when AirPlay or
 * Bluetooth connects/disconnects.
 */
void playback_control_set_source(playback_source_t source);

/**
 * Get the current audio source.
 */
playback_source_t playback_control_get_source(void);

/**
 * Toggle play/pause.
 */
void playback_control_play_pause(void);

/**
 * Increase volume by one step (~3 dB).
 */
void playback_control_volume_up(void);

/**
 * Decrease volume by one step (~3 dB).
 */
void playback_control_volume_down(void);

/**
 * Skip to next track.
 */
void playback_control_next(void);

/**
 * Skip to previous track.
 */
void playback_control_prev(void);

/**
 * Toggle mute/unmute (AirPlay only — mirrors local mute logic from play/pause).
 */
void playback_control_toggle_mute(void);

/**
 * Set the mute state outright rather than toggling it. A group leader takes
 * its followers along.
 */
void playback_control_set_muted(bool muted);

/**
 * The same mute, set by a Sendspin server. It addresses this player alone, so
 * a group leader does not pass it on.
 */
void playback_control_set_player_muted(bool muted);

/**
 * Whether the network sources are muted, by anyone. What Sendspin reports,
 * whichever source has the output.
 */
bool playback_control_player_muted(void);

/**
 * Set the volume in AirPlay dB (-30..0) from this device, as the buttons do:
 * the DAC and the AirPlay session both follow, and the sender is told when it
 * listens. Over Bluetooth or USB it sets that stream's own volume. Not
 * persisted.
 *
 * Muted here or by the group's leader stays muted, and the level is what
 * unmuting restores. The AirPlay sender's mute ends, as its slider moves.
 */
void playback_control_set_volume_db(float db);

/**
 * Apply the volume the AirPlay sender set, in AirPlay dB (below -30, normally
 * -144, is mute). Passed on to the group but not reported back to the sender.
 */
void playback_control_set_sender_volume(float db);

/**
 * The AirPlay session is over, and the sender's mute with it.
 */
void playback_control_sender_ended(void);

/**
 * Set the volume of Bluetooth or USB, in AirPlay dB. The DAC follows only
 * while that source has the output, and gets the level when it takes it. The
 * software gain stays with the source, which writes its own PCM.
 */
void playback_control_set_stream_volume(playback_source_t source, float db,
                                        bool muted);

/**
 * Drop every source to the bottom of the scale at once, for a change that may
 * send the next sound to the wrong driver.
 */
void playback_control_turn_down(void);

/**
 * Apply a level received from the group leader, in AirPlay dB. Nothing is
 * reported to the sender or passed on to other speakers. Below -30 is a mute,
 * which lasts until the leader sends a level, whatever is changed here.
 */
void playback_control_apply_group_volume(float db);

/**
 * Set the volume as a percentage (0..100). Always adjusts the local DAC: the
 * sources that call this carry an absolute volume of their own, rather than
 * the relative steps the buttons send. Not passed on to the group.
 *
 * Muted stays muted; the level is what unmuting restores.
 */
void playback_control_set_volume_percent(int percent);

/**
 * Whether the source that has the output is muted, by anyone.
 */
bool playback_control_is_muted(void);

/**
 * The volume of the source that has the output, in AirPlay dB (-30..0) with
 * mute ignored. @p db may be NULL.
 * @return true if that source is muted
 */
bool playback_control_get_active_volume(float *db);

/**
 * Get the volume of the source that has the output as a percentage (0..100).
 * Returns 0 when muted.
 */
int playback_control_get_volume_percent(void);

/**
 * Get the network sources' volume as a percentage (0..100) with mute ignored,
 * whichever source has the output. A source that
 * reports level and mute as separate fields needs the level on its own.
 */
int playback_control_get_level_percent(void);

/**
 * The software gain, Q15 (0 = silent, 32768 = unity), for outputs whose DAC
 * has no volume control. Follows the device's own level and mute, so it holds
 * for whichever network source is playing, with or without an RTSP connection.
 */
int32_t playback_control_get_volume_q15(void);
