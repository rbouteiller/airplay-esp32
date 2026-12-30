// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Wire format of the group volume messages. No ESP-IDF dependencies, so it is
 * tested on the host (tests/group_protocol).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GROUP_UDP_PORT   7011
#define GROUP_ID_LEN     36
#define GROUP_PACKET_LEN 52

typedef enum {
  GROUP_MSG_VOLUME = 1, // leader to follower
  GROUP_MSG_ACK = 2,    // follower to leader
} group_msg_type_t;

typedef struct {
  group_msg_type_t type;
  char group_id[GROUP_ID_LEN + 1];
  uint32_t session; // random per leader boot
  uint16_t seq;     // advances with every level change, wraps
  float volume_db;  // AirPlay dB, -144 (mute) to 0
} group_msg_t;

/** Which level a follower applied last. */
typedef struct {
  bool valid;
  uint32_t session;
  uint16_t seq;
} group_rx_state_t;

/** Returns GROUP_PACKET_LEN, or 0 if the buffer is too small. */
size_t group_msg_encode(const group_msg_t *msg, uint8_t *out, size_t capacity);

/** False for anything that is not a well-formed message. */
bool group_msg_decode(const uint8_t *data, size_t len, group_msg_t *msg);

/**
 * True when the message carries a level not yet applied, and records it.
 * Repeats and reordered packets return false, so the leader can resend freely
 * without undoing a level set on the follower itself.
 */
bool group_rx_accept(group_rx_state_t *state, const group_msg_t *msg);
