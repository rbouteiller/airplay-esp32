// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * Keeps the volume of a speaker group together. The leader, which the sender
 * gives the group's volume to, finds its followers over mDNS and sends each
 * level to them over UDP. Followers acknowledge, which is how the leader knows
 * they are there.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>

#define GROUP_MAX_FOLLOWERS 7

typedef struct {
  int index;
  bool online;   // acknowledged recently
  char ip[16];   // empty until mDNS has an IPv4 address
  char name[65]; // the member's AirPlay name
} group_member_t;

/** Start the task for the configured role; call after mdns_init(). */
void group_volume_init(void);

/** Pass a level on to the followers. No-op unless this speaker leads. */
void group_volume_relay(float volume_db);

/** Copy the followers the leader knows of. Returns how many. */
size_t group_volume_get_members(group_member_t *out, size_t max);
