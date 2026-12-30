// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "group_protocol.h"

int main(void) {
  group_msg_t in = {.type = GROUP_MSG_VOLUME,
                    .group_id = "6b1f3c2a-8d4e-8f7a-9c35-2e7b1a9d5c40",
                    .session = 0xdeadbeef,
                    .seq = 65535,
                    .volume_db = -18.25f};
  group_msg_t out;
  uint8_t data[GROUP_PACKET_LEN];

  assert(group_msg_encode(&in, data, sizeof(data)) == GROUP_PACKET_LEN);
  assert(group_msg_decode(data, sizeof(data), &out));
  assert(out.type == in.type && !strcmp(out.group_id, in.group_id));
  assert(out.session == in.session && out.seq == in.seq);
  assert(out.volume_db == in.volume_db);

  in.volume_db = -144.0f; // the sender's mute
  group_msg_encode(&in, data, sizeof(data));
  assert(group_msg_decode(data, sizeof(data), &out) &&
         out.volume_db == -144.0f);

  assert(!group_msg_decode(data, sizeof(data) - 1, &out));
  data[0] = 'X';
  assert(!group_msg_decode(data, sizeof(data), &out));
  assert(group_msg_encode(&in, data, sizeof(data) - 1) == 0);

  group_rx_state_t rx = {0};
  out.session = 1;
  out.seq = 65535;
  assert(group_rx_accept(&rx, &out));  // first
  assert(!group_rx_accept(&rx, &out)); // repeat
  out.seq = 0;
  assert(group_rx_accept(&rx, &out)); // wrapped
  out.seq = 65535;
  assert(!group_rx_accept(&rx, &out)); // late
  out.session = 2;
  assert(group_rx_accept(&rx, &out)); // leader restarted

  printf("PASS\n");
  return 0;
}
