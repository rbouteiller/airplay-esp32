// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "group_protocol.h"

#include <string.h>

// "AGV1", type, 3 reserved, group id, session, seq, centi-dB; little endian
static const uint8_t k_magic[4] = {'A', 'G', 'V', '1'};

static void put_u32(uint8_t *p, uint32_t v) {
  for (int i = 0; i < 4; i++) {
    p[i] = (uint8_t)(v >> (8 * i));
  }
}

static uint32_t get_u32(const uint8_t *p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
         (uint32_t)p[3] << 24;
}

size_t group_msg_encode(const group_msg_t *msg, uint8_t *out, size_t capacity) {
  if (capacity < GROUP_PACKET_LEN || strlen(msg->group_id) != GROUP_ID_LEN) {
    return 0;
  }
  memset(out, 0, GROUP_PACKET_LEN);
  memcpy(out, k_magic, sizeof(k_magic));
  out[4] = (uint8_t)msg->type;
  memcpy(out + 8, msg->group_id, GROUP_ID_LEN);
  put_u32(out + 44, msg->session);
  // The last word holds the sequence (high half) and the level (low half)
  int16_t centi_db = (int16_t)(msg->volume_db * 100.0f);
  put_u32(out + 48, ((uint32_t)msg->seq << 16) | (uint16_t)centi_db);
  return GROUP_PACKET_LEN;
}

bool group_msg_decode(const uint8_t *data, size_t len, group_msg_t *msg) {
  if (len != GROUP_PACKET_LEN || memcmp(data, k_magic, sizeof(k_magic)) != 0 ||
      (data[4] != GROUP_MSG_VOLUME && data[4] != GROUP_MSG_ACK)) {
    return false;
  }
  int16_t centi_db = (int16_t)(get_u32(data + 48) & 0xFFFF);
  if (centi_db > 0 || centi_db < -14400) {
    return false;
  }
  msg->type = (group_msg_type_t)data[4];
  memcpy(msg->group_id, data + 8, GROUP_ID_LEN);
  msg->group_id[GROUP_ID_LEN] = '\0';
  msg->session = get_u32(data + 44);
  msg->seq = (uint16_t)(get_u32(data + 48) >> 16);
  msg->volume_db = (float)centi_db / 100.0f;
  return true;
}

bool group_rx_accept(group_rx_state_t *state, const group_msg_t *msg) {
  if (state->valid && state->session == msg->session &&
      (int16_t)(msg->seq - state->seq) <= 0) {
    return false;
  }
  state->valid = true;
  state->session = msg->session;
  state->seq = msg->seq;
  return true;
}
