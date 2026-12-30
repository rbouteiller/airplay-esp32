// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "group_volume.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "esp_log.h"
#include "esp_netif_ip_addr.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "mdns.h"

#include "group_protocol.h"
#include "playback_control.h"
#include "settings.h"
#include "wifi.h"

static const char *TAG = "group_volume";

#define TASK_STACK   4096
#define HEARTBEAT_MS 5000
#define REPEAT_MS    40
#define REPEATS      2
#define ONLINE_US    (16 * 1000000LL)

typedef struct {
  int64_t last_ack_us;
  uint32_t ip; // network order, 0 until known
  int index;
  bool used;
  bool gone; // mDNS dropped it; kept while it still answers
  char name[65];
} member_t;

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static member_t s_members[GROUP_MAX_FOLLOWERS];
static group_msg_t s_state; // leader: the level the followers should have
static TaskHandle_t s_leader_task;
static char s_device_id[18];

static const char *txt_value(const mdns_result_t *r, const char *key) {
  for (size_t i = 0; i < r->txt_count; i++) {
    if (strcmp(r->txt[i].key, key) == 0) {
      return r->txt[i].value;
    }
  }
  return NULL;
}

// Member index from "<group id>+<index>+<pi>", or -1 if it is no follower
static int follower_index(const char *gid) {
  if (!gid || strncmp(gid, s_state.group_id, GROUP_ID_LEN) != 0 ||
      gid[GROUP_ID_LEN] != '+') {
    return -1;
  }
  long index = strtol(gid + GROUP_ID_LEN + 1, NULL, 10);
  return index >= 1 && index <= GROUP_MAX_FOLLOWERS ? (int)index : -1;
}

static bool is_online(const member_t *m, int64_t now) {
  return m->last_ack_us != 0 && now - m->last_ack_us < ONLINE_US;
}

// The browse does not query again before a record expires, and a goodbye may
// be for one interface only, so a member that still answers is kept
static void prune_members(void) {
  int64_t now = esp_timer_get_time();
  portENTER_CRITICAL(&s_lock);
  for (size_t i = 0; i < GROUP_MAX_FOLLOWERS; i++) {
    if (s_members[i].gone && !is_online(&s_members[i], now)) {
      s_members[i].used = false;
    }
  }
  portEXIT_CRITICAL(&s_lock);
}

// Runs in the mDNS task with its lock held: copy and leave
static void browse_notify(mdns_result_t *r) {
  // Sending is IPv4 only, and the IPv6 cache entry expires on its own
  if (!r->instance_name || r->ip_protocol != MDNS_IP_PROTOCOL_V4) {
    return;
  }
  const char *device_id = txt_value(r, "deviceid");
  if (device_id && strcasecmp(device_id, s_device_id) == 0) {
    return;
  }
  int index = follower_index(txt_value(r, "gid"));
  // Gone, or now advertising something other than membership of this group
  bool gone = r->ttl == 0 || (r->txt_count > 0 && index < 0);
  uint32_t ip = 0;
  for (mdns_ip_addr_t *a = r->addr; a; a = a->next) {
    if (a->addr.type == ESP_IPADDR_TYPE_V4) {
      ip = a->addr.u_addr.ip4.addr;
      break;
    }
  }

  bool changed = false;
  portENTER_CRITICAL(&s_lock);
  member_t *m = NULL;
  member_t *free_slot = NULL;
  for (size_t i = 0; i < GROUP_MAX_FOLLOWERS; i++) {
    if (s_members[i].used && strcmp(s_members[i].name, r->instance_name) == 0) {
      m = &s_members[i];
    } else if (!s_members[i].used && !free_slot) {
      free_slot = &s_members[i];
    }
  }
  if (gone) {
    if (m) {
      m->gone = true; // prune_members() decides
    }
  } else if (index > 0) {
    if (!m && free_slot) {
      m = free_slot;
      memset(m, 0, sizeof(*m));
      strlcpy(m->name, r->instance_name, sizeof(m->name));
      m->used = true;
    }
    if (m) {
      changed = m->gone || m->index != index || (ip && m->ip != ip);
      m->gone = false;
      m->index = index;
      if (ip) {
        m->ip = ip;
      }
    }
  } else if (m && ip && m->ip != ip) {
    m->ip = ip; // an address update carries no TXT records
    changed = true;
  }
  portEXIT_CRITICAL(&s_lock);
  prune_members();

  if (changed && s_leader_task) {
    xTaskNotifyGive(s_leader_task); // bring the newcomer up to date
  }
}

static int open_socket(uint16_t port) {
  int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock < 0) {
    return -1;
  }
  struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = htons(port),
      .sin_addr.s_addr = htonl(INADDR_ANY),
  };
  if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    close(sock);
    return -1;
  }
  return sock;
}

static void read_acks(int sock) {
  uint8_t data[GROUP_PACKET_LEN + 1];
  struct sockaddr_in from;
  socklen_t from_len = sizeof(from);
  int n;
  while ((n = recvfrom(sock, data, sizeof(data), MSG_DONTWAIT,
                       (struct sockaddr *)&from, &from_len)) > 0) {
    group_msg_t msg;
    if (group_msg_decode(data, (size_t)n, &msg) && msg.type == GROUP_MSG_ACK &&
        strcmp(msg.group_id, s_state.group_id) == 0) {
      int64_t now = esp_timer_get_time();
      portENTER_CRITICAL(&s_lock);
      for (size_t i = 0; i < GROUP_MAX_FOLLOWERS; i++) {
        if (s_members[i].used && s_members[i].ip == from.sin_addr.s_addr) {
          s_members[i].last_ack_us = now;
        }
      }
      portEXIT_CRITICAL(&s_lock);
    }
    from_len = sizeof(from);
  }
}

static void send_state(int sock) {
  group_msg_t msg;
  uint32_t ips[GROUP_MAX_FOLLOWERS] = {0};
  portENTER_CRITICAL(&s_lock);
  msg = s_state;
  for (size_t i = 0; i < GROUP_MAX_FOLLOWERS; i++) {
    ips[i] = s_members[i].used ? s_members[i].ip : 0;
  }
  portEXIT_CRITICAL(&s_lock);

  uint8_t data[GROUP_PACKET_LEN];
  size_t len = group_msg_encode(&msg, data, sizeof(data));
  for (size_t i = 0; len && i < GROUP_MAX_FOLLOWERS; i++) {
    if (!ips[i]) {
      continue;
    }
    struct sockaddr_in to = {
        .sin_family = AF_INET,
        .sin_port = htons(GROUP_UDP_PORT),
        .sin_addr.s_addr = ips[i],
    };
    (void)sendto(sock, data, len, 0, (struct sockaddr *)&to, sizeof(to));
  }
}

static void leader_task(void *arg) {
  int sock = (int)(intptr_t)arg;
  int repeats = 0;
  while (true) {
    // Woken by a change; otherwise repeat shortly, then settle to a heartbeat
    TickType_t wait = pdMS_TO_TICKS(repeats > 0 ? REPEAT_MS : HEARTBEAT_MS);
    if (ulTaskNotifyTake(pdTRUE, wait) > 0) {
      repeats = REPEATS;
    } else if (repeats > 0) {
      repeats--;
    }
    send_state(sock);
    read_acks(sock);
    prune_members();
  }
}

static void follower_task(void *arg) {
  int sock = (int)(intptr_t)arg;
  group_rx_state_t rx = {0};
  uint8_t data[GROUP_PACKET_LEN + 1];
  while (true) {
    struct sockaddr_in from;
    socklen_t from_len = sizeof(from);
    int n = recvfrom(sock, data, sizeof(data), 0, (struct sockaddr *)&from,
                     &from_len);
    if (n < 0) {
      vTaskDelay(pdMS_TO_TICKS(1000));
      continue;
    }
    group_msg_t msg;
    if (!group_msg_decode(data, (size_t)n, &msg) ||
        msg.type != GROUP_MSG_VOLUME ||
        strcmp(msg.group_id, s_state.group_id) != 0) {
      continue;
    }
    if (group_rx_accept(&rx, &msg)) {
      ESP_LOGD(TAG, "Leader volume %.2f dB", msg.volume_db);
      playback_control_apply_group_volume(msg.volume_db);
    }
    msg.type = GROUP_MSG_ACK;
    size_t len = group_msg_encode(&msg, data, sizeof(data));
    (void)sendto(sock, data, len, 0, (struct sockaddr *)&from, from_len);
  }
}

void group_volume_relay(float volume_db) {
  if (!s_leader_task) {
    return;
  }
  if (volume_db < -144.0f) {
    volume_db = -144.0f;
  } else if (volume_db > 0.0f) {
    volume_db = 0.0f;
  }
  portENTER_CRITICAL(&s_lock);
  s_state.volume_db = volume_db;
  s_state.seq++;
  portEXIT_CRITICAL(&s_lock);
  xTaskNotifyGive(s_leader_task);
}

size_t group_volume_get_members(group_member_t *out, size_t max) {
  member_t copy[GROUP_MAX_FOLLOWERS];
  portENTER_CRITICAL(&s_lock);
  memcpy(copy, s_members, sizeof(copy));
  portEXIT_CRITICAL(&s_lock);

  int64_t now = esp_timer_get_time();
  size_t count = 0;
  for (size_t i = 0; i < GROUP_MAX_FOLLOWERS && count < max; i++) {
    if (!copy[i].used) {
      continue;
    }
    group_member_t *m = &out[count++];
    memset(m, 0, sizeof(*m));
    strlcpy(m->name, copy[i].name, sizeof(m->name));
    if (copy[i].ip) {
      esp_ip4_addr_t ip = {.addr = copy[i].ip};
      snprintf(m->ip, sizeof(m->ip), IPSTR, IP2STR(&ip));
    }
    m->index = copy[i].index;
    m->online = is_online(&copy[i], now);
  }
  return count;
}

void group_volume_init(void) {
  // Grouping is part of the AirPlay 2 advertisement
  if (!settings_airplay_pair_enabled() || settings_airplay_v1()) {
    return;
  }
  bool leader = settings_airplay_pair_leader();
  settings_get_airplay_pair_id(s_state.group_id, sizeof(s_state.group_id));
  wifi_get_mac_str(s_device_id, sizeof(s_device_id));

  int sock = open_socket(leader ? 0 : GROUP_UDP_PORT);
  if (sock < 0) {
    ESP_LOGE(TAG, "No socket, group volume is off");
    return;
  }
  if (leader) {
    s_state.type = GROUP_MSG_VOLUME;
    s_state.session = esp_random();
    s_state.seq = 1;
    float volume_db = -15.0f;
    (void)settings_get_volume(&volume_db);
    s_state.volume_db = volume_db;
  }
  if (xTaskCreate(leader ? leader_task : follower_task, "group_volume",
                  TASK_STACK, (void *)(intptr_t)sock, tskIDLE_PRIORITY + 3,
                  leader ? &s_leader_task : NULL) != pdPASS) {
    ESP_LOGE(TAG, "Failed to create the group volume task");
    close(sock);
    return;
  }
  if (leader && !mdns_browse_new("_airplay", "_tcp", browse_notify)) {
    ESP_LOGE(TAG, "Failed to browse for followers");
  }
}
