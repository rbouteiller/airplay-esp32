// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* Host stand-ins for what rtsp_events.c uses of ESP-IDF, libsodium and
 * rtsp_handlers.c. */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef int esp_err_t;

#define ESP_LOGW(tag, fmt, ...) printf("W %s: " fmt "\n", tag, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) printf("I %s: " fmt "\n", tag, ##__VA_ARGS__)

#define MALLOC_CAP_SPIRAM               0
#define MALLOC_CAP_8BIT                 0
#define heap_caps_malloc(size, caps)    malloc(size)
#define heap_caps_calloc(n, size, caps) calloc(n, size)

static inline int64_t esp_timer_get_time(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static inline void esp_fill_random(void *buf, size_t len) {
  memset(buf, 0x5A, len);
}

static inline size_t mock_strlcpy(char *d, const char *s, size_t n) {
  size_t len = strlen(s);
  if (n) {
    size_t c = len < n - 1 ? len : n - 1;
    memcpy(d, s, c);
    d[c] = '\0';
  }
  return len;
}
#undef strlcpy
#define strlcpy                mock_strlcpy
#define sodium_memzero(p, len) memset(p, 0, len)

// "Encryption" that keeps the text and puts key, nonce and length in the tag.
int crypto_aead_chacha20poly1305_ietf_encrypt(
    unsigned char *c, unsigned long long *clen, const unsigned char *m,
    unsigned long long mlen, const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec, const unsigned char *npub,
    const unsigned char *k);
int crypto_aead_chacha20poly1305_ietf_decrypt(
    unsigned char *m, unsigned long long *mlen, unsigned char *nsec,
    const unsigned char *c, unsigned long long clen, const unsigned char *ad,
    unsigned long long adlen, const unsigned char *npub,
    const unsigned char *k);

int rtsp_event_client_lock(void);
void rtsp_event_client_unlock(void);
bool rtsp_event_client_connected(void);
