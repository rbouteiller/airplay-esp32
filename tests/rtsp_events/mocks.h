// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

static inline void test_log(const char *tag, const char *format, ...) {
  (void)tag;
  (void)format;
}
#define ESP_LOGI test_log
#define ESP_LOGW test_log
void esp_fill_random(void *buf, size_t len);

// strlcpy is missing from older C libraries
size_t test_strlcpy(char *dst, const char *src, size_t size);
#undef strlcpy
#define strlcpy test_strlcpy
#undef strcasestr
#define strcasestr test_strcasestr
char *test_strcasestr(const char *text, const char *find);

// One thread: the test runs the task's loop when it wants it to run.
typedef int portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED 0
#define taskENTER_CRITICAL(mux)      ((void)(mux))
#define taskEXIT_CRITICAL(mux)       ((void)(mux))
#define portMAX_DELAY                0
#define pdTRUE                       1
#define pdPASS                       1
typedef void *TaskHandle_t;
int xTaskCreate(void (*fn)(void *), const char *name, int stack, void *arg,
                int priority, TaskHandle_t *handle);
void xTaskNotifyGive(TaskHandle_t task);
unsigned ulTaskNotifyTake(int clear, int wait);

#undef send
#undef recv
#define send test_send
#define recv test_recv
ssize_t test_send(int sock, const void *data, size_t len, int flags);
ssize_t test_recv(int sock, void *data, size_t len, int flags);

// Encryption that only adds a tag: the test is about who sends what, when.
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
void sodium_memzero(void *p, size_t len);

typedef struct {
  bool event_keys_valid;
  uint8_t event_write_key[32];
  uint8_t event_read_key[32];
} hap_session_t;

int rtsp_event_client_lock(void);
void rtsp_event_client_unlock(void);
bool rtsp_event_client_connected(void);

size_t bplist_build_group_archive(uint8_t *out, size_t capacity,
                                  const char *group_uuid);
size_t bplist_build_media_remote_command(uint8_t *out, size_t capacity,
                                         unsigned int command,
                                         const char *command_id,
                                         const uint8_t *archive,
                                         size_t archive_len);
size_t bplist_build_volume_command(uint8_t *out, size_t capacity,
                                   double volume);
