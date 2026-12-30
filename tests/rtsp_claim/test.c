// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Driver for tests/rtsp_claim/run.py.
//   test claim <request file> <0|1>  prints NONE, SESSION or REMOTE_CONTROL
//   test rcsetup <stream id> <port>  writes the type 130 SETUP answer plist

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "plist.h"
#include "rtsp_claim.h"

static int claim(const char *path, int remote_control_only) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    perror(path);
    return 2;
  }
  static uint8_t buf[65536];
  size_t len = fread(buf, 1, sizeof(buf), f);
  fclose(f);
  // As process_rtsp_buffer() hands it over: NUL-terminated at the boundary.
  uint8_t *msg = malloc(len + 1);
  if (!msg) {
    return 2;
  }
  memcpy(msg, buf, len);
  msg[len] = '\0';
  rtsp_claim_t result = rtsp_request_claim(msg, len, remote_control_only != 0);
  free(msg);
  switch (result) {
  case RTSP_CLAIM_NONE:
    puts("NONE");
    return 0;
  case RTSP_CLAIM_SESSION:
    puts("SESSION");
    return 0;
  case RTSP_CLAIM_REMOTE_CONTROL:
    puts("REMOTE_CONTROL");
    return 0;
  }
  return 2;
}

static int rcsetup(unsigned long stream_id, unsigned long port) {
  uint8_t out[128];
  size_t len = bplist_build_remote_control_stream_setup(
      out, sizeof(out), (uint32_t)stream_id, (uint16_t)port);
  if (len == 0) {
    fputs("builder failed\n", stderr);
    return 1;
  }
  // Every smaller buffer must be refused, not overrun.
  for (size_t cap = 0; cap < len; cap++) {
    uint8_t *small = malloc(cap ? cap : 1);
    if (!small) {
      return 2;
    }
    size_t n = bplist_build_remote_control_stream_setup(
        small, cap, (uint32_t)stream_id, (uint16_t)port);
    free(small);
    if (n != 0 && cap < len) {
      fprintf(stderr, "capacity %zu accepted\n", cap);
      return 1;
    }
  }
  fwrite(out, 1, len, stdout);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[1], "claim") == 0) {
    return claim(argv[2], atoi(argv[3]));
  }
  if (argc == 4 && strcmp(argv[1], "rcsetup") == 0) {
    return rcsetup(strtoul(argv[2], NULL, 10), strtoul(argv[3], NULL, 10));
  }
  fputs("usage: test claim <file> <0|1> | test rcsetup <id> <port>\n", stderr);
  return 2;
}
