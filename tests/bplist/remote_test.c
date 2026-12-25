// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* Build the AirPlay 2 remote control plists (event channel) and write one to
 * stdout for the Python runner, which decodes it with plistlib. As in test.c,
 * every smaller output capacity must fail cleanly under the sanitizers.
 *
 *   remote_test archive <group-uuid>
 *   remote_test command <number> <group-uuid>
 *   remote_test volume <0.0-1.0>
 *   remote_test data <length>      {params: {data: bytes 0, 1, 2...}}
 *   remote_test create <stream> <client-uuid>
 *   remote_test empty
 *   remote_test extract            stdin plist: params.data as hex, or "-"
 *
 * data also reads its own output back with bplist_find_nested_data_ref().
 * Its capacity sweep checks only the capacities around the length once the
 * data is long, which is where a length field changes size.
 */
#include "plist.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COMMAND_ID "11111111-2222-4333-8444-555555555555"

typedef struct {
  const char *mode;
  const char *uuid;
  unsigned int command;
  double volume;
  const uint8_t *data;
  size_t data_len;
} request_t;

static size_t build(const request_t *req, uint8_t *out, size_t capacity) {
  if (strcmp(req->mode, "archive") == 0) {
    return bplist_build_group_archive(out, capacity, req->uuid);
  }
  if (strcmp(req->mode, "volume") == 0) {
    return bplist_build_volume_command(out, capacity, req->volume);
  }
  if (strcmp(req->mode, "data") == 0) {
    return bplist_build_command_data(out, capacity, req->data, req->data_len);
  }
  if (strcmp(req->mode, "create") == 0) {
    return bplist_build_session_create(out, capacity, req->command,
                                       "1910A70F-DBC0-4242-AF95-115DB30604E1",
                                       req->uuid);
  }
  if (strcmp(req->mode, "empty") == 0) {
    return bplist_build_empty_dict(out, capacity);
  }
  uint8_t archive[512];
  size_t archive_len =
      bplist_build_group_archive(archive, sizeof(archive), req->uuid);
  if (archive_len == 0) {
    return 0;
  }
  return bplist_build_media_remote_command(out, capacity, req->command,
                                           COMMAND_ID, archive, archive_len);
}

static int extract(void) {
  static uint8_t in[300000];
  size_t len = fread(in, 1, sizeof(in), stdin);
  const uint8_t *data = NULL;
  size_t data_len = 0;
  if (!bplist_find_nested_data_ref(in, len, "params", "data", &data,
                                   &data_len)) {
    puts("-");
    return 0;
  }
  for (size_t i = 0; i < data_len; i++) {
    printf("%02x", data[i]);
  }
  putchar('\n');
  return 0;
}

int main(int argc, char **argv) {
  request_t req = {0};
  uint8_t *data = NULL;
  if (argc == 2 && strcmp(argv[1], "extract") == 0) {
    return extract();
  }
  if (argc == 3 && strcmp(argv[1], "data") == 0) {
    size_t n = strtoul(argv[2], NULL, 10);
    data = malloc(n ? n : 1);
    if (!data) {
      return 1;
    }
    for (size_t i = 0; i < n; i++) {
      data[i] = (uint8_t)(i * 7 + 3);
    }
    req = (request_t){.mode = "data", .data = data, .data_len = n};
  } else if (argc == 4 && strcmp(argv[1], "create") == 0) {
    req = (request_t){.mode = "create",
                      .command = (unsigned int)strtoul(argv[2], NULL, 10),
                      .uuid = argv[3]};
  } else if (argc == 2 && strcmp(argv[1], "empty") == 0) {
    req = (request_t){.mode = "empty"};
  } else if (argc == 3 && strcmp(argv[1], "archive") == 0) {
    req = (request_t){.mode = "archive", .uuid = argv[2]};
  } else if (argc == 4 && strcmp(argv[1], "command") == 0) {
    req = (request_t){.mode = "command",
                      .command = (unsigned int)strtoul(argv[2], NULL, 10),
                      .uuid = argv[3]};
  } else if (argc == 3 && strcmp(argv[1], "volume") == 0) {
    req = (request_t){.mode = "volume", .volume = strtod(argv[2], NULL)};
  } else {
    return 1;
  }

  size_t reference_cap = 4096 + req.data_len;
  uint8_t *reference = malloc(reference_cap);
  if (!reference) {
    return 1;
  }
  size_t length = build(&req, reference, reference_cap);
  if (length == 0) {
    free(reference);
    return 2;
  }
  if (req.data) {
    const uint8_t *found = NULL;
    size_t found_len = 0;
    if (!bplist_find_nested_data_ref(reference, length, "params", "data",
                                     &found, &found_len) ||
        found_len != req.data_len ||
        (found_len && memcmp(found, req.data, found_len) != 0)) {
      fprintf(stderr, "params.data does not read back\n");
      free(reference);
      return 1;
    }
    // Every truncation of the document must be refused, never read past.
    for (size_t cut = 0; cut < length && cut < 4096; cut++) {
      uint8_t *part = malloc(cut ? cut : 1);
      if (!part) {
        free(reference);
        return 1;
      }
      memcpy(part, reference, cut);
      bool refused = !bplist_find_nested_data_ref(part, cut, "params", "data",
                                                  &found, &found_len);
      free(part);
      if (!refused) {
        fprintf(stderr, "truncation at %zu was read\n", cut);
        free(reference);
        return 1;
      }
    }
  }

  for (size_t capacity = 0; capacity <= length + 1; capacity++) {
    if (length > 2048 && capacity > 64 && capacity + 64 < length) {
      capacity = length - 64; // the long data: only around the end
    }
    uint8_t *out = malloc(capacity ? capacity : 1);
    if (!out) {
      free(reference);
      return 1;
    }
    size_t actual = build(&req, out, capacity);
    bool valid = capacity < length
                     ? actual == 0
                     : actual == length && memcmp(out, reference, length) == 0;
    free(out);
    if (!valid) {
      fprintf(stderr, "Wrong result at capacity %zu: %zu (need %zu)\n",
              capacity, actual, length);
      free(reference);
      return 1;
    }
  }

  bool written = fwrite(reference, 1, length, stdout) == length;
  free(reference);
  free(data);
  return written ? 0 : 1;
}
