// Mutates valid plists and runs every parser entry point over exact-size heap
// buffers, so AddressSanitizer sees any read past the end.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "plist.h"

#define ITERATIONS 300000

static void ignore(const char *s, void *ctx) {
  (void)s;
  (void)ctx;
}

static void run_all(const uint8_t *p, size_t n) {
  uint8_t a[64], b[32], c[32];
  char str[64];
  size_t la = 0, lb = 0, lc = 0, count = 0;
  int64_t i = 0;
  double d = 0;
  bool flag = false;
  bplist_kv_info_t kv[16];
  static const char *const keys[] = {"type", "streams", "shk", "rate", "name"};
  for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
    bplist_find_data(p, n, keys[k], a, sizeof(a), &la);
    bplist_find_data_deep(p, n, keys[k], a, sizeof(a), &la);
    bplist_find_int(p, n, keys[k], &i);
    bplist_find_real(p, n, keys[k], &d);
    bplist_find_string(p, n, keys[k], str, sizeof(str));
    bplist_find_nested_bool(p, n, "params", keys[k], &flag);
    bplist_find_nested_int(p, n, NULL, keys[k], &i);
    bplist_find_nested_string(p, n, "params", keys[k], str, sizeof(str));
  }
  bplist_get_streams_count(p, n, &count);
  for (size_t s = 0; s < 3; s++) {
    bplist_get_stream_info(p, n, s, &i, &la, &lb, &lc);
    bplist_get_stream_kv_info(p, n, s, kv, 16, &count);
  }
  bplist_find_stream_crypto(p, n, 103, a, sizeof(a), &la, b, sizeof(b), &lb, c,
                            sizeof(c), &lc);
  bplist_for_each_string(p, n, ignore, NULL);
}

static uint32_t next(uint32_t *s) {
  *s ^= *s << 13;
  *s ^= *s >> 17;
  *s ^= *s << 5;
  return *s;
}

int main(int argc, char **argv) {
  uint8_t seed[4096];
  uint32_t rng = 0x12345678;
  if (argc != 2) {
    return 2;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f) {
    return 2;
  }
  const size_t len = fread(seed, 1, sizeof(seed), f);
  fclose(f);
  for (int it = 0; it < ITERATIONS; it++) {
    size_t n = len;
    if (next(&rng) % 8 == 0) {
      n = 1 + next(&rng) % len;
    }
    uint8_t *p = malloc(n);
    if (!p) {
      return 2;
    }
    memcpy(p, seed, n);
    for (uint32_t m = it ? 1 + next(&rng) % 6 : 0; m > 0; m--) {
      // Half the hits go to the trailer, where the offsets and counts live
      size_t at = next(&rng) % n;
      if (next(&rng) % 2 && n > 32) {
        at = n - 1 - next(&rng) % 32;
      }
      p[at] = next(&rng) % 3 == 0 ? 0xFF : (uint8_t)next(&rng);
    }
    run_all(p, n);
    free(p);
  }
  puts("PASS: plist fuzz");
  return 0;
}
