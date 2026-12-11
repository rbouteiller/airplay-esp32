/* The TAS57xx biquad designer against coefficients PurePath Console wrote.
 *
 * Each case is a section as captured from a HybridFlow download, at the rate
 * it was designed for, in the numerator-first layout. A match is bit-exact
 * unless the case carries a tolerance, in LSB. */
#include "tas57xx_cram.h"
#include "tas57xx_hf4.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int s_failures;

typedef struct {
  const char *name;
  tas57xx_bq_t bq;
  uint32_t fs;
  int32_t want[TAS57XX_BQ_WORDS];
  int tol;
} capture_t;

#define SHELF_Q 0.70710678f /* PurePath's shelves have no Q: RBJ's S = 1 */

#define PEAK(f, g, qq) \
  {.type = TAS57XX_BQ_PEAKING, .freq_hz = (f), .q = (qq), .gain_db = (g)}

/* HybridFlow 4: pre-DBE bands 1 and 3 (words 220 and 230), and the five
 * post-DBE bands (words 85-105). */
static const capture_t k_captures[] = {
    {"EQ 140 Hz -5.4 dB Q 4.462",
     PEAK(140.0f, -5.4f, 4.462f),
     44100,
     {8378078, -8364201, 8353652, 8364201, -8343124},
     0},
    {"EQ 140 Hz -5.4 dB Q 4.462",
     PEAK(140.0f, -5.4f, 4.462f),
     48000,
     {8378932, -8366303, 8356485, 8366303, -8346810},
     0},
    {"Treble shelf 64 Hz -5 dB",
     {.type = TAS57XX_BQ_HIGH_SHELF,
      .freq_hz = 64.0f,
      .q = SHELF_Q,
      .gain_db = -5.0f},
     44100,
     {4726053, -4690865, 4656197, 8341770, -8295452},
     0},
    {"Treble shelf 64 Hz -5 dB",
     {.type = TAS57XX_BQ_HIGH_SHELF,
      .freq_hz = 64.0f,
      .q = SHELF_Q,
      .gain_db = -5.0f},
     48000,
     {4725338, -4693014, 4661129, 8345575, -8302982},
     0},
    {"EQ 85.8 Hz -4 dB Q 7.904",
     PEAK(85.8f, -4.0f, 7.904f),
     44100,
     {8386883, -8383309, 8380989, 8383309, -8379265},
     0},
    {"EQ 85.8 Hz -4 dB Q 7.904",
     PEAK(85.8f, -4.0f, 7.904f),
     48000,
     {8387023, -8383786, 8381607, 8383786, -8380023},
     0},
    {"EQ 67 Hz -2.8 dB Q 11.679",
     PEAK(67.0f, -2.8f, 11.679f),
     44100,
     {8387663, -8384798, 8382698, 8384798, -8381753},
     0},
    {"EQ 67 Hz -2.8 dB Q 11.679",
     PEAK(67.0f, -2.8f, 11.679f),
     48000,
     {8387739, -8385136, 8383178, 8385136, -8382310},
     0},
    /* A boost: b0 is divided down to 1.0, and the shelf is entered at its
     * half-power point rather than its midpoint. The closed form lands that
     * point 0.0015% away from wherever PurePath's own solver stops: 5 LSB. */
    {"Bass shelf 104.5 Hz +11.8 dB",
     {.type = TAS57XX_BQ_LOW_SHELF,
      .freq_hz = 104.5f,
      .q = SHELF_Q,
      .gain_db = 11.8f},
     44100,
     {8388607, -8220507, 8059013, 8303369, -8219847},
     5},
    {"Bass shelf 104.5 Hz +11.8 dB",
     {.type = TAS57XX_BQ_LOW_SHELF,
      .freq_hz = 104.5f,
      .q = SHELF_Q,
      .gain_db = 11.8f},
     48000,
     {8388607, -8234161, 8085300, 8310295, -8233431},
     5},
    {"Chebyshev high-pass 20 Hz",
     {.type = TAS57XX_BQ_HIGHPASS,
      .subtype = TAS57XX_BQ_SUB_CHEBYSHEV_2,
      .freq_hz = 20.0f},
     44100,
     {7908750, -7908750, 7908750, 8377362, -8366162},
     0},
    {"Chebyshev high-pass 20 Hz",
     {.type = TAS57XX_BQ_HIGHPASS,
      .subtype = TAS57XX_BQ_SUB_CHEBYSHEV_2,
      .freq_hz = 20.0f},
     48000,
     {7909612, -7909612, 7909612, 8378276, -8367983},
     0},
    {"Linkwitz-Riley low-pass 150 Hz",
     {.type = TAS57XX_BQ_LOWPASS,
      .subtype = TAS57XX_BQ_SUB_LINKWITZ_RILEY_2,
      .freq_hz = 150.0f},
     44100,
     {938, 938, 938, 8211220, -8037583},
     0},
    {"Linkwitz-Riley low-pass 150 Hz",
     {.type = TAS57XX_BQ_LOWPASS,
      .subtype = TAS57XX_BQ_SUB_LINKWITZ_RILEY_2,
      .freq_hz = 150.0f},
     48000,
     {793, 793, 793, 8225493, -8065551},
     0},
};

/* Reading a base's EQ back and writing it into a copy must leave every slot
 * holding what it held: that proves each slot is where the map says and that
 * the read and the write agree on the layout. A base writes some slots twice
 * (a zero fill, then the tuning) and a patch rewrites every copy, so the bytes
 * may differ where the last write, which is what the DSP keeps, does not. Then
 * a band moved by hand must land in its own five words and nowhere else. */
static const int k_hf4_words[] = {220, 225, 230, 85, 90, 95, 100, 105};

static bool hf4_same(const uint8_t *a, const uint8_t *b, size_t n, int skip) {
  for (size_t i = 0; i < sizeof(k_hf4_words) / sizeof(k_hf4_words[0]); i++) {
    int32_t x[TAS57XX_BQ_WORDS], y[TAS57XX_BQ_WORDS];
    if (k_hf4_words[i] == skip) {
      continue;
    }
    if (tas57xx_cram_read_image(a, n, k_hf4_words[i], x, TAS57XX_BQ_WORDS) !=
            ESP_OK ||
        tas57xx_cram_read_image(b, n, k_hf4_words[i], y, TAS57XX_BQ_WORDS) !=
            ESP_OK ||
        memcmp(x, y, sizeof(x)) != 0) {
      return false;
    }
  }
  return true;
}

static void check_hf4_base(uint32_t fs) {
  char path[256];
  snprintf(path, sizeof(path), "%s/base-hf4-%u.bin", HF4_BASE_DIR,
           (unsigned)fs);
  FILE *f = fopen(path, "rb");
  if (!f) {
    fprintf(stderr, "FAILED: cannot open %s\n", path);
    s_failures++;
    return;
  }
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  uint8_t *img = malloc((size_t)n), *copy = malloc((size_t)n);
  if (fread(img, 1, (size_t)n, f) != (size_t)n) {
    s_failures++;
  }
  fclose(f);
  memcpy(copy, img, (size_t)n);

  tas57xx_hf4_config_t cfg;
  if (tas57xx_hf4_read(img, (size_t)n, fs, &cfg) != ESP_OK) {
    fprintf(stderr, "FAILED: HF4 read at %u Hz\n", (unsigned)fs);
    s_failures++;
  }
  tas57xx_cram_sink_t sink = {.image = copy, .image_size = (size_t)n};
  if (tas57xx_hf4_apply(&sink, &cfg) != ESP_OK ||
      !hf4_same(img, copy, (size_t)n, -1)) {
    fprintf(stderr, "FAILED: HF4 round trip at %u Hz changed the tuning\n",
            (unsigned)fs);
    s_failures++;
  }

  cfg.post[4] = (tas57xx_bq_t){.type = TAS57XX_BQ_PEAKING,
                               .freq_hz = 40.0f,
                               .q = 2.0f,
                               .gain_db = -3.0f};
  sink = (tas57xx_cram_sink_t){.image = copy, .image_size = (size_t)n};
  if (tas57xx_hf4_apply(&sink, &cfg) != ESP_OK) {
    fprintf(stderr, "FAILED: HF4 edit at %u Hz\n", (unsigned)fs);
    s_failures++;
  }
  int32_t want[TAS57XX_BQ_WORDS], got[TAS57XX_BQ_WORDS];
  tas57xx_bq_pack(&cfg.post[4], fs, TAS57XX_BQ_NUM_FIRST, want);
  tas57xx_cram_read_image(copy, (size_t)n, 105, got, TAS57XX_BQ_WORDS);
  if (memcmp(want, got, sizeof(want)) != 0) {
    fprintf(stderr, "FAILED: HF4 post band 5 at %u Hz not at word 105\n",
            (unsigned)fs);
    s_failures++;
  }
  if (!hf4_same(img, copy, (size_t)n, 105)) {
    fprintf(stderr, "FAILED: HF4 edit at %u Hz moved another band\n",
            (unsigned)fs);
    s_failures++;
  }
  free(img);
  free(copy);
}

int main(void) {
  check_hf4_base(44100);
  check_hf4_base(48000);
  for (size_t i = 0; i < sizeof(k_captures) / sizeof(k_captures[0]); i++) {
    const capture_t *c = &k_captures[i];
    int32_t got[TAS57XX_BQ_WORDS];
    tas57xx_bq_pack(&c->bq, c->fs, TAS57XX_BQ_NUM_FIRST, got);
    for (int k = 0; k < TAS57XX_BQ_WORDS; k++) {
      long diff = (long)got[k] - (long)c->want[k];
      if (diff > c->tol || diff < -c->tol) {
        fprintf(stderr, "FAILED: %s at %u Hz, word %d: %d, want %d\n", c->name,
                (unsigned)c->fs, k, (int)got[k], (int)c->want[k]);
        s_failures++;
      }
    }
  }
  if (s_failures) {
    return 1;
  }
  printf("TAS57xx HF4 bases round-trip; biquad captures: all %zu match\n",
         sizeof(k_captures) / sizeof(k_captures[0]));
  return 0;
}
