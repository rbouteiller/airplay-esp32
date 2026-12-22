// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "led.h"

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/timers.h"
#include "playback_events.h"
#include "settings.h"

#if CONFIG_LED_STATUS_GPIO >= 0 || CONFIG_LED_ERROR_GPIO >= 0
#include "driver/ledc.h"
#endif

#include <math.h>

// Convert Kconfig boolean values to C macros
#ifdef CONFIG_LED_STATUS_INVERT
#define LED_STATUS_INVERT_VAL 1
#else
#define LED_STATUS_INVERT_VAL 0
#endif

#ifdef CONFIG_LED_ERROR_INVERT
#define LED_ERROR_INVERT_VAL 1
#else
#define LED_ERROR_INVERT_VAL 0
#endif

static const char *TAG = "led";

// Module-level brightness (0–255), shared across all LED types.
// Loaded from NVS in led_init(); updated by led_set_brightness().
static uint8_t s_brightness = CONFIG_LED_STATUS_BRIGHTNESS;

// ============================================================================
// Configuration helpers - map Kconfig to led_mode_t
// ============================================================================

static led_mode_t get_status_mode_playing(void) {
#if defined(CONFIG_LED_STATUS_PLAYING_VU)
  return LED_VU;
#elif defined(CONFIG_LED_STATUS_PLAYING_BLINK_FAST)
  return LED_BLINK_FAST;
#else
  return LED_STEADY;
#endif
}

static led_mode_t get_status_mode_paused(void) {
#if defined(CONFIG_LED_STATUS_PAUSED_OFF)
  return LED_OFF;
#elif defined(CONFIG_LED_STATUS_PAUSED_STEADY)
  return LED_STEADY;
#elif defined(CONFIG_LED_STATUS_PAUSED_BLINK_SLOW)
  return LED_BLINK_SLOW;
#else
  return LED_BLINK_MEDIUM;
#endif
}

static led_mode_t get_status_mode_standby(void) {
#if defined(CONFIG_LED_STATUS_STANDBY_OFF)
  return LED_OFF;
#elif defined(CONFIG_LED_STATUS_STANDBY_BLINK_MEDIUM)
  return LED_BLINK_MEDIUM;
#else
  return LED_BLINK_SLOW;
#endif
}

static led_mode_t get_rgb_mode_playing(void) {
#if defined(CONFIG_LED_RGB_PLAYING_OFF)
  return LED_OFF;
#elif defined(CONFIG_LED_RGB_PLAYING_STEADY)
  return LED_STEADY;
#else
  return LED_VU;
#endif
}

static led_mode_t get_rgb_mode_paused(void) {
#if defined(CONFIG_LED_RGB_PAUSED_OFF)
  return LED_OFF;
#else
  return LED_STEADY;
#endif
}

static led_mode_t get_rgb_mode_standby(void) {
#if defined(CONFIG_LED_RGB_STANDBY_STEADY)
  return LED_STEADY;
#else
  return LED_OFF;
#endif
}

// ============================================================================
// Status LED (single color via LEDC PWM)
// ============================================================================

#if CONFIG_LED_STATUS_GPIO >= 0

#define STATUS_LED_CHANNEL LEDC_CHANNEL_0
#define STATUS_LED_TIMER   LEDC_TIMER_0

static led_mode_t s_status_mode = LED_OFF;
static TimerHandle_t s_status_timer = NULL;
static bool s_status_on = false;
static uint8_t s_status_duty = CONFIG_LED_STATUS_BRIGHTNESS;

static void status_led_set_duty(uint8_t duty) {
  ledc_set_duty(LEDC_LOW_SPEED_MODE, STATUS_LED_CHANNEL, duty);
  ledc_update_duty(LEDC_LOW_SPEED_MODE, STATUS_LED_CHANNEL);
  ESP_LOGV(TAG, "Status LED duty set to %d", duty);
}

static void status_timer_cb(TimerHandle_t xTimer) {
  (void)xTimer;
  s_status_on = !s_status_on;
  status_led_set_duty(s_status_on ? s_status_duty : 0);
  ESP_LOGD(TAG, "Status LED timer: mode=%d, state=%s", s_status_mode,
           s_status_on ? "ON" : "OFF");

  uint32_t period_ms;
  switch (s_status_mode) {
  case LED_BLINK_SLOW:
    period_ms = s_status_on ? 100 : 2500;
    break;
  case LED_BLINK_MEDIUM:
    period_ms = 500;
    break;
  case LED_BLINK_FAST:
    period_ms = 250;
    break;
  default:
    return;
  }

  TickType_t ticks = pdMS_TO_TICKS(period_ms);
  if (ticks == 0) {
    ticks = 1;
  }
  BaseType_t ret = xTimerChangePeriod(s_status_timer, ticks, 10);
  if (ret != pdPASS) {
    ESP_LOGW(TAG, "Failed to change timer period: %d", ret);
  }
}

static void status_led_init(void) {
  s_status_duty = s_brightness;

  ledc_timer_config_t timer_cfg = {
      .speed_mode = LEDC_LOW_SPEED_MODE,
      .timer_num = STATUS_LED_TIMER,
      .duty_resolution = LEDC_TIMER_8_BIT,
      .freq_hz = 1000,
      .clk_cfg = LEDC_AUTO_CLK,
  };
  if (ledc_timer_config(&timer_cfg) != ESP_OK) {
    ESP_LOGE(TAG, "Status LED timer init failed");
    return;
  }

  ledc_channel_config_t ch_cfg = {
      .speed_mode = LEDC_LOW_SPEED_MODE,
      .channel = STATUS_LED_CHANNEL,
      .timer_sel = STATUS_LED_TIMER,
      .intr_type = LEDC_INTR_DISABLE,
      .gpio_num = CONFIG_LED_STATUS_GPIO,
      .duty = 0,
      .hpoint = 0,
      .flags = {.output_invert = LED_STATUS_INVERT_VAL},
  };
  if (ledc_channel_config(&ch_cfg) != ESP_OK) {
    ESP_LOGE(TAG, "Status LED channel init failed");
    return;
  }

  // Explicitly apply initial duty (off)
  ledc_set_duty(LEDC_LOW_SPEED_MODE, STATUS_LED_CHANNEL, 0);
  ledc_update_duty(LEDC_LOW_SPEED_MODE, STATUS_LED_CHANNEL);

  s_status_timer = xTimerCreate("status_led", pdMS_TO_TICKS(500), pdFALSE, NULL,
                                status_timer_cb);
  if (s_status_timer == NULL) {
    ESP_LOGE(TAG, "Failed to create status LED timer");
    return;
  }

  ESP_LOGI(TAG, "Status LED initialized on GPIO %d", CONFIG_LED_STATUS_GPIO);
}

static void status_led_set_mode(led_mode_t mode) {
  if (mode == s_status_mode) {
    return;
  }
  ESP_LOGD(TAG, "Status LED mode change: %d -> %d", s_status_mode, mode);
  s_status_mode = mode;

  if (s_status_timer && xTimerIsTimerActive(s_status_timer)) {
    BaseType_t ret = xTimerStop(s_status_timer, 10);
    if (ret != pdPASS) {
      ESP_LOGW(TAG, "Failed to stop status LED timer: %d", ret);
    }
  }

  switch (mode) {
  case LED_OFF:
    ESP_LOGD(TAG, "Status LED: OFF");
    status_led_set_duty(0);
    break;
  case LED_STEADY:
    ESP_LOGD(TAG, "Status LED: STEADY (duty=%d)", s_status_duty);
    status_led_set_duty(s_status_duty);
    break;
  case LED_BLINK_SLOW:
  case LED_BLINK_MEDIUM:
  case LED_BLINK_FAST:
    // Reset state and turn LED on for first blink cycle
    s_status_on =
        false; // Will be toggled to true immediately in first timer callback
    if (!s_status_timer) {
      ESP_LOGE(TAG, "Status LED timer not initialized!");
      break;
    }
    BaseType_t ret = xTimerStart(s_status_timer, 10);
    if (ret != pdPASS) {
      ESP_LOGE(TAG, "Failed to start status LED timer: %d", ret);
    } else {
      ESP_LOGD(TAG, "Status LED: BLINK mode %d started", mode);
      // Immediately trigger first state to avoid initial delay
      status_timer_cb(s_status_timer);
    }
    break;
  case LED_VU:
    ESP_LOGD(TAG, "Status LED: VU mode (initial OFF)");
    // Initialize to OFF, will be updated by led_audio_feed()
    status_led_set_duty(0);
    break;
  }
}

static void status_led_set_vu(float norm) {
  if (s_status_mode != LED_VU) {
    return;
  }
  uint8_t duty = (uint8_t)(norm * (float)s_status_duty);
  status_led_set_duty(duty);
}

#else
static void status_led_init(void) {
}
static void status_led_set_mode(led_mode_t mode) {
  (void)mode;
}
static void status_led_set_vu(float norm) {
  (void)norm;
}
#endif

// ============================================================================
// Error LED (simple on/off via LEDC)
// ============================================================================

#if CONFIG_LED_ERROR_GPIO >= 0

#define ERROR_LED_CHANNEL LEDC_CHANNEL_1
#define ERROR_LED_TIMER   LEDC_TIMER_1

static void error_led_init(void) {
  ledc_timer_config_t timer_cfg = {
      .speed_mode = LEDC_LOW_SPEED_MODE,
      .timer_num = ERROR_LED_TIMER,
      .duty_resolution = LEDC_TIMER_8_BIT,
      .freq_hz = 1000,
      .clk_cfg = LEDC_AUTO_CLK,
  };
  if (ledc_timer_config(&timer_cfg) != ESP_OK) {
    ESP_LOGE(TAG, "Error LED timer init failed");
    return;
  }

  ledc_channel_config_t ch_cfg = {
      .speed_mode = LEDC_LOW_SPEED_MODE,
      .channel = ERROR_LED_CHANNEL,
      .timer_sel = ERROR_LED_TIMER,
      .intr_type = LEDC_INTR_DISABLE,
      .gpio_num = CONFIG_LED_ERROR_GPIO,
      .duty = 0,
      .hpoint = 0,
      .flags = {.output_invert = LED_ERROR_INVERT_VAL},
  };
  if (ledc_channel_config(&ch_cfg) != ESP_OK) {
    ESP_LOGE(TAG, "Error LED channel init failed");
    return;
  }

  // Explicitly apply initial duty (off)
  ledc_set_duty(LEDC_LOW_SPEED_MODE, ERROR_LED_CHANNEL, 0);
  ledc_update_duty(LEDC_LOW_SPEED_MODE, ERROR_LED_CHANNEL);

  ESP_LOGI(TAG, "Error LED initialized on GPIO %d", CONFIG_LED_ERROR_GPIO);
}

static void error_led_set(bool on) {
  ledc_set_duty(LEDC_LOW_SPEED_MODE, ERROR_LED_CHANNEL, on ? s_brightness : 0);
  ledc_update_duty(LEDC_LOW_SPEED_MODE, ERROR_LED_CHANNEL);
}

#else
static void error_led_init(void) {
}
static void error_led_set(bool on) {
  (void)on;
}
#endif

// ============================================================================
// RGB LED (WS2812 via led_strip)
// ============================================================================

#if CONFIG_LED_RGB_GPIO >= 0

#include "led_strip.h"

static led_strip_handle_t s_rgb_strip = NULL;
static led_mode_t s_rgb_mode = LED_OFF;

static void rgb_led_set_color(uint8_t r, uint8_t g, uint8_t b);
static void rgb_led_clear(void);

static void rgb_sweep_task(void *arg);

static void rgb_led_init(void) {
  led_strip_config_t strip_cfg = {
      .strip_gpio_num = CONFIG_LED_RGB_GPIO,
      .max_leds = 1,
      .led_model = LED_MODEL_WS2812,
      // This board's LED die order is R-G-B, not the usual WS2812 G-R-B.
      // Verified by a boot-time sweep: asking for red lit green with GRB.
      .color_component_format = LED_STRIP_COLOR_COMPONENT_FMT_RGB,
      .flags.invert_out = false,
  };
  led_strip_rmt_config_t rmt_cfg = {
      .clk_src = RMT_CLK_SRC_DEFAULT,
      .resolution_hz = 10 * 1000 * 1000,
      .flags.with_dma = false,
  };

  if (led_strip_new_rmt_device(&strip_cfg, &rmt_cfg, &s_rgb_strip) != ESP_OK) {
    ESP_LOGE(TAG, "RGB LED init failed");
    s_rgb_strip = NULL;
    return;
  }

  led_strip_clear(s_rgb_strip);
  ESP_LOGI(TAG, "RGB LED initialized on GPIO %d", CONFIG_LED_RGB_GPIO);
  xTaskCreate(rgb_sweep_task, "rgb_sweep", 3072, NULL, 3, NULL);
}

static void rgb_led_set_color(uint8_t r, uint8_t g, uint8_t b) {
  if (!s_rgb_strip) {
    return;
  }
  led_strip_set_pixel(s_rgb_strip, 0, r, g, b);
  led_strip_refresh(s_rgb_strip);
}

static void rgb_led_clear(void) {
  if (!s_rgb_strip) {
    return;
  }
  led_strip_clear(s_rgb_strip);
  led_strip_refresh(s_rgb_strip);
}

static void rgb_led_set_mode(led_mode_t mode) {
  s_rgb_mode = mode;

  switch (mode) {
  case LED_OFF:
    rgb_led_clear();
    break;
  case LED_STEADY: {
    // Color depends on current state - handled by on_playback_event
    break;
  }
  case LED_VU:
    // Handled by led_audio_feed
    break;
  default:
    break;
  }
}

static void rgb_led_set_vu(float norm, float bass_ratio) {
  if (s_rgb_mode != LED_VU || !s_rgb_strip) {
    return;
  }

  (void)bass_ratio;

  if (s_brightness == 0) {
    rgb_led_clear();
    return;
  }

  // The gamma curve is applied once in audio_feed() so both outputs share it.
  uint8_t val = (uint8_t)(norm * (float)s_brightness);
  if (val < 8) {
    val = 8; // keep a faint amber glow during silent passages
  }

  // Amber (255, 90, 0) scaled by val.
  rgb_led_set_color(val, (uint8_t)((uint16_t)val * 90 / 255), 0);
}

#else
static void rgb_led_init(void) {
}
static void rgb_led_set_mode(led_mode_t mode) {
  (void)mode;
}
static void rgb_led_set_color(uint8_t r, uint8_t g, uint8_t b) {
  (void)r;
  (void)g;
  (void)b;
}
static void rgb_led_clear(void) {
}
static void rgb_led_set_vu(float norm, float bass_ratio) {
  (void)norm;
  (void)bass_ratio;
}
#endif

// ============================================================================
// RTSP Event Handler
// ============================================================================

// Pause indicator colour (0x00RRGGBB). Dim green: the dimmest clearly visible
// level after brightness scaling, distinct from standby red and playing amber.
#ifndef LED_RGB_PAUSED_RGB_COLOR
#define LED_RGB_PAUSED_RGB_COLOR 0x003300
#endif

typedef enum {
  STATE_STANDBY,
  STATE_PAUSED,
  STATE_PLAYING,
  STATE_ERROR,
} led_state_t;

static led_state_t s_prev_state = STATE_STANDBY;
static led_state_t s_current_state = STATE_STANDBY;

static uint8_t scale_bright(uint8_t v) {
  return (uint8_t)((uint16_t)v * s_brightness / 255);
}

static void render_state(led_state_t state) {
  switch (state) {
  case STATE_PLAYING:
    status_led_set_mode(get_status_mode_playing());
    rgb_led_set_mode(get_rgb_mode_playing());
    error_led_set(false);
    break;

  case STATE_PAUSED:
    status_led_set_mode(get_status_mode_paused());
    rgb_led_set_mode(get_rgb_mode_paused());
    if (get_rgb_mode_paused() == LED_STEADY) {
      // Dim green pause indicator. Overrides CONFIG_LED_RGB_COLOR_PAUSED (the
      // upstream default 0x000033 is a dark blue that reads as "no reaction");
      // G=0x33 scaled by brightness 60 lands at ~12, the dimmest visible level.
      uint32_t c = LED_RGB_PAUSED_RGB_COLOR;
      rgb_led_set_color(scale_bright((c >> 16) & 0xFF),
                        scale_bright((c >> 8) & 0xFF), scale_bright(c & 0xFF));
    }
    error_led_set(false);
    break;

  case STATE_STANDBY:
    status_led_set_mode(get_status_mode_standby());
    rgb_led_set_mode(get_rgb_mode_standby());
    if (get_rgb_mode_standby() == LED_STEADY) {
#ifdef CONFIG_LED_RGB_COLOR_STANDBY
      uint32_t c = CONFIG_LED_RGB_COLOR_STANDBY;
      rgb_led_set_color(scale_bright((c >> 16) & 0xFF),
                        scale_bright((c >> 8) & 0xFF), scale_bright(c & 0xFF));
#else
      rgb_led_set_color(0, scale_bright(0x11), 0);
#endif
    }
    error_led_set(false);
    break;

  case STATE_ERROR:
#if CONFIG_LED_ERROR_GPIO >= 0
    // Dedicated error LED - turn off status to avoid mixed signals
    status_led_set_mode(LED_OFF);
#else
    // No error LED - use status LED to indicate error
    status_led_set_mode(LED_BLINK_FAST);
#endif
    rgb_led_set_color(scale_bright(0x80), 0, 0);
    error_led_set(true);
    break;
  }
}

static void apply_state(led_state_t state) {
  s_prev_state = s_current_state;
  s_current_state = state;

  ESP_LOGI(TAG, "LED state change: %d -> %d", s_prev_state, state);
  render_state(state);
}

// Boot-time channel probe: RED, GREEN, BLUE, WHITE, 2 s each. Runs after the
// initial standby render and restores it on exit (previously it cleared the
// LED and nothing redrew it, leaving the board dark until the first event).
static void rgb_sweep_task(void *arg) {
  (void)arg;
  static const uint8_t cols[4][3] = {
      {80, 0, 0}, {0, 80, 0}, {0, 0, 80}, {80, 80, 80}};
  static const char *names[4] = {"RED", "GREEN", "BLUE", "WHITE"};
  for (int i = 0; i < 4; i++) {
    rgb_led_set_color(cols[i][0], cols[i][1], cols[i][2]);
    ESP_LOGW(TAG, "SWEEP step %d: ask %s", i + 1, names[i]);
    vTaskDelay(pdMS_TO_TICKS(2000));
  }
  ESP_LOGW(TAG, "SWEEP done, restoring state %d", s_current_state);
  render_state(s_current_state);
  vTaskDelete(NULL);
}

static void on_playback_event(playback_source_t source, playback_event_t event,
                              const playback_event_data_t *data,
                              void *user_data) {
  (void)source;
  ESP_LOGD(TAG, "Playback event: %d", event);
  switch (event) {
  case PLAYBACK_EVENT_CONNECTED:
    apply_state(STATE_PAUSED);
    break;
  case PLAYBACK_EVENT_PLAYING:
    apply_state(STATE_PLAYING);
    break;
  case PLAYBACK_EVENT_PAUSED:
    apply_state(STATE_PAUSED);
    break;
  case PLAYBACK_EVENT_DISCONNECTED:
    apply_state(STATE_STANDBY);
    break;
  case PLAYBACK_EVENT_METADATA:
    break;
  }
}

// ============================================================================
// Audio VU Processing
// ============================================================================

#define SILENCE_THRESH     200
#define UPDATE_INTERVAL_US (1000000 / 30) // ~30 Hz

// VU shaping.  This used to be a hard-coded 200 / 16000 RMS window with a fixed
// ^0.25 curve; both are now tunable so the meter can be matched to the material
// and to the listening level without a reflash.
static int s_vu_floor_db10 = -443; // 200/32768  = -44.3 dBFS
static int s_vu_ceil_db10 = -62;   // 16000/32768 = -6.2 dBFS
static int s_vu_gamma_x100 = 25;   // 0.25
static float s_vu_floor_rms = 200.0f;
static float s_vu_span_rms = 15800.0f;

// tenths of dBFS -> RMS on the int16 scale, plus the derived span
static void vu_recompute(void) {
  s_vu_floor_rms = 32768.0f * powf(10.0f, (float)s_vu_floor_db10 / 200.0f);
  const float ceil_rms = 32768.0f * powf(10.0f, (float)s_vu_ceil_db10 / 200.0f);
  s_vu_span_rms = ceil_rms - s_vu_floor_rms;
  if (s_vu_span_rms < 1.0f) {
    s_vu_span_rms = 1.0f;
  }
}

static int64_t s_last_update_us = 0;

// Sample @p i on the int16 scale, from whichever of the two buffers is set.
static inline int32_t level_at(const int16_t *pcm16, const int32_t *pcm32,
                               size_t i) {
  return pcm16 != NULL ? pcm16[i] : pcm32[i] >> 16;
}

static void audio_feed(const int16_t *pcm16, const int32_t *pcm32,
                       size_t stereo_samples) {
  if (stereo_samples == 0 || s_current_state != STATE_PLAYING) {
    return;
  }

  // Rate limit to ~30 Hz
  int64_t now = esp_timer_get_time();
  if (now - s_last_update_us < UPDATE_INTERVAL_US) {
    return;
  }
  s_last_update_us = now;

  size_t total = stereo_samples * 2;

  // Compute RMS energy
  uint64_t sum_sq = 0;
  for (size_t i = 0; i < total; i++) {
    int32_t s = level_at(pcm16, pcm32, i);
    sum_sq += (uint64_t)(s * s);
  }
  float rms = sqrtf((float)sum_sq / (float)total);

  // Simple bass energy estimate
  uint64_t diff_sum = 0;
  for (size_t i = 2; i < total; i += 2) {
    int32_t d = level_at(pcm16, pcm32, i) - level_at(pcm16, pcm32, i - 2);
    diff_sum += (uint64_t)(d < 0 ? -d : d);
  }
  float high_energy = (float)diff_sum / ((float)total / 2.0f);

  float bass_ratio = 0.0f;
  if (rms > SILENCE_THRESH) {
    bass_ratio = 1.0f - (high_energy / (rms * 2.0f + 1.0f));
    if (bass_ratio < 0.0f) {
      bass_ratio = 0.0f;
    }
    if (bass_ratio > 1.0f) {
      bass_ratio = 1.0f;
    }
  }

  float norm = 0.0f;
  if (rms >= s_vu_floor_rms) {
    norm = (rms - s_vu_floor_rms) / s_vu_span_rms;
    if (norm > 1.0f) {
      norm = 1.0f;
    }
    // The curve used to be baked into each renderer as sqrt(sqrt()); applying
    // it once here keeps the status LED and the RGB strip on the same shaping.
    if (s_vu_gamma_x100 != 100) {
      norm = powf(norm, (float)s_vu_gamma_x100 / 100.0f);
    }
  }

  status_led_set_vu(norm);
  rgb_led_set_vu(norm, bass_ratio);
}

void led_audio_feed(const int16_t *pcm, size_t stereo_samples) {
  audio_feed(pcm, NULL, stereo_samples);
}

void led_audio_feed_q31(const int32_t *pcm, size_t stereo_samples) {
  audio_feed(NULL, pcm, stereo_samples);
}

// ============================================================================
// Public API
// ============================================================================

void led_init(void) {
  ESP_LOGI(TAG, "Initializing LED subsystem");
  ESP_LOGI(TAG, "  Status LED GPIO: %d", CONFIG_LED_STATUS_GPIO);
  ESP_LOGI(TAG, "  Error LED GPIO: %d", CONFIG_LED_ERROR_GPIO);
  ESP_LOGI(TAG, "  RGB LED GPIO: %d", CONFIG_LED_RGB_GPIO);
  ESP_LOGI(TAG, "  LED brightness: %d", CONFIG_LED_STATUS_BRIGHTNESS);

  uint8_t saved;
  if (settings_get_led_brightness(&saved) == ESP_OK) {
    s_brightness = saved;
  }

  if (settings_get_led_vu(&s_vu_floor_db10, &s_vu_ceil_db10, &s_vu_gamma_x100) ==
      ESP_OK) {
    vu_recompute();
  }
  ESP_LOGI(TAG, "  VU shaping: floor %d.%ddBFS, ceiling %d.%ddBFS, gamma %.2f",
           s_vu_floor_db10 / 10, abs(s_vu_floor_db10 % 10), s_vu_ceil_db10 / 10,
           abs(s_vu_ceil_db10 % 10), (double)s_vu_gamma_x100 / 100.0);

  status_led_init();
  error_led_init();
  rgb_led_init();

  playback_events_register(on_playback_event, NULL);

  // Start in standby
  ESP_LOGI(TAG, "Starting in STANDBY state");
  apply_state(STATE_STANDBY);

  ESP_LOGI(TAG, "LED subsystem initialized");
}

esp_err_t led_set_vu_params(int floor_db10, int ceil_db10, int gamma_x100) {
  esp_err_t err = settings_set_led_vu(floor_db10, ceil_db10, gamma_x100);
  if (err != ESP_OK) {
    return err;
  }
  s_vu_floor_db10 = floor_db10;
  s_vu_ceil_db10 = ceil_db10;
  s_vu_gamma_x100 = gamma_x100;
  vu_recompute();
  ESP_LOGI(TAG, "VU shaping: floor %d.%ddBFS, ceiling %d.%ddBFS, gamma %.2f",
           floor_db10 / 10, abs(floor_db10 % 10), ceil_db10 / 10,
           abs(ceil_db10 % 10), (double)gamma_x100 / 100.0);
  return ESP_OK;
}

void led_get_vu_params(int *floor_db10, int *ceil_db10, int *gamma_x100) {
  if (floor_db10) *floor_db10 = s_vu_floor_db10;
  if (ceil_db10) *ceil_db10 = s_vu_ceil_db10;
  if (gamma_x100) *gamma_x100 = s_vu_gamma_x100;
}

void led_set_error(bool error) {
  if (error) {
    if (s_current_state != STATE_ERROR) {
      apply_state(STATE_ERROR);
    } else {
      render_state(STATE_ERROR);
    }
  } else if (s_current_state == STATE_ERROR) {
    apply_state(s_prev_state);
  }
}

esp_err_t led_set_brightness(uint8_t brightness) {
  esp_err_t err = settings_set_led_brightness(brightness);
  if (err != ESP_OK) {
    return err;
  }

  s_brightness = brightness;
#if CONFIG_LED_STATUS_GPIO >= 0
  s_status_duty = brightness;
  if (s_status_mode == LED_STEADY ||
      (s_status_mode >= LED_BLINK_SLOW && s_status_on)) {
    status_led_set_duty(s_status_duty);
  }
#endif
  // Re-render without changing previous/current state history.
  render_state(s_current_state);
  return ESP_OK;
}

uint8_t led_get_brightness(void) {
  return s_brightness;
}
