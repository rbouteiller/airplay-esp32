// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "led.h"

#include "audio_output.h"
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
// Per-state colours
// ============================================================================
//
// One WS2812 die is the whole display: brightness is spoken for by the meter, so
// colour is the only thing left to hand to the user.  Three states, three
// values.  A stored 0 is a real choice ("keep it dark"), which is exactly why
// the store needs a separate "unset" marker - otherwise a fresh unit would read
// every slot as 0 and never light up.

// Amber: what this board hard-coded for the meter before the colour was
// configurable, so an untouched unit looks exactly as it did.
#define LED_RGB_PLAYING_RGB_COLOR 0xFF5A00
#ifndef LED_RGB_PAUSED_RGB_COLOR
// Dim green: the upstream default 0x000033 is a dark blue that reads as "no
// reaction" on this die, and G=0x33 scaled by brightness 60 lands at ~12, the
// dimmest clearly visible level.
#define LED_RGB_PAUSED_RGB_COLOR 0x003300
#endif

static const char *const k_color_names[LED_COLOR_COUNT] = {"standby", "playing",
                                                           "paused"};
static uint32_t s_col[LED_COLOR_COUNT] = {LED_COLOR_UNSET, LED_COLOR_UNSET,
                                          LED_COLOR_UNSET};

static uint32_t color_default(int slot) {
  switch (slot) {
  case LED_COLOR_PLAYING:
    return LED_RGB_PLAYING_RGB_COLOR;
  case LED_COLOR_PAUSED:
    return LED_RGB_PAUSED_RGB_COLOR;
  case LED_COLOR_STANDBY:
  default:
#ifdef CONFIG_LED_RGB_COLOR_STANDBY
    return CONFIG_LED_RGB_COLOR_STANDBY;
#else
    return 0x800000;
#endif
  }
}

static uint32_t color_resolve(int slot) {
  if (slot < 0 || slot >= LED_COLOR_COUNT) {
    return color_default(LED_COLOR_STANDBY);
  }
  return s_col[slot] == LED_COLOR_UNSET ? color_default(slot) : s_col[slot];
}

// One 0x00RRGGBB scaled by a 0..255 factor, in integer arithmetic.  Routing all
// three states through the same law is what makes a stored #FF5A00 reproduce the
// (255,90,0) this board used to hard-code, rather than something a shade off.
static void color_scale(uint32_t rgb, uint8_t scale, uint8_t *r, uint8_t *g,
                        uint8_t *b) {
  uint32_t v = scale;
  *r = (uint8_t)((((rgb >> 16) & 0xFFu) * v) / 255u);
  *g = (uint8_t)((((rgb >> 8) & 0xFFu) * v) / 255u);
  *b = (uint8_t)(((rgb & 0xFFu) * v) / 255u);
}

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
    // Handled by led_audio_feed. Dark until then, or the last colour some other
    // mode left on the die stays lit (the boot sweep used to strand white here).
    rgb_led_clear();
    break;
  default:
    break;
  }
}

static void rgb_led_set_vu(float norm) {
  if (s_rgb_mode != LED_VU || !s_rgb_strip) {
    return;
  }

  if (s_brightness == 0) {
    rgb_led_clear();
    return;
  }

  // No floor glow: at -30 dBFS the meter is meant to be dark, and the old
  // 8/255 lift kept it visibly lit however far down the needle sat.
  uint8_t val = (uint8_t)(norm * (float)s_brightness);

  // The level is the only thing the meter modulates; the state colour is
  // scaled by it.  A playing colour of 0 therefore keeps the die dark however
  // loud the program is, which is the point of allowing 0 there.
  uint8_t r, g, b;
  color_scale(color_resolve(LED_COLOR_PLAYING), val, &r, &g, &b);
  rgb_led_set_color(r, g, b);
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
static void rgb_led_set_vu(float norm) {
  (void)norm;
}
#endif

// Paint one slot at a fixed level: the standby and paused indicators, which do
// not follow the audio.  Brightness 0 still means dark, same as the meter.
static void paint_solid(int slot) {
  if (s_brightness == 0) {
    rgb_led_clear();
    return;
  }
  uint8_t r, g, b;
  color_scale(color_resolve(slot), s_brightness, &r, &g, &b);
  rgb_led_set_color(r, g, b);
}

// ============================================================================
// RTSP Event Handler
// ============================================================================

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
    // Under the metre movement the colour is applied per frame by
    // rgb_led_set_vu; a plain steady light takes the same slot at full level.
    if (get_rgb_mode_playing() == LED_STEADY) {
      paint_solid(LED_COLOR_PLAYING);
    }
    error_led_set(false);
    break;

  case STATE_PAUSED:
    status_led_set_mode(get_status_mode_paused());
    rgb_led_set_mode(get_rgb_mode_paused());
    if (get_rgb_mode_paused() == LED_STEADY) {
      paint_solid(LED_COLOR_PAUSED);
    }
    error_led_set(false);
    break;

  case STATE_STANDBY:
    status_led_set_mode(get_status_mode_standby());
    rgb_led_set_mode(get_rgb_mode_standby());
    if (get_rgb_mode_standby() == LED_STEADY) {
      paint_solid(LED_COLOR_STANDBY);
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

static void vu_reset(void);

static void apply_state(led_state_t state) {
  s_prev_state = s_current_state;
  s_current_state = state;

  ESP_LOGI(TAG, "LED state change: %d -> %d", s_prev_state, state);
  // Any state change puts the needle back at rest; a stream that starts later
  // must not inherit the position of the one before it.
  vu_reset();
  render_state(state);
}

// Boot-time channel probe: RED, GREEN, BLUE, WHITE, 2 s each. It doubles as a
// liveness marker - a board frozen on one colour hung somewhere after that
// step, and a board that never lights up at all hung before the strip was
// up, so the colour it is stuck on says how far the boot got.
static void rgb_sweep_task(void *arg) {
  (void)arg;
  static const uint8_t cols[4][3] = {
      {80, 0, 0}, {0, 80, 0}, {0, 0, 80}, {80, 80, 80}};
  static const char *names[4] = {"RED", "GREEN", "BLUE", "WHITE"};
  ESP_LOGW(TAG, "SWEEP start at %lld ms", esp_timer_get_time() / 1000);
  vTaskDelay(pdMS_TO_TICKS(500)); // dark beat, so "never lit" is unambiguous
  for (int i = 0; i < 4; i++) {
    rgb_led_set_color(cols[i][0], cols[i][1], cols[i][2]);
    ESP_LOGW(TAG, "SWEEP step %d/4 %s at %lld ms", i + 1, names[i],
             esp_timer_get_time() / 1000);
    vTaskDelay(pdMS_TO_TICKS(2000));
  }
  ESP_LOGW(TAG, "SWEEP done at %lld ms, restoring state %d",
           esp_timer_get_time() / 1000, s_current_state);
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

#define UPDATE_INTERVAL_US (1000000 / 60) // ~60 Hz

// The meter follows the broadcast VU convention (IEC 60268-17 / ASA C16.5):
//
//   detector    average-reading, like the moving-coil movement it emulates.
//               A VU movement responds to the mean of the rectified signal,
//               not to RMS, and is calibrated so a sine reads its own RMS -
//               that is what makes 0 dBFS mean "a full-scale sine".  For a
//               sine, mean|x| = (2/pi)A and RMS = A/sqrt(2), so multiplying
//               the mean by (pi/2)/sqrt(2) = 1.1107 puts it back on the RMS
//               scale.  Music reads 1-3 dB low, which is what a real VU does.
//   scale       straight dB between the floor and the ceiling; the VU scale is
//               a dB scale, one dB per dB all the way up.
//   ballistics  a single second-order movement: 300 ms to 99 % of a step with
//               1-1.5 % overshoot, identical going up and coming down.  A
//               needle has no separate attack and release, so neither has this.
//   weighting   flat is what the standard specifies and it is why a flat meter
//               on music is driven almost entirely by the bass (music carries
//               10-20 dB more energy below 200 Hz than above 2 kHz).  K and A
//               are offered for a meter that follows the mids instead.
#define VU_DAMPING    0.82f      // zeta, 1.1 % overshoot
#define VU_NATURAL_HZ 2.19f      // 13.76 rad/s, sized for t99 = 300 ms at zeta 0.82
#define VU_SINE_CAL   1.1107207f // (pi/2) / sqrt(2)
#define VU_TWO_PI     6.283185307f
#define VU_DT_MAX     0.05f      // never integrate more than one 50 ms step

// Peak presets.  A 5 ms pole settles inside a single 60 Hz frame, so their
// rise is effectively instant; what tells PPM from FAST is the fall.  PPM
// falls at a constant dB/s - a moving-coil PPM is dragged down by a motor, it
// does not decay exponentially - while FAST simply follows the peak.
#define PPM_RISE_TAU_S    0.005f
#define PPM_FALL_DB_PER_S 13.3f // EBU Type II: 20 dB in 1.5 s

// -30 dBFS dark, 0 dBFS full: the floor is the level the player bottoms out at
// and the ceiling is digital full scale, fixed, in led.h.
#define VU_FLOOR_DB10_DEFAULT -300
#define VU_WEIGHT_DEFAULT     LED_VU_WEIGHT_K
#define VU_BALL_DEFAULT       LED_VU_BALLISTICS_VU

static int s_vu_floor_db10 = VU_FLOOR_DB10_DEFAULT;
// The weighting the user picked, kept even while a peak preset is in force so
// switching back to the VU movement restores it.
static int s_vu_weight_pref = VU_WEIGHT_DEFAULT;
// What the meter is actually running: the preference under VU, flat otherwise.
static int s_vu_weight = VU_WEIGHT_DEFAULT;
static int s_vu_ballistics = VU_BALL_DEFAULT;
static float s_vu_floor_db = -30.0f;
static float s_vu_span_db = 30.0f;

// Movement state: the two integrators of a topology-preserving state variable
// filter.  One filter serves both directions, which is what makes the rise and
// the fall symmetric.
static float s_vu_ic1 = 0.0f;
static float s_vu_ic2 = 0.0f;

// The peak presets do not share that filter: they keep the largest |sample| of
// the update window and a plain position, because their fall is not a filter.
static int32_t s_vu_peak = 0;
static float s_vu_y = 0.0f;

// ============================================================================
// Level weighting
// ============================================================================
//
//   K  ITU-R BS.1770: +4 dB high shelf at 1682 Hz (Q 0.707) into a 38 Hz high
//      pass (Q 0.5).  Relative to 1 kHz: -5.6 dB at 40 Hz, -1.1 dB at 100 Hz,
//      +3.1 dB at 2 kHz, +4.0 dB above 4 kHz.
//   A  IEC 61672 A-weighting from its analytic poles: -34.5 dB at 40 Hz,
//      -19.1 dB at 100 Hz, 0 dB at 1 kHz, +1.2 dB at 2 kHz, -2.5 dB at 10 kHz.
//      A mid/high meter: bass-only passages fall below a -30 dBFS floor.
//
// Both are normalised to 0 dB at 1 kHz so a full-scale sine still tops the meter
// out and the floor/ceiling numbers keep meaning what they say.
typedef struct {
  // Design values, kept so the response can still be evaluated in float.
  float b0, b1, b2, a1, a2;
  // The same coefficients in Q28, which is what the per-sample path runs on.
  // Q30 does not fit: the shelf's b1 is -2.41 and int32 tops out at 8.0 in
  // Q28 terms.  Q28 still resolves 1e-8, four orders finer than the corner
  // frequencies need.
  int32_t qb0, qb1, qb2, qa1, qa2;
  // State carries VU_Q_STATE extra bits below one int16 LSB.  It has to: the
  // K high pass sits at 38 Hz, where 1 + a1 + a2 is 3e-5, so anything
  // quantised inside its recursion is multiplied by ~33000 on the way to the
  // rectifier.  At plain LSB resolution that quantisation shows up as a DC
  // offset worth more than a decibel; 14 extra bits put it at 1e-4 dB (the
  // measured worst case over 40 Hz - 12 kHz is 0.001 dB against float).
  int64_t z1, z2;
} vu_biquad_t;

#define VU_Q 28
#define VU_Q_STATE 14
#define VU_Q_ONE 268435456.0f // 2^28

#define VU_MAX_SECTIONS 4
static vu_biquad_t s_vu_eq[VU_MAX_SECTIONS];
static int s_vu_sections = 0;
static uint32_t s_vu_eq_fs = 0;
static int s_vu_eq_weight = -1;

static inline int32_t vu_q28(float v) {
  return (int32_t)lrintf(v * VU_Q_ONE);
}

static inline int64_t vu_round(int64_t v, int shift) {
  return (v + ((int64_t)1 << (shift - 1))) >> shift;
}

// One section of the weighting: sample scale in, sample scale out, Q28
// coefficients, state at VU_Q_STATE.  The C5 has no FPU, so every float
// operation in this loop was a libgcc soft-float call: the two K sections
// measured as 18% of the core, the four A sections as 34%.  Integer
// multiplies are hardware, which is the whole cost of the meter now.
//
// Rounding shifts, not truncating ones: a bias here lands straight on the
// meter reading once the recursion amplifies it.
static inline int32_t vu_biquad(vu_biquad_t *q, int32_t x) {
  const int64_t y = vu_round((int64_t)q->qb0 * x, VU_Q - VU_Q_STATE) + q->z1;
  q->z1 = vu_round((int64_t)q->qb1 * x, VU_Q - VU_Q_STATE) -
          (((int64_t)q->qa1 * y) >> VU_Q) + q->z2;
  q->z2 = vu_round((int64_t)q->qb2 * x, VU_Q - VU_Q_STATE) -
          (((int64_t)q->qa2 * y) >> VU_Q);
  return (int32_t)vu_round(y, VU_Q_STATE);
}

// RBJ high shelf.
static void vu_design_highshelf(vu_biquad_t *q, float fs, float f0,
                                float gain_db, float qs) {
  const float A = powf(10.0f, gain_db / 40.0f);
  const float w0 = VU_TWO_PI * f0 / fs;
  const float cw = cosf(w0), sw = sinf(w0);
  const float alpha = sw / (2.0f * qs);
  const float beta = 2.0f * sqrtf(A) * alpha;
  const float a0 = (A + 1.0f) - (A - 1.0f) * cw + beta;
  q->b0 = A * ((A + 1.0f) + (A - 1.0f) * cw + beta) / a0;
  q->b1 = -2.0f * A * ((A - 1.0f) + (A + 1.0f) * cw) / a0;
  q->b2 = A * ((A + 1.0f) + (A - 1.0f) * cw - beta) / a0;
  q->a1 = 2.0f * ((A - 1.0f) - (A + 1.0f) * cw) / a0;
  q->a2 = ((A + 1.0f) - (A - 1.0f) * cw - beta) / a0;
  q->z1 = q->z2 = 0;
}

// RBJ high pass.
static void vu_design_highpass(vu_biquad_t *q, float fs, float f0, float qs) {
  const float w0 = VU_TWO_PI * f0 / fs;
  const float cw = cosf(w0), sw = sinf(w0);
  const float alpha = sw / (2.0f * qs);
  const float a0 = 1.0f + alpha;
  q->b0 = (1.0f + cw) * 0.5f / a0;
  q->b1 = -(1.0f + cw) / a0;
  q->b2 = q->b0;
  q->a1 = -2.0f * cw / a0;
  q->a2 = (1.0f - alpha) / a0;
  q->z1 = q->z2 = 0;
}

// Real analog pole(s) (rad/s) with @p zeros zeros at the origin, mapped by the
// bilinear transform.  That is exactly the shape the A-weighting poles come in:
// 129.4 and 76655 occur twice, 676.7 and 4636 once.
static void vu_design_apole(vu_biquad_t *q, float fs, float pole_rad, int zeros,
                            int poles) {
  const float k = pole_rad / (2.0f * fs);
  const float zp = (1.0f - k) / (1.0f + k);
  q->a1 = (poles == 2) ? -2.0f * zp : -zp;
  q->a2 = (poles == 2) ? zp * zp : 0.0f;
  if (zeros == 2) {
    q->b0 = 1.0f;
    q->b1 = -2.0f;
    q->b2 = 1.0f;
  } else if (zeros == 1) {
    q->b0 = 1.0f;
    q->b1 = -1.0f;
    q->b2 = 0.0f;
  } else {
    // Section with more poles than zeros: the bilinear transform leaves one
    // double zero at Nyquist per extra pole, and dropping it costs the whole
    // 16 kHz skirt (-1 dB instead of -13 dB).
    q->b0 = 1.0f;
    q->b1 = (poles == 2) ? 2.0f : 1.0f;
    q->b2 = (poles == 2) ? 1.0f : 0.0f;
  }
  q->z1 = q->z2 = 0;
}

static float vu_eq_gain_at(float fs, float f) {
  const float w = VU_TWO_PI * f / fs;
  const float c1 = cosf(w), s1 = -sinf(w);
  const float c2 = cosf(2.0f * w), s2 = -sinf(2.0f * w);
  float mag = 1.0f;
  for (int i = 0; i < s_vu_sections; i++) {
    const vu_biquad_t *q = &s_vu_eq[i];
    const float nr = q->b0 + q->b1 * c1 + q->b2 * c2;
    const float ni = q->b1 * s1 + q->b2 * s2;
    const float dr = 1.0f + q->a1 * c1 + q->a2 * c2;
    const float di = q->a1 * s1 + q->a2 * s2;
    mag *= sqrtf((nr * nr + ni * ni) / (dr * dr + di * di));
  }
  return mag;
}

static const char *const k_weight_names[] = {"flat", "K", "A"};
static const char *const k_ballistics_names[] = {"VU", "PPM", "fast"};

static void vu_eq_design(uint32_t fs) {
  if (fs < 8000) {
    fs = 44100; // output rate not known yet
  }
  s_vu_sections = 0;
  s_vu_eq_fs = fs;
  s_vu_eq_weight = s_vu_weight;

  if (s_vu_weight == LED_VU_WEIGHT_K) {
    vu_design_highshelf(&s_vu_eq[0], (float)fs, 1681.974f, 3.999843f, 0.7071752f);
    vu_design_highpass(&s_vu_eq[1], (float)fs, 38.13547f, 0.5003270f);
    s_vu_sections = 2;
  } else if (s_vu_weight == LED_VU_WEIGHT_A) {
    // s^4 / ((s + 129.4)^2 (s + 676.7) (s + 4636) (s + 76655)^2), split so that
    // no section carries more than two zeros.
    vu_design_apole(&s_vu_eq[0], (float)fs, 129.4f, 2, 2);
    vu_design_apole(&s_vu_eq[1], (float)fs, 676.7f, 1, 1);
    vu_design_apole(&s_vu_eq[2], (float)fs, 4636.0f, 1, 1);
    vu_design_apole(&s_vu_eq[3], (float)fs, 76655.0f, 0, 2);
    s_vu_sections = 4;
  }

  if (s_vu_sections > 0) {
    const float g = vu_eq_gain_at((float)fs, 1000.0f);
    if (g > 0.0f && isfinite(g)) {
      // Every section carries the same numerator scale, so the cascade ends up
      // g^n louder: take the n-th root, or 1 kHz lands 0.44 dB (n=2) low.
      const float inv = powf(g, -1.0f / (float)s_vu_sections);
      for (int i = 0; i < s_vu_sections; i++) {
        s_vu_eq[i].b0 *= inv;
        s_vu_eq[i].b1 *= inv;
        s_vu_eq[i].b2 *= inv;
      }
    }
  }
  for (int i = 0; i < s_vu_sections; i++) {
    vu_biquad_t *q = &s_vu_eq[i];
    q->qb0 = vu_q28(q->b0);
    q->qb1 = vu_q28(q->b1);
    q->qb2 = vu_q28(q->b2);
    q->qa1 = vu_q28(q->a1);
    q->qa2 = vu_q28(q->a2);
    q->z1 = q->z2 = 0;
  }

  ESP_LOGI(TAG, "VU weighting %s at %u Hz: %d section(s), Q%d",
           k_weight_names[s_vu_weight], (unsigned)fs, s_vu_sections, VU_Q);
}

// Rectified average accumulated between updates, so the welded window is the
// whole update period rather than whichever single buffer landed last.
static int64_t s_vu_acc = 0;
static uint32_t s_vu_acc_n = 0;

static void vu_recompute(void) {
  s_vu_floor_db = (float)s_vu_floor_db10 / 10.0f;
  const float span = (float)(LED_VU_CEIL_DB10 - s_vu_floor_db10) / 10.0f;
  s_vu_span_db = span > 0.5f ? span : 0.5f;
}

// Put the needle back at rest: called on every playback state change so a new
// stream does not start from the previous one's leftover position.
static void vu_reset(void) {
  s_vu_ic1 = 0.0f;
  s_vu_ic2 = 0.0f;
  s_vu_peak = 0;
  s_vu_y = 0.0f;
  s_vu_acc = 0;
  s_vu_acc_n = 0;
  for (int i = 0; i < s_vu_sections; i++) {
    s_vu_eq[i].z1 = 0;
    s_vu_eq[i].z2 = 0;
  }
}

static int64_t s_last_update_us = 0;

// Last values painted, readable over /api/led/vu so the scale can be checked
// without a scope on the die.
static float s_vu_shown = 0.0f;
static float s_vu_shown_db = -100.0f;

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

  if (s_vu_ballistics != LED_VU_BALLISTICS_VU) {
    // Peak presets read the louder channel, not the channel average: an
    // out-of-phase stereo pair averages to nothing, and a peak meter that reads
    // nothing on a loud record is broken.  Flat by construction - the weighting
    // preference is not applied, so there is no filter to run either.
    for (size_t i = 0; i < stereo_samples; i++) {
      int32_t a = level_at(pcm16, pcm32, 2 * i);
      int32_t b = level_at(pcm16, pcm32, 2 * i + 1);
      a = a < 0 ? -a : a;
      b = b < 0 ? -b : b;
      const int32_t v = a > b ? a : b;
      if (v > s_vu_peak) {
        s_vu_peak = v;
      }
    }
  } else if (s_vu_weight != LED_VU_WEIGHT_FLAT) {
    const uint32_t fs = audio_output_get_sample_rate();
    if (s_vu_sections == 0 || s_vu_eq_fs != fs || s_vu_eq_weight != s_vu_weight) {
      vu_eq_design(fs);
    }
    for (size_t i = 0; i < stereo_samples; i++) {
      // Weighted on the channel average: one filter instead of two, and phase
      // cancellation only shows up on content that is not mono compatible.
      int32_t m = (level_at(pcm16, pcm32, 2 * i) +
                   level_at(pcm16, pcm32, 2 * i + 1)) >>
                  1;
      for (int sec = 0; sec < s_vu_sections; sec++) {
        m = vu_biquad(&s_vu_eq[sec], m);
      }
      s_vu_acc += (m < 0 ? -m : m);
    }
    s_vu_acc_n += (uint32_t)stereo_samples;
  } else {
    const size_t total = stereo_samples * 2;
    for (size_t i = 0; i < total; i++) {
      const int32_t v = level_at(pcm16, pcm32, i);
      s_vu_acc += (v < 0 ? -v : v);
    }
    s_vu_acc_n += (uint32_t)total;
  }

  const int64_t now = esp_timer_get_time();
  const int64_t elapsed = now - s_last_update_us;
  if (elapsed < UPDATE_INTERVAL_US) {
    return;
  }
  s_last_update_us = now;

  float level;
  if (s_vu_ballistics != LED_VU_BALLISTICS_VU) {
    // No sine calibration here: VU_SINE_CAL exists to put a rectified average
    // back on the RMS scale, and a peak is already the peak.
    level = (float)s_vu_peak / 32768.0f;
    s_vu_peak = 0;
  } else {
    // One division per update instead of one per sample: the accumulator now
    // holds int16-scale sums.
    const float mean = s_vu_acc_n
                           ? (float)s_vu_acc / ((float)s_vu_acc_n * 32768.0f)
                           : 0.0f;
    s_vu_acc = 0;
    s_vu_acc_n = 0;
    // A full-scale sine reads its own RMS here - 0.707, or -3.01 dBFS - which
    // is what an average-reading VU does and why this preset sits a few dB
    // below the peak presets on the same programme.
    level = mean * VU_SINE_CAL;
  }

  const float db = level > 1e-5f ? 20.0f * log10f(level) : -100.0f;
  float target = (db - s_vu_floor_db) / s_vu_span_db;
  target = target < 0.0f ? 0.0f : (target > 1.0f ? 1.0f : target);

  // Movement.  The coefficients come from the measured dt, so a late update
  // bends the response no more than a prompt one would.
  float dt = (float)elapsed / 1000000.0f;
  if (dt > VU_DT_MAX) {
    dt = VU_DT_MAX;
  }

  float shown;
  switch (s_vu_ballistics) {
  case LED_VU_BALLISTICS_PPM:
    if (target > s_vu_y) {
      // One pole, 5 ms: a step is followed inside a single 60 Hz frame.
      const float k = 1.0f - expf(-dt / PPM_RISE_TAU_S);
      s_vu_y += (target - s_vu_y) * k;
    } else {
      // Constant dB/s, and it never falls past the level that is playing: the
      // slide is the movement, not the reading.
      s_vu_y -= (PPM_FALL_DB_PER_S / s_vu_span_db) * dt;
      if (s_vu_y < target) {
        s_vu_y = target;
      }
    }
    shown = s_vu_y;
    break;

  case LED_VU_BALLISTICS_FAST:
    s_vu_y = target;
    shown = target;
    break;

  case LED_VU_BALLISTICS_VU:
  default:
    // TPT state variable filter: g = tan(pi*fc*T), the half-angle prewarp the
    // bilinear transform needs.  Feeding it tan(2*pi*fc*T) instead doubles the
    // corner and turns a 300 ms movement into a 133 ms one.
    {
      const float g = tanf(VU_TWO_PI * VU_NATURAL_HZ * dt * 0.5f);
      const float k = 2.0f * VU_DAMPING;
      const float a1 = 1.0f / (1.0f + g * (g + k));
      const float a2 = g * a1;
      const float a3 = g * a2;
      const float v3 = target - s_vu_ic2;
      const float v1 = a1 * s_vu_ic1 + a2 * v3;
      const float v2 = s_vu_ic2 + a2 * s_vu_ic1 + a3 * v3;
      s_vu_ic1 = 2.0f * v1 - s_vu_ic1;
      s_vu_ic2 = 2.0f * v2 - s_vu_ic2;
      // The legal 1.1 % overshoot lives inside the movement.
      shown = s_vu_ic2;
    }
    break;
  }

  // What is shown is clamped because the renderers scale the position straight
  // into a duty.
  if (!(shown > 0.0f)) { // also catches NaN
    shown = 0.0f;
  } else if (shown > 1.0f) {
    shown = 1.0f;
  }

  s_vu_shown = shown;
  s_vu_shown_db = db;
  status_led_set_vu(shown);
  rgb_led_set_vu(shown);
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

  uint32_t cols[LED_COLOR_COUNT];
  if (settings_get_led_colors(cols) == ESP_OK) {
    for (int i = 0; i < LED_COLOR_COUNT; i++) {
      s_col[i] = cols[i];
    }
  }
  for (int i = 0; i < LED_COLOR_COUNT; i++) {
    if (s_col[i] == LED_COLOR_UNSET) {
      ESP_LOGI(TAG, "  RGB %s: %06X (default)", k_color_names[i],
               (unsigned)color_default(i));
    } else if (s_col[i] == 0) {
      ESP_LOGI(TAG, "  RGB %s: 0 (dark)", k_color_names[i]);
    } else {
      ESP_LOGI(TAG, "  RGB %s: %06X", k_color_names[i], (unsigned)s_col[i]);
    }
  }

  if (settings_get_led_vu(&s_vu_floor_db10, &s_vu_weight_pref,
                          &s_vu_ballistics) == ESP_OK) {
    // One-time migration: -44.3 dBFS was the floor of the old linear-RMS law,
    // whose ceiling went with it.  Under the dB law it means nothing sensible,
    // so a unit still holding it moves to the -30 dBFS VU scale.  A stored
    // ceiling needs no migration - it is not read any more.
    if (s_vu_floor_db10 == -443) {
      s_vu_floor_db10 = VU_FLOOR_DB10_DEFAULT;
      settings_set_led_vu(s_vu_floor_db10, s_vu_weight_pref, s_vu_ballistics);
      ESP_LOGW(TAG, "VU: migrated the legacy -44.3 dBFS floor to %d",
               VU_FLOOR_DB10_DEFAULT);
    }
    vu_recompute();
  }
  if (s_vu_weight_pref < 0 || s_vu_weight_pref >= LED_VU_WEIGHT_COUNT) {
    s_vu_weight_pref = VU_WEIGHT_DEFAULT;
  }
  if (s_vu_ballistics < 0 || s_vu_ballistics >= LED_VU_BALLISTICS_COUNT) {
    s_vu_ballistics = VU_BALL_DEFAULT;
  }
  // The peak presets read flat, so the stored preference only takes effect
  // under the VU movement.  It stays in NVS either way.
  s_vu_weight = s_vu_ballistics == LED_VU_BALLISTICS_VU ? s_vu_weight_pref
                                                        : LED_VU_WEIGHT_FLAT;

  ESP_LOGI(TAG, "  VU: floor %d.%ddBFS, full scale fixed at 0.0 dBFS, %s",
           s_vu_floor_db10 / 10, abs(s_vu_floor_db10 % 10),
           k_ballistics_names[s_vu_ballistics]);
  if (s_vu_ballistics == LED_VU_BALLISTICS_VU) {
    ESP_LOGI(TAG, "  VU: %s weighting, 300 ms to 99%% with 1.1%% overshoot",
             k_weight_names[s_vu_weight]);
  } else {
    ESP_LOGI(TAG,
             "  VU: flat (weighting preference %s held for the VU movement), "
             "60 Hz detector, 5 ms rise",
             k_weight_names[s_vu_weight_pref]);
  }

  status_led_init();
  error_led_init();
  rgb_led_init();

  playback_events_register(on_playback_event, NULL);

  // Start in standby
  ESP_LOGI(TAG, "Starting in STANDBY state");
  apply_state(STATE_STANDBY);

  ESP_LOGI(TAG, "LED subsystem initialized");
}

esp_err_t led_set_vu_params(int floor_db10, int weight, int ballistics) {
  if (weight < 0 || weight >= LED_VU_WEIGHT_COUNT) {
    weight = VU_WEIGHT_DEFAULT;
  }
  if (ballistics < 0 || ballistics >= LED_VU_BALLISTICS_COUNT) {
    ballistics = VU_BALL_DEFAULT;
  }
  esp_err_t err = settings_set_led_vu(floor_db10, weight, ballistics);
  if (err != ESP_OK) {
    return err;
  }
  s_vu_floor_db10 = floor_db10;
  s_vu_weight_pref = weight;
  s_vu_ballistics = ballistics;
  s_vu_weight =
      ballistics == LED_VU_BALLISTICS_VU ? weight : LED_VU_WEIGHT_FLAT;
  vu_recompute();
  vu_reset();
  ESP_LOGI(TAG, "VU: floor %d.%ddBFS, %s, weighting %s (preference %s)",
           floor_db10 / 10, abs(floor_db10 % 10),
           k_ballistics_names[ballistics], k_weight_names[s_vu_weight],
           k_weight_names[weight]);
  return ESP_OK;
}

void led_get_meter(float *norm, float *db) {
  if (norm) *norm = s_vu_shown;
  if (db) *db = s_vu_shown_db;
}

void led_get_vu_params(int *floor_db10, int *weight, int *ballistics) {
  if (floor_db10) *floor_db10 = s_vu_floor_db10;
  // The preference, not what the movement is currently running, so the UI can
  // show the choice it will restore when the movement goes back to VU.
  if (weight) *weight = s_vu_weight_pref;
  if (ballistics) *ballistics = s_vu_ballistics;
}

uint32_t led_get_state_color(int slot, bool *from_default) {
  if (slot < 0 || slot >= LED_COLOR_COUNT) {
    if (from_default) *from_default = true;
    return color_default(LED_COLOR_STANDBY);
  }
  if (from_default) *from_default = s_col[slot] == LED_COLOR_UNSET;
  return color_resolve(slot);
}

esp_err_t led_set_state_color(int slot, uint32_t rgb) {
  if (slot < 0 || slot >= LED_COLOR_COUNT) {
    return ESP_ERR_INVALID_ARG;
  }
  if (rgb != LED_COLOR_UNSET && rgb > 0x00FFFFFFu) {
    return ESP_ERR_INVALID_ARG;
  }

  uint32_t next[LED_COLOR_COUNT];
  for (int i = 0; i < LED_COLOR_COUNT; i++) {
    next[i] = s_col[i];
  }
  next[slot] = rgb;
  esp_err_t err = settings_set_led_colors(next);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to save the %s colour: %s", k_color_names[slot],
             esp_err_to_name(err));
    return err;
  }
  s_col[slot] = rgb;

  if (rgb == LED_COLOR_UNSET) {
    ESP_LOGI(TAG, "RGB %s: back to the default %06X", k_color_names[slot],
             (unsigned)color_default(slot));
  } else if (rgb == 0) {
    ESP_LOGI(TAG, "RGB %s: 0 (dark)", k_color_names[slot]);
  } else {
    ESP_LOGI(TAG, "RGB %s: %06X", k_color_names[slot], (unsigned)rgb);
  }

  // Repaint at once: a colour change that waits for the next state transition
  // is indistinguishable from a rejected one.
  render_state(s_current_state);
  return ESP_OK;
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
