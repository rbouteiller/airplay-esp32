// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#include "audio_engine_v2.h"

#include <inttypes.h>
#include <string.h>

#include "audio_output.h"
#include "audio_rt_log.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "audio_v2";

/* Longest single blocking slice used while waiting for timeline space.  A
 * shorter slice keeps the decode task responsive to epoch changes even if the
 * consumer never signals. */
#define AUDIO_V2_PUSH_WAIT_SLICE_MS 50U
/* Blocks of a new phase in a row, nothing playing, before it replaces what is
 * held: ~0.2 s of AAC, far more than a seek's stray backlog. */
#define AUDIO_V2_PHASE_SWITCH_RUN 8U

/* Startup watchdog: first report, then the interval between repeats. */
#define START_STALL_AFTER_US  3000000LL
#define START_STALL_REPEAT_US 10000000LL

esp_err_t audio_engine_v2_init(audio_engine_v2_t *engine,
                               const audio_format_t *format,
                               uint32_t frame_samples, uint16_t capacity) {
  if (!engine || !format || format->sample_rate <= 0 || format->channels <= 0 ||
      format->channels > AUDIO_V2_MAX_CHANNELS) {
    return ESP_ERR_INVALID_ARG;
  }

  memset(engine, 0, sizeof(*engine));
  engine->publish_lock = (portMUX_TYPE)portMUX_INITIALIZER_UNLOCKED;
  audio_epoch_init(&engine->epoch);
  audio_clock_map_reset(&engine->clock_map);
  esp_err_t err =
      audio_timeline_init(&engine->timeline, capacity, frame_samples);
  if (err != ESP_OK) {
    return err;
  }

  engine->format = *format;
  uint32_t preroll_samples =
      (uint32_t)((uint64_t)format->sample_rate * 180U / 1000U);
  audio_scheduler_init(&engine->scheduler, preroll_samples, 1000000LL);
  engine->playing = false;
  audio_declick_reset(&engine->declick);
  /* The playback task logs through this, never through the console. */
  audio_rt_log_init();
  engine->initialized = true;
  audio_scheduler_begin_epoch(&engine->scheduler,
                              audio_epoch_get(&engine->epoch), 0);
  ESP_LOGI(TAG,
           "initialized: %d Hz, %d ch, frame=%" PRIu32
           " blocks=%u preroll=%" PRIu32,
           format->sample_rate, format->channels, frame_samples,
           (unsigned)capacity, preroll_samples);
  return ESP_OK;
}

void audio_engine_v2_deinit(audio_engine_v2_t *engine) {
  if (!engine) {
    return;
  }
  audio_timeline_deinit(&engine->timeline);
  memset(engine, 0, sizeof(*engine));
}

uint32_t audio_engine_v2_begin_epoch(audio_engine_v2_t *engine,
                                     int64_t now_us) {
  if (!engine || !engine->initialized) {
    return 0;
  }
  portENTER_CRITICAL(&engine->publish_lock);
  uint32_t next = audio_epoch_advance(&engine->epoch);
  audio_timeline_clear_slots(&engine->timeline);
  portEXIT_CRITICAL(&engine->publish_lock);
  /* Outside the critical section: waking a producer blocked on a full
   * timeline has to happen with interrupts enabled. */
  audio_timeline_signal_space(&engine->timeline);
  audio_clock_map_reset(&engine->clock_map);
  audio_scheduler_begin_epoch(&engine->scheduler, next, now_us);
  engine->concealed_samples = 0;
  engine->blocks_inserted = 0;
  engine->blocks_rejected = 0;
  engine->last_status_log_us = 0;
  engine->conceal_events = 0;
  engine->conceal_events_logged = 0;
  // audio_scheduler_begin_epoch() zeroed the live trim count, so the snapshot
  // has to follow it: otherwise the next status line subtracts the old total
  // from zero and reports the per-second rate as a wrapped uint32.
  engine->drift_servo_trims_logged = 0;
  engine->last_conceal_gap_rtp = 0;
  __atomic_store_n(&engine->diag_rx_packets, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_gate_drops, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_enqueue_ok, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_enqueue_retries, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_queue_drops, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_dequeued, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_epoch_drops, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_decode_ok, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_decode_fail, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&engine->diag_pcm_inserted, 0, __ATOMIC_RELAXED);
  engine->start_watchdog_armed = false;
  engine->start_watchdog_anchor_us = 0;
  engine->start_watchdog_report_us = 0;
  engine->start_watchdog_epoch = next;
  engine->start_watchdog_anchor_rtp = 0;
  ESP_LOGI(TAG, "new epoch=%" PRIu32, next);
  return next;
}

void audio_engine_v2_set_format(audio_engine_v2_t *engine,
                                const audio_format_t *format) {
  if (!engine || !format || format->sample_rate <= 0 || format->channels <= 0 ||
      format->channels > AUDIO_V2_MAX_CHANNELS) {
    return;
  }
  engine->format = *format;
  engine->scheduler.preroll_samples =
      (uint32_t)((uint64_t)format->sample_rate * 180U / 1000U);
}

bool audio_engine_v2_set_frame_samples(audio_engine_v2_t *engine,
                                       uint32_t frame_samples) {
  if (!engine || !engine->initialized) {
    return false;
  }
  if (engine->timeline.frame_samples == frame_samples) {
    return true;
  }
  if (!audio_timeline_set_frame_samples(&engine->timeline, frame_samples)) {
    ESP_LOGE(TAG, "frame=%" PRIu32 " does not fit the slot stride",
             frame_samples);
    return false;
  }
  ESP_LOGI(TAG, "frame=%" PRIu32 " (%u blocks)", frame_samples,
           (unsigned)engine->timeline.capacity);
  return true;
}

/* Startup watchdog report.  Logs the engine's state once a start has waited
 * START_STALL_AFTER_US past its first anchor, then every
 * START_STALL_REPEAT_US for as long as it stays stuck.  Called from the
 * render path and from every anchor, so a stall still shows when nothing is
 * rendering. */
static void start_watchdog_check(audio_engine_v2_t *engine, int64_t now_us) {
  if (!engine->start_watchdog_armed ||
      engine->start_watchdog_epoch != engine->scheduler.epoch ||
      engine->scheduler.state == AUDIO_SCHED_PLAYING ||
      engine->start_watchdog_anchor_us <= 0 ||
      now_us - engine->start_watchdog_anchor_us < START_STALL_AFTER_US ||
      now_us - engine->start_watchdog_report_us < START_STALL_REPEAT_US) {
    return;
  }
  engine->start_watchdog_report_us = now_us;
  audio_timeline_diag_t diag;
  memset(&diag, 0, sizeof(diag));
  (void)audio_timeline_get_diag(&engine->timeline, engine->scheduler.epoch,
                                engine->scheduler.wanted_rtp, &diag);
  ESP_LOGE(TAG,
           "START STALL: %" PRId64 " s since anchor, renders=%" PRIu64
           " epoch=%" PRIu32 " anchor=%" PRIu32
           " playing=%d state=%s reason=%s clock=%d wanted=%" PRIu32
           " blocks=%u oldest=%s%" PRIu32 " newest_end=%s%" PRIu32
           " covered=%d next=%s%" PRIu32 " contiguous=%" PRIu32 "/%" PRIu32
           " attempts=%" PRIu64 " fallback=%" PRIu64 " silent=%" PRIu64
           " inserted=%" PRIu64 " rejected=%" PRIu64,
           (now_us - engine->start_watchdog_anchor_us) / 1000000LL,
           __atomic_load_n(&engine->render_calls, __ATOMIC_RELAXED),
           engine->scheduler.epoch, engine->start_watchdog_anchor_rtp,
           engine->playing ? 1 : 0,
           audio_scheduler_state_name(engine->scheduler.state),
           audio_scheduler_wait_reason_name(engine->scheduler.wait_reason),
           engine->clock_map.valid ? 1 : 0, engine->scheduler.wanted_rtp,
           (unsigned)diag.count, diag.has_oldest ? "" : "n/a:", diag.oldest_rtp,
           diag.has_newest ? "" : "n/a:", diag.newest_end_rtp,
           diag.target_covered ? 1 : 0,
           diag.has_next ? "" : "n/a:", diag.next_rtp, diag.contiguous_samples,
           engine->scheduler.preroll_samples, engine->scheduler.start_attempts,
           engine->scheduler.fallback_attempts,
           engine->scheduler.silent_render_calls, engine->blocks_inserted,
           engine->blocks_rejected);
  ESP_LOGE(TAG,
           "PIPELINE: rx=%" PRIu64 " gate_drop=%" PRIu64 " enq=%" PRIu64
           " enq_retry=%" PRIu64 " queue_drop=%" PRIu64 " deq=%" PRIu64
           " epoch_drop=%" PRIu64 " decode_ok=%" PRIu64 " decode_fail=%" PRIu64
           " pcm_insert=%" PRIu64,
           __atomic_load_n(&engine->diag_rx_packets, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_gate_drops, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_enqueue_ok, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_enqueue_retries, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_queue_drops, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_dequeued, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_epoch_drops, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_decode_ok, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_decode_fail, __ATOMIC_RELAXED),
           __atomic_load_n(&engine->diag_pcm_inserted, __ATOMIC_RELAXED));
}

bool audio_engine_v2_set_anchor(audio_engine_v2_t *engine, uint32_t anchor_rtp,
                                uint64_t anchor_network_ns,
                                int64_t playout_offset_ns) {
  if (!engine || !engine->initialized) {
    return false;
  }
  bool ok = audio_clock_map_set(
      &engine->clock_map, (uint32_t)engine->format.sample_rate, anchor_rtp,
      anchor_network_ns, playout_offset_ns);
  if (ok && engine->scheduler.state != AUDIO_SCHED_PLAYING) {
    /* The anchor says which stream is wanted.  Starting to cast while a song
     * is already playing, a phone sends a burst of blocks from somewhere
     * else entirely first (on the board: 23 blocks 1.8 hours of RTP away),
     * then the stream itself.  Whichever came first fixed the timeline's
     * phase, so the real stream was turned away block after block and the
     * start waited forever on audio that was being dropped.  Blocks nowhere
     * near the anchor are not its stream: they go. */
    audio_timeline_diag_t diag;
    const int32_t window = 10 * (int32_t)engine->format.sample_rate;
    if (audio_timeline_get_diag(&engine->timeline, engine->scheduler.epoch,
                                anchor_rtp, &diag) &&
        diag.count > 0U && diag.has_oldest && diag.has_newest) {
      const int32_t oldest_from_anchor =
          (int32_t)(diag.oldest_rtp - anchor_rtp);
      const int32_t newest_from_anchor =
          (int32_t)(diag.newest_end_rtp - anchor_rtp);
      if (oldest_from_anchor > window || newest_from_anchor < -window) {
        ESP_LOGW(TAG,
                 "Dropping %u held blocks: rtp %" PRIu32 "..%" PRIu32
                 " is nowhere near the anchor at %" PRIu32,
                 (unsigned)diag.count, diag.oldest_rtp, diag.newest_end_rtp,
                 anchor_rtp);
        audio_timeline_clear(&engine->timeline);
      }
    }
  }
  if (ok) {
    if (engine->scheduler.state == AUDIO_SCHED_WAIT_ANCHOR) {
      engine->scheduler.state = AUDIO_SCHED_PREROLL;
      engine->scheduler.wait_reason = AUDIO_SCHED_WAIT_PREROLL;
    }
    /* A realtime sender re-anchors every second or so.  Timing the stall
     * from the latest anchor would restart the clock each time and the
     * watchdog would never fire, so it runs from the attempt's first. */
    const int64_t now_us = esp_timer_get_time();
    if (!engine->start_watchdog_armed ||
        engine->start_watchdog_epoch != engine->scheduler.epoch) {
      engine->start_watchdog_armed = true;
      engine->start_watchdog_anchor_us = now_us;
      engine->start_watchdog_report_us = 0;
      engine->start_watchdog_epoch = engine->scheduler.epoch;
      engine->start_watchdog_anchor_rtp = anchor_rtp;
    }
    start_watchdog_check(engine, now_us);
  }
  return ok;
}

void audio_engine_v2_wait_for_anchor(audio_engine_v2_t *engine,
                                     int64_t now_us) {
  if (!engine || !engine->initialized) {
    return;
  }

  audio_clock_map_reset(&engine->clock_map);
  engine->scheduler.state =
      engine->playing ? AUDIO_SCHED_WAIT_ANCHOR : AUDIO_SCHED_PAUSED;
  engine->scheduler.cursor_rtp = 0;
  engine->scheduler.wanted_rtp = 0;
  engine->scheduler.raw_playout_error_samples = 0;
  engine->scheduler.playout_error_samples = 0;
  engine->scheduler.filtered_playout_error_q16 = 0;
  engine->scheduler.max_abs_playout_error_samples = 0;
  engine->scheduler.estimated_drift_ppm = 0;
  engine->scheduler.drift_reference_error_q16 = 0;
  engine->scheduler.drift_reference_network_ns = 0;
  engine->scheduler.error_filter_valid = false;
  engine->scheduler.drift_servo_accum = 0;
  engine->scheduler.drift_servo_phase = 0;
  engine->scheduler.drift_servo_warmup = 0;
  engine->scheduler.preroll_started_us = now_us;
}

void audio_engine_v2_set_playing(audio_engine_v2_t *engine, bool playing) {
  if (!engine || !engine->initialized) {
    return;
  }

  /* RTSP may repeat RECORD/rate=1 while a new epoch is already waiting for
   * its anchor or preroll.  The public playing flag and the scheduler state
   * are related, but they are not the same state machine: returning only
   * because playing was already true can leave a PAUSED/IDLE scheduler
   * stranded, while blindly calling set_paused(false) can kick a running
   * scheduler back to PREROLL. */
  engine->playing = playing;

  if (!playing) {
    engine->start_watchdog_armed = false;
    if (engine->scheduler.state != AUDIO_SCHED_PAUSED) {
      audio_scheduler_set_paused(&engine->scheduler, true);
    }
    return;
  }

  switch (engine->scheduler.state) {
  case AUDIO_SCHED_PLAYING:
  case AUDIO_SCHED_WAIT_ANCHOR:
  case AUDIO_SCHED_PREROLL:
  case AUDIO_SCHED_RECOVERING:
    /* Already active for this epoch.  Do not disturb cursor/preroll. */
    return;

  case AUDIO_SCHED_PAUSED:
  case AUDIO_SCHED_IDLE:
  default:
    /* A repeated playing=true must be able to revive a scheduler which
     * was paused by the probe/teardown sequence.  Choose the next state
     * from the actual clock-map validity instead of forcing PREROLL. */
    engine->scheduler.state =
        engine->clock_map.valid ? AUDIO_SCHED_PREROLL : AUDIO_SCHED_WAIT_ANCHOR;
    engine->scheduler.wait_reason = engine->clock_map.valid
                                        ? AUDIO_SCHED_WAIT_PREROLL
                                        : AUDIO_SCHED_WAIT_CLOCK_MAP;
    engine->scheduler.preroll_started_us = esp_timer_get_time();
    return;
  }
}

bool audio_engine_v2_is_nearly_full(audio_engine_v2_t *engine) {
  return engine && engine->initialized &&
         audio_timeline_is_nearly_full(&engine->timeline);
}

bool audio_engine_v2_play_cursor(const audio_engine_v2_t *engine,
                                 uint32_t *rtp) {
  if (!engine || !rtp || !engine->initialized ||
      __atomic_load_n(&engine->scheduler.state, __ATOMIC_RELAXED) !=
          AUDIO_SCHED_PLAYING) {
    return false;
  }
  *rtp = __atomic_load_n(&engine->scheduler.cursor_rtp, __ATOMIC_RELAXED);
  return true;
}

size_t audio_engine_v2_deferred_flush(audio_engine_v2_t *engine, uint32_t epoch,
                                      uint32_t flush_rtp) {
  if (!engine || !engine->initialized) {
    return 0U;
  }

  /* Deliberately not an epoch change.  A track transition keeps a continuous
   * RTP timeline and the sender sends no fresh SETRATEANCHORTIME, so resetting
   * the clock map here would leave the scheduler in WAIT_ANCHOR forever. */
  const size_t dropped =
      audio_timeline_discard_from(&engine->timeline, epoch, flush_rtp);
  ESP_LOGI(TAG, "deferred flush at rtp=%" PRIu32 " dropped=%u remaining=%u",
           flush_rtp, (unsigned)dropped,
           (unsigned)audio_timeline_count(&engine->timeline));
  return dropped;
}

bool audio_engine_v2_push_pcm(audio_engine_v2_t *engine, uint32_t epoch,
                              uint32_t first_rtp, const int16_t *pcm,
                              size_t samples, uint8_t channels) {
  if (!engine || !engine->initialized || !pcm || samples == 0U ||
      samples > engine->timeline.frame_samples || channels == 0U ||
      channels > AUDIO_V2_MAX_CHANNELS) {
    return false;
  }

  audio_timeline_reservation_t reservation = {0};
  int16_t *timeline_pcm = NULL;

  /* Phase 1: validate the current stream identity and reserve a private
   * timeline slot.  Keep publish_lock only for the short control-state
   * transaction; the potentially slow PSRAM copy happens after unlock. */
  portENTER_CRITICAL(&engine->publish_lock);

  if (!audio_epoch_matches(&engine->epoch, epoch)) {
    engine->blocks_rejected++;
    portEXIT_CRITICAL(&engine->publish_lock);
    return false;
  }

  if (!audio_timeline_reserve(&engine->timeline, epoch, first_rtp, &reservation,
                              &timeline_pcm)) {
    engine->blocks_rejected++;
    portEXIT_CRITICAL(&engine->publish_lock);
    return false;
  }

  /* A retransmitted/duplicate block that is already READY needs no second
   * payload copy.  Treat it exactly like the previous insert() no-op path. */
  if (reservation.duplicate) {
    engine->blocks_inserted++;
    (void)__atomic_add_fetch(&engine->diag_pcm_inserted, 1U, __ATOMIC_RELAXED);
    portEXIT_CRITICAL(&engine->publish_lock);
    return true;
  }

  portEXIT_CRITICAL(&engine->publish_lock);

  /* Stage 2 optimization: copy decoded PCM with no engine publish lock and no
   * timeline metadata lock held.  The reservation is private/WRITING, so
   * playback cannot observe a partially copied block. */
  memcpy(timeline_pcm, pcm, samples * channels * sizeof(int16_t));
  /* A short trailing packet still starts on a frame boundary, so keep the slot
   * a whole block and silence the tail rather than replaying the last epoch. */
  if (samples < engine->timeline.frame_samples) {
    memset(&timeline_pcm[samples * channels], 0,
           (engine->timeline.frame_samples - samples) * channels *
               sizeof(int16_t));
  }

  /* Phase 2: before publishing, revalidate stream identity. A FLUSH/seek can
   * advance epoch while PCM is copied outside the locks. */
  portENTER_CRITICAL(&engine->publish_lock);

  if (!audio_epoch_matches(&engine->epoch, epoch)) {
    audio_timeline_cancel(&engine->timeline, &reservation);
    engine->blocks_rejected++;
    portEXIT_CRITICAL(&engine->publish_lock);
    return false;
  }

  if (!audio_timeline_commit(&engine->timeline, &reservation)) {
    /* commit() consumes/cancels a valid reservation on every terminal path. */
    engine->blocks_rejected++;
    portEXIT_CRITICAL(&engine->publish_lock);
    return false;
  }

  engine->blocks_inserted++;
  (void)__atomic_add_fetch(&engine->diag_pcm_inserted, 1U, __ATOMIC_RELAXED);

  portEXIT_CRITICAL(&engine->publish_lock);
  return true;
}

bool audio_engine_v2_push_pcm_wait(audio_engine_v2_t *engine, uint32_t epoch,
                                   uint32_t first_rtp, const int16_t *pcm,
                                   size_t samples, uint8_t channels,
                                   uint32_t timeout_ms) {
  if (!engine || !engine->initialized) {
    return false;
  }

  const int64_t deadline_us =
      esp_timer_get_time() + (int64_t)timeout_ms * 1000LL;

  while (audio_epoch_matches(&engine->epoch, epoch)) {
    /* A block of another RTP phase while nothing is scheduled cannot be a
     * gapless transition waiting for the outgoing audio to drain: there is
     * no outgoing audio.  A block or two of the wrong phase got in ahead of a
     * new stream (a seek's backlog frame, say) and fixed the phase, so they
     * go, or the new stream never gets in and the sender stalls behind it.
     * A whole buffered stream of the other phase means this block is the odd
     * one out, and it is dropped instead. */
    if (audio_timeline_phase_blocked(&engine->timeline, epoch, first_rtp) &&
        (engine->scheduler.state == AUDIO_SCHED_WAIT_ANCHOR ||
         engine->scheduler.state == AUDIO_SCHED_IDLE)) {
      const size_t held = audio_timeline_count(&engine->timeline);
      /* A stray block or two of another phase is the odd one out, but a
       * steady run of them is the stream, and what is held is the stray
       * burst that got in ahead of it (see audio_engine_v2_set_anchor()):
       * nothing plays yet, so switching costs nothing. */
      if (held > 8U && ++engine->phase_drop_run < AUDIO_V2_PHASE_SWITCH_RUN) {
        if (engine->phase_drop_run == 1U) {
          ESP_LOGW(TAG,
                   "Dropping rtp=%" PRIu32
                   ": another phase than the %u blocks held",
                   first_rtp, (unsigned)held);
        }
        return false;
      }
      ESP_LOGW(TAG, "Dropping %u blocks of another phase ahead of rtp=%" PRIu32,
               (unsigned)held, first_rtp);
      audio_timeline_clear(&engine->timeline);
      engine->phase_drop_run = 0;
    }
    /* A free slot is not enough: after a hole (an AutoMix transition leaves
     * one) the free slot is not the one this block maps to.  Pushing anyway
     * failed and threw the block away, and so did every following one until the
     * ring had come round, leaving a whole ring of silence every other lap. */
    uint32_t cursor_rtp = 0;
    const bool playing = audio_engine_v2_play_cursor(engine, &cursor_rtp);
    if (!audio_timeline_phase_blocked(&engine->timeline, epoch, first_rtp) &&
        !audio_timeline_slot_busy(&engine->timeline, epoch, first_rtp,
                                  playing ? &cursor_rtp : NULL) &&
        audio_timeline_free_slots(&engine->timeline) > 0U) {
      engine->phase_drop_run = 0;
      return audio_engine_v2_push_pcm(engine, epoch, first_rtp, pcm, samples,
                                      channels);
    }

    const int64_t remaining_us = deadline_us - esp_timer_get_time();
    if (remaining_us <= 0) {
      return false;
    }

    /* Block on the consumer instead of polling.  The timeline gives this
     * semaphore whenever it retires a slot or is flushed, so the wake-up is
     * immediate and the decode task stays off the run queue while the sender
     * is being back-pressured.  The cap bounds the wait so teardown is never
     * blocked behind a paused scheduler holding a full timeline. */
    uint32_t wait_ms = (uint32_t)(remaining_us / 1000LL);
    if (wait_ms > AUDIO_V2_PUSH_WAIT_SLICE_MS) {
      wait_ms = AUDIO_V2_PUSH_WAIT_SLICE_MS;
    }
    (void)audio_timeline_wait_for_space(&engine->timeline, wait_ms + 1U);
  }
  return false;
}

size_t audio_engine_v2_render(audio_engine_v2_t *engine,
                              int64_t output_network_ns, int16_t *out,
                              size_t samples) {
  if (!engine || !engine->initialized || !out || samples == 0U) {
    return 0;
  }
  __atomic_add_fetch(&engine->render_calls, 1, __ATOMIC_RELAXED);
  if (!engine->playing) {
    memset(out, 0, samples * engine->format.channels * sizeof(int16_t));
    /* A pause lands here at once: let the last frame played decay instead of
     * stepping to zero. */
    audio_declick_process(&engine->declick, out, samples,
                          (uint8_t)engine->format.channels, false);
    start_watchdog_check(engine, esp_timer_get_time());
    return samples;
  }

  const audio_scheduler_state_t state_before = engine->scheduler.state;
  const uint32_t cursor_before = engine->scheduler.cursor_rtp;
  size_t concealed = 0;
  size_t produced = audio_scheduler_render(
      &engine->scheduler, &engine->timeline, &engine->clock_map,
      output_network_ns, out, samples, (uint8_t)engine->format.channels,
      &concealed);
  if (engine->scheduler.state == AUDIO_SCHED_PLAYING) {
    engine->start_watchdog_armed = false;
  }
  /* Only PLAYING renders stream audio; every other state renders the silence
   * of a stop, a flush/seek, a preroll or a wait for the clock. */
  audio_declick_process(&engine->declick, out, produced,
                        (uint8_t)engine->format.channels,
                        engine->scheduler.state == AUDIO_SCHED_PLAYING);
  if (engine->scheduler.state == AUDIO_SCHED_PLAYING) {
    const size_t n = produced * (size_t)engine->format.channels;
    uint32_t clipped = 0;
    for (size_t i = 0; i < n; i++) {
      clipped += (out[i] >= 32767 || out[i] <= -32767) ? 1U : 0U;
    }
    engine->clipped_samples += clipped;
  }

  if (state_before != AUDIO_SCHED_PLAYING &&
      engine->scheduler.state == AUDIO_SCHED_PLAYING) {
    audio_rt_logi(
        TAG,
        "start decision: epoch=%" PRIu32 " wanted=%" PRIu32 " start=%" PRIu32
        " delta=%" PRId32 " blocks=%u attempts=%" PRIu64 " fallback=%" PRIu64,
        engine->scheduler.epoch, engine->scheduler.wanted_rtp,
        engine->scheduler.cursor_rtp,
        (int32_t)(engine->scheduler.cursor_rtp - engine->scheduler.wanted_rtp),
        (unsigned)audio_timeline_count(&engine->timeline),
        engine->scheduler.start_attempts, engine->scheduler.fallback_attempts);
  }

  start_watchdog_check(engine, esp_timer_get_time());

  if (concealed > 0U) {
    /* Concealment is recorded, never logged from here.  This runs on the I2S
     * playback task: a formatted ESP_LOGW plus a timeline dump can block for
     * milliseconds on the UART mutex, and a burst of holes would then starve
     * the very task that has to drain them.  The 1 Hz status line below
     * reports the accumulated counters instead. */
    engine->conceal_events++;
    engine->last_conceal_gap_rtp = cursor_before;
  }
  engine->concealed_samples += concealed;

  int64_t now_us = esp_timer_get_time();
  if (engine->scheduler.state == AUDIO_SCHED_PLAYING &&
      now_us - engine->last_status_log_us >= 1000000LL) {
    engine->last_status_log_us = now_us;
    int32_t filtered_samples = engine->scheduler.playout_error_samples;
    int32_t raw_samples = engine->scheduler.raw_playout_error_samples;
    int32_t span_samples = engine->scheduler.raw_error_span_valid
                               ? engine->scheduler.raw_error_max_samples -
                                     engine->scheduler.raw_error_min_samples
                               : 0;
    engine->scheduler.raw_error_span_valid = false;
    int32_t filtered_us = 0;
    int32_t raw_us = 0;
    int32_t span_us = 0;
    if (engine->format.sample_rate > 0) {
      filtered_us = (int32_t)(((int64_t)filtered_samples * 1000000LL) /
                              engine->format.sample_rate);
      raw_us = (int32_t)(((int64_t)raw_samples * 1000000LL) /
                         engine->format.sample_rate);
      span_us = (int32_t)(((int64_t)span_samples * 1000000LL) /
                          engine->format.sample_rate);
    }
    uint32_t raw_abs_us =
        (uint32_t)(raw_us < 0 ? -(int64_t)raw_us : (int64_t)raw_us);
    uint32_t filtered_abs_us =
        (uint32_t)(filtered_us < 0 ? -(int64_t)filtered_us
                                   : (int64_t)filtered_us);
    const uint64_t new_conceals =
        engine->conceal_events - engine->conceal_events_logged;
    engine->conceal_events_logged = engine->conceal_events;
    const uint32_t new_trims =
        engine->scheduler.drift_servo_trims - engine->drift_servo_trims_logged;
    engine->drift_servo_trims_logged = engine->scheduler.drift_servo_trims;
    /* Output health: underruns are the DAC running dry (heard as a click),
     * dma_min how close the window came to one, gap_max the longest the
     * playback task was away from the ring. */
    static uint32_t s_underruns_logged;
    const uint32_t underruns = audio_output_get_underruns();
    const uint32_t new_underruns = underruns - s_underruns_logged;
    s_underruns_logged = underruns;
    audio_output_health_t health = {0};
    const bool have_health = audio_output_take_health(&health);

    /* Measured every second, printed every second only with detailed logs
     * on, or when something went wrong (the DAC ran dry, audio was lost,
     * the playout was stepped).  Otherwise one line every 10 s sums up. */
    static struct {
      uint32_t lines;
      uint32_t trims;
      uint64_t conceals;
      uint32_t underruns;
      uint32_t dma_min_us;
      uint32_t gap_max_us;
      uint32_t steps_logged;
      int64_t last_print_us;
    } w = {.dma_min_us = UINT32_MAX};
    w.lines++;
    w.trims += new_trims;
    w.conceals += new_conceals;
    w.underruns += new_underruns;
    if (have_health) {
      if (health.min_queue_us < w.dma_min_us) {
        w.dma_min_us = health.min_queue_us;
      }
      if (health.max_gap_us > w.gap_max_us) {
        w.gap_max_us = health.max_gap_us;
      }
    }
    const bool eventful = new_underruns > 0U || new_conceals > 0U ||
                          engine->scheduler.drift_steps != w.steps_logged;
    if (eventful || now_us - w.last_print_us >= 10000000LL) {
      const uint32_t dma_min_us =
          w.dma_min_us == UINT32_MAX ? 0U : w.dma_min_us;
      /* Formatted here, printed by a low-priority task: this is the I2S
       * playback task, which must not wait on the console. */
      audio_rt_logi(
          TAG,
          "playout: raw=%s%" PRIu32 ".%03" PRIu32 " ms span=%" PRId32
          " us filt=%s%" PRIu32 ".%03" PRIu32 " ms (%" PRId32
          " smp) drift=%" PRId32 " ppm trims=+%" PRIu32 " (%" PRIu32
          ") steps=%" PRIu32 " buffered=%u concealed=%" PRIu64 " holes=%" PRIu64
          " (+%" PRIu64 ") xruns=%" PRIu32 " (+%" PRIu32 ") dma_min=%" PRIu32
          ".%" PRIu32 " ms gap_max=%" PRIu32 ".%" PRIu32 " ms clip=%" PRIu64
          " (+%" PRIu64 ") over %" PRIu32 " s",
          raw_us < 0 ? "-" : "", raw_abs_us / 1000U, raw_abs_us % 1000U,
          span_us, filtered_us < 0 ? "-" : "", filtered_abs_us / 1000U,
          filtered_abs_us % 1000U, filtered_samples,
          engine->scheduler.estimated_drift_ppm, w.trims,
          engine->scheduler.drift_servo_trims, engine->scheduler.drift_steps,
          (unsigned)audio_timeline_count(&engine->timeline),
          engine->concealed_samples, engine->conceal_events, w.conceals,
          underruns, w.underruns, dma_min_us / 1000U,
          (dma_min_us % 1000U) / 100U, w.gap_max_us / 1000U,
          (w.gap_max_us % 1000U) / 100U, engine->clipped_samples,
          engine->clipped_samples - engine->clipped_samples_logged, w.lines);
      engine->clipped_samples_logged = engine->clipped_samples;
      const int64_t keep_print_us = now_us;
      memset(&w, 0, sizeof(w));
      w.dma_min_us = UINT32_MAX;
      w.steps_logged = engine->scheduler.drift_steps;
      w.last_print_us = keep_print_us;
    }
  }
  return produced;
}
