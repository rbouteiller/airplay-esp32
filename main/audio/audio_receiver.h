// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * Audio receiver for AirPlay RTP streams
 * Handles UDP packet reception and audio decoding
 */

// Audio format info from ANNOUNCE SDP
typedef struct {
  char codec[32];      // "AppleLossless", "AAC", etc.
  int sample_rate;     // 44100, 48000, etc.
  int channels;        // 1 or 2
  int bits_per_sample; // 16, 24
  int frame_size;      // Samples per frame (ALAC: 352)

  // ALAC-specific config (from fmtp line)
  uint32_t max_samples_per_frame;
  uint8_t sample_size;
  uint8_t rice_history_mult;
  uint8_t rice_initial_history;
  uint8_t rice_limit;
  uint8_t num_channels;
  uint16_t max_run;
  uint32_t max_coded_frame_size;
  uint32_t avg_bit_rate;
  uint32_t sample_rate_config;
} audio_format_t;

// Audio encryption types
typedef enum {
  AUDIO_ENCRYPT_NONE = 0,
  AUDIO_ENCRYPT_AES_CBC,
  AUDIO_ENCRYPT_CHACHA20_POLY1305
} audio_encrypt_type_t;

// Audio encryption configuration
typedef struct {
  audio_encrypt_type_t type;
  uint8_t key[32]; // AES-128 uses 16, ChaCha20 uses 32
  uint8_t iv[16];  // AES-CBC IV
  size_t key_len;
} audio_encrypt_t;

// Audio buffer statistics
typedef struct {
  uint32_t packets_received;
  uint32_t packets_decoded;
  uint32_t packets_dropped;
  uint32_t decrypt_errors;
  uint32_t buffer_underruns;
  uint32_t buffer_overruns;
  uint32_t late_frames;
  uint16_t last_seq;
  uint32_t last_timestamp;
} audio_stats_t;

/**
 * Initialize audio receiver
 */
esp_err_t audio_receiver_init(void);

/**
 * Called when an AirPlay session takes the audio path and again when it lets
 * go, so the arbitration in main.c can stand the other inputs down.
 */
typedef void (*audio_receiver_activity_cb_t)(bool active);
void audio_receiver_set_activity_callback(audio_receiver_activity_cb_t cb);

/**
 * Give up the claim on the audio path. Called on a full TEARDOWN and when the
 * RTSP connection goes away -- not on audio_receiver_stop(), which also runs
 * for a stream-level teardown, and that is a pause.
 */
void audio_receiver_end_session(void);

/**
 * Set audio format from ANNOUNCE SDP
 */
void audio_receiver_set_format(const audio_format_t *format);

/**
 * Set encryption parameters for RTP decryption
 */
void audio_receiver_set_encryption(const audio_encrypt_t *encrypt);

/**
 * Start receiving audio on specified port
 */
esp_err_t audio_receiver_start(uint16_t data_port, uint16_t control_port);

/**
 * Start the active stream type using the provided ports.
 */
esp_err_t audio_receiver_start_stream(uint16_t data_port, uint16_t control_port,
                                      uint16_t tcp_port);

/**
 * Stop receiving audio
 */
void audio_receiver_stop(void);

/**
 * Get audio statistics
 */
void audio_receiver_get_stats(audio_stats_t *stats);

/**
 * Read decoded PCM samples from buffer
 * @param buffer Output buffer for PCM samples (interleaved stereo, 16-bit)
 * @param samples Maximum number of samples to read (per channel)
 * @return Number of samples actually read
 */
size_t audio_receiver_read(int16_t *buffer, size_t samples);

/**
 * Check if audio data is available
 */
bool audio_receiver_has_data(void);

/**
 * Flush audio buffer (full stop path — used by TEARDOWN and stop).
 */
void audio_receiver_flush(void);

/**
 * Flush audio buffer for a mid-stream seek (FLUSH / immediate FLUSHBUFFERED).
 * Identical to audio_receiver_flush(): the timeline re-prerolls from whatever
 * anchor the sender supplies next, so the seek costs no more than the new
 * stream's own lead time.
 */
void audio_receiver_seek_flush(void);

/**
 * Flush for a plain RTSP FLUSH.  On the realtime stream only audio from
 * before the flush point is stale, so packets arriving after it are kept
 * rather than discarded until the next anchor.  until_rtp, when valid, is
 * the flush point from the request's RTP-Info.  On the buffered stream this
 * is audio_receiver_seek_flush().
 */
void audio_receiver_realtime_flush(bool until_valid, uint32_t until_rtp);

/**
 * Arm a deferred flush for AirPlay 2 FLUSHBUFFERED with flushFromSeq.
 *
 * Instead of discarding the buffer immediately, the decode task keeps queueing
 * normally until it sees a frame whose rtp_timestamp >= flush_until_ts, at
 * which point it drops what is held and starts a fresh epoch.
 *
 * @param flush_until_ts  RTP timestamp boundary from flushUntilTS plist key.
 */
void audio_receiver_set_deferred_flush(uint32_t flush_until_ts);

/**
 * Pause playback while preserving the timing anchor.
 * Flushes the audio buffer and resets playback-start state, but does NOT
 * call audio_timing_reset() so the anchor remains valid.  The pause start
 * time is recorded so that audio_receiver_set_playing(true) can compensate
 * for the pause duration on resume.
 */
void audio_receiver_pause(void);

/**
 * Set the stream playout latency in samples, added to every frame's
 * anchor-scheduled play time.  Realtime streams (type 96): latencyMin from
 * SETUP (default 11025 = 250 ms).  Buffered streams (type 103): 0.
 */
void audio_receiver_set_playout_latency_samples(uint32_t latency_samples);

/**
 * Set advertised/target output latency in microseconds.
 */
void audio_receiver_set_output_latency_us(uint32_t latency_us);

/**
 * Get current output latency in microseconds (buffer latency only).
 */
uint32_t audio_receiver_get_output_latency_us(void);

/**
 * Get hardware output latency in microseconds (I2S DMA pipeline delay).
 */
uint32_t audio_receiver_get_hardware_latency_us(void);

/**
 * Get total latency in microseconds (jitter-buffer target depth + hardware
 * DMA delay + fixed pipeline constant).
 *
 * DIAGNOSTIC ONLY — do NOT report this in outputLatencyMicros.  The RTSP
 * layer intentionally advertises 0; see audio_timing_get_advertised_latency()
 * in audio_timing.h for why advertising a non-zero value double-compensates
 * and makes this device play ahead of other speakers.
 */
uint32_t audio_receiver_get_advertised_latency_us(void);

/**
 * Provide anchor timing information from SETRATEANCHORTIME.
 * @param clock_id PTP clock ID (networkTimeTimelineID)
 * @param network_time_ns Anchor time in nanoseconds (PTP timeline)
 * @param rtp_time RTP timestamp for the anchor
 */
void audio_receiver_set_anchor_time(uint64_t clock_id, uint64_t network_time_ns,
                                    uint32_t rtp_time);

/**
 * Enable or pause playout scheduling.
 */
void audio_receiver_set_playing(bool playing);

/**
 * Check if playback is currently active (not paused).
 */
bool audio_receiver_is_playing(void);

/**
 * Reset timing anchor (call when PTP clock changes, e.g., SETPEERS)
 */
void audio_receiver_reset_timing(void);

/**
 * Set the client's control address for NACK retransmission requests.
 * @param client_ip Client IP in network byte order
 * @param client_control_port Client's control port (host byte order)
 */
void audio_receiver_set_client_control(uint32_t client_ip,
                                       uint16_t client_control_port);

/**
 * Stream types for AirPlay 2
 */
typedef enum {
  AUDIO_STREAM_NONE = 0,
  AUDIO_STREAM_REALTIME = 96, // UDP, ALAC
  AUDIO_STREAM_BUFFERED = 103 // TCP, AAC-ELD
} audio_stream_type_t;

/**
 * Start buffered audio receiver (type=103) on TCP port
 * @param tcp_port Port to listen on for TCP connections
 * @return ESP_OK on success
 */
esp_err_t audio_receiver_start_buffered(uint16_t tcp_port);

/**
 * Get the active stream port (data or buffered).
 */
uint16_t audio_receiver_get_stream_port(void);

/**
 * Get the TCP port for buffered audio (after start_buffered)
 */
uint16_t audio_receiver_get_buffered_port(void);

/**
 * Stop only the buffered receiver but keep playing buffered data
 * Used when TEARDOWN with streams array is received (sender done sending)
 */
void audio_receiver_stop_buffered_only(void);

/**
 * Set the stream type (realtime vs buffered)
 */
void audio_receiver_set_stream_type(audio_stream_type_t type);

/* ---- Runtime latency controls (fork additions) ---------------------------
 * depth_ms / preroll_ms are accepted and persisted so the web UI keeps its
 * shape, but this build runs the upstream playout path, which has no depth
 * cap: the ring fills as far as the sender pushes.  ap2_buffer_kb does take
 * effect, on the next SETUP. */
typedef struct {
  int buffered_blocks;
  int depth_limit;
  int capacity;
  /* Samples in one slot, and slots x samples: the slot count alone is not
   * comparable across a re-cut (192 x 1024 and 558 x 352 are the same pool). */
  int spf;
  int pool_samples;
  int drift_ppm;
  int drift_steps;
  unsigned conceal_events;
  unsigned concealed_samples;
  unsigned queue_drops;
  unsigned gate_drops;
  unsigned decode_fail;
  unsigned blocks_rejected;
  unsigned rx_packets;
} audio_diag_t;

void audio_receiver_set_depth_ms(int32_t ms);
int32_t audio_receiver_get_depth_ms(void);
void audio_receiver_set_preroll_ms(int32_t ms);
int32_t audio_receiver_get_preroll_ms(void);
void audio_receiver_set_ap2_buffer_kb(int32_t kb);
int32_t audio_receiver_get_ap2_buffer_kb(void);
bool audio_receiver_get_diag(audio_diag_t *out);

typedef struct {
  const char *codec;
  int sample_rate;
  int channels;
  int bits_per_sample;
  int frame_samples;
  int stream_type;
} audio_codec_info_t;
bool audio_receiver_get_codec_info(audio_codec_info_t *out);
