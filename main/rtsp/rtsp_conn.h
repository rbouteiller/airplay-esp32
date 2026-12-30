// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "hap.h"

/**
 * RTSP Connection State Management
 * Consolidates all session state for an AirPlay connection
 */

// Data connections a remote control may hold open at once on its type 130
// data port (one per stream it set up and has not closed).
#define RTSP_RC_DATA_CLIENTS 4

// Forward declaration
typedef struct rtsp_conn rtsp_conn_t;

/**
 * Connection state struct - consolidates all session state
 */
struct rtsp_conn {
  // HAP session for pairing/encryption
  hap_session_t *hap_session;
  bool encrypted_mode;

  // AirPlay volume: 0 dB = max, -30 dB = mute
  float volume_db;

  // Audio streaming state
  bool stream_active;
  bool stream_paused;
  int64_t stream_type;    // 96=UDP realtime, 103=TCP buffered
  uint16_t data_port;     // UDP port for audio data (type 96)
  uint16_t control_port;  // UDP port for control (retransmit requests)
  uint16_t timing_port;   // UDP port for timing (our local port)
  uint16_t event_port;    // TCP port for server->client events
  uint16_t buffered_port; // TCP port for buffered audio (type 103)
  int data_socket;
  int control_socket;
  int event_socket; // TCP listener for event port

  // Client address for NTP timing requests (AirPlay 1, or AirPlay 2 with
  // timingProtocol NTP)
  uint32_t client_ip;           // Client IP (network byte order)
  uint16_t client_timing_port;  // Client's timing port (for sending requests)
  uint16_t client_control_port; // Client's control port

  // Codec info from ANNOUNCE/SETUP
  char codec[32];
  int sample_rate;
  int channels;
  int bits_per_sample;

  // DACP identifiers for sending commands back to the client
  char dacp_id[32];       // DACP-ID header (hex string)
  char active_remote[32]; // Active-Remote header (token string)

  // Owns the session: set by the server before each request it dispatches.
  // Only the owner's tagged /command is relayed to the controllers.
  bool owns_session;

  // A remote-control connection (its SETUP said isRemoteControlOnly): the
  // Home app adding the speaker, or a second device controlling the one that
  // plays. It never owns the session and never touches audio, NTP, PTP or
  // the session's event channel; it has event and data ports of its own.
  // Every socket of it is read and drained: Wi-Fi receive buffers are handed
  // to lwIP uncopied, so data left unread in one starves the audio stream.
  bool remote_control_only;
  bool rc_relay_pending;         // a stream waits for its session on the source
  int rc_event_client;           // the controller's event connection, accepted
  uint32_t rc_event_bytes;       // received on it, discarded
  uint64_t rc_event_write_nonce; // our requests on it (rtsp_relay.c)
  int rc_data_socket;            // listener for the type 130 data stream
  uint16_t rc_data_port;         // its port
  uint32_t rc_stream_cnt;        // type 130 streams set up, for their streamID
  int rc_data_clients[RTSP_RC_DATA_CLIENTS];    // its accepted connections
  uint32_t rc_data_bytes[RTSP_RC_DATA_CLIENTS]; // received, discarded

  // AirPlay protocol version detected from request shape:
  //   0 = unknown (handshake not complete)
  //   1 = classic RAOP (Apple-Challenge / rsaaeskey / Transport: header)
  //   2 = AirPlay 2 (HAP / bplist streams)
  uint8_t protocol_version;
};

/**
 * Create a new connection state
 * @return Allocated connection state, or NULL on failure
 */
rtsp_conn_t *rtsp_conn_create(void);

/**
 * Free connection state and associated resources
 */
void rtsp_conn_free(rtsp_conn_t *conn);

/**
 * Reset stream-related state (called on stream teardown)
 * Keeps session alive but clears audio stream state
 */
void rtsp_conn_reset_stream(rtsp_conn_t *conn);

/**
 * Full cleanup when connection closes
 * Stops audio, closes sockets, clears PTP
 */
void rtsp_conn_cleanup(rtsp_conn_t *conn);

/**
 * Set volume in dB: the session's level, the cached setting and the DAC
 * @param conn Connection state
 * @param volume_db Volume in dB (0 = max, -30 = mute)
 */
void rtsp_conn_set_volume(rtsp_conn_t *conn, float volume_db);
