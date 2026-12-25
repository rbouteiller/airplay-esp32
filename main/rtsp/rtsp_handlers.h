// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#include "rtsp_conn.h"
#include "rtsp_message.h"

/**
 * RTSP Method Handler Dispatch Table
 * Inspired by shairport-sync's method_handlers pattern
 */

/**
 * AirPlay feature bits, as (hi << 32) | lo.
 *
 * Key bits:
 *   Bit 38: SupportsCoreUtilsPairingAndEncryption
 *   Bit 46: SupportsHKPairingAndAccessControl
 *   Bit 47: undocumented; shairport-sync finds the Home app needs it too
 *   Bit 48: SupportsTransientPairing
 * AirPlay 1 strips the pairing/encryption bits so iOS uses classic RAOP.
 */
uint64_t airplay_features(void);

/**
 * Model reported in mDNS (model, am) and /info. Deliberately not an Apple
 * identifier: with model=AudioAccessory5,1 (HomePod mini) the speaker never
 * appears under Add Accessory -> More options in the Home app, which sets
 * HomePods up through their own flow. shairport-sync ("ShairportSync") and
 * third-party speakers advertise their own model and are listed.
 */
#define AIRPLAY_MODEL "airplay-esp32"

/**
 * AirPlay status flags, advertised as flags/sf and in /info statusFlags.
 *   Bit 2:  audio cable attached (always)
 *   Bit 10: DeviceWasSetupForHKAccessControl, once the Home app has turned
 *           HomeKit access control on through POST /configure
 *   Bit 11: DeviceSupportsRelay, while the session belongs to a sender whose
 *           initial SETUP said senderSupportsRelay: other devices may then
 *           reach it for MediaRemote through this speaker
 */
uint32_t airplay_status_flags(void);

/**
 * What the session owner's initial SETUP said about its group and the
 * MediaRemote relay, for the mDNS records. All clear while nothing plays.
 */
typedef struct {
  bool relay;            // senderSupportsRelay: status flag bit 11
  bool group_has_leader; // groupContainsGroupLeader: gcgl
  char group_uuid[40];   // groupUUID, empty for none
} rtsp_session_advert_t;

void rtsp_session_advert_get(rtsp_session_advert_t *out);

/** Called when the session ends or another connection takes it over. */
void rtsp_session_advert_clear(void);

/** Called (from the RTSP task) whenever the advert changes. */
void rtsp_session_advert_set_change_cb(void (*cb)(void));

// Audio buffer size for buffered streams (type 103).  The sender queues this
// much audio ahead, and on a seek/skip every queued byte is stale but still has
// to cross the link before the new track arrives.  Under BT coexistence the
// link only manages ~0.6 Mbit/s, so 1 MB (5.9 s) cost ~2 s of pure drain per
// seek.  512 KB (~3 s) still exceeds the ring's observed steady-state fill.
#define AP2_AUDIO_BUFFER_SIZE (512 * 1024)

// Realtime (type 96) is paced over UDP and never queues ahead on the sender, so
// none of the above applies to it.  Kept at the original advertisement.
#define AP2_REALTIME_AUDIO_BUFFER_SIZE (1 * 1024 * 1024)

// Include for audio_format_t
#include "audio_receiver.h"

/**
 * Codec registry entry
 */
typedef struct {
  const char *name; // Codec name: "ALAC", "AAC", "OPUS"
  int64_t type_id;  // bplist "ct" value (2=ALAC, 4=AAC, 8=AAC-ELD)
} rtsp_codec_t;

/**
 * Configure audio format from codec type ID
 * Looks up codec in registry and calls its configure function.
 * @param type_id Codec type from bplist "ct" field
 * @param fmt Audio format struct to configure
 * @param sample_rate Sample rate from bplist
 * @param samples_per_frame Samples per frame from bplist
 * @return true if codec found and configured, false otherwise
 */
bool rtsp_codec_configure(int64_t type_id, audio_format_t *fmt,
                          int64_t sample_rate, int64_t samples_per_frame);

/**
 * Handler function type
 */
typedef void (*rtsp_handler_fn)(int socket, rtsp_conn_t *conn,
                                const rtsp_request_t *req,
                                const uint8_t *raw_request, size_t raw_len);

/**
 * Method handler entry
 */
typedef struct {
  const char *method;
  rtsp_handler_fn handler;
} rtsp_method_handler_t;

/**
 * Dispatch RTSP request to appropriate handler
 * @param socket Client socket
 * @param conn Connection state
 * @param raw_request Raw request data
 * @param raw_len Length of raw request
 * @return 0 on success, -1 on error
 */
int rtsp_dispatch(int socket, rtsp_conn_t *conn, const uint8_t *raw_request,
                  size_t raw_len);

/**
 * Get device ID string (MAC address format)
 * @param device_id Output buffer (at least 18 bytes)
 * @param len Buffer size
 */
void rtsp_get_device_id(char *device_id, size_t len);

// A remote-control connection's own sockets: accept the controller's event
// and data connections and drain them, logging what arrives. Waits up to
// timeout_ms for any of them or for the RTSP socket, and returns true once
// the RTSP socket has data (or select fails), so the caller reads it.
bool rtsp_remote_control_wait(int rtsp_socket, rtsp_conn_t *conn,
                              int timeout_ms);

// Event port task management
esp_err_t rtsp_start_event_port_task(int listen_socket);
void rtsp_stop_event_port_task(void);
int rtsp_event_port_listen_socket(void);

// The accepted event connection for rtsp_events.c. lock returns
// the socket (-1: none) and always takes the lock; call unlock afterwards.
int rtsp_event_client_lock(void);
void rtsp_event_client_unlock(void);
bool rtsp_event_client_connected(void);
