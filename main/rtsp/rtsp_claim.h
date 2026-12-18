// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// Which RTSP requests take the AirPlay session over (rtsp_server.c's
// claim_session()). No IDF dependencies, so it is host-tested
// (tests/rtsp_claim).
//
// Only a request that starts or drives audio takes the session. Pairing,
// /configure, /feedback and /command do not: a home hub probing the speaker
// with pair-verify, or the Home app adding it, must not stop what is playing.
// A SETUP with isRemoteControlOnly marks a connection as a remote control
// (the Home app's add flow, a second device controlling the one that plays);
// nothing on such a connection takes the session.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
  RTSP_CLAIM_NONE,           // leaves the session alone
  RTSP_CLAIM_SESSION,        // takes the session over
  RTSP_CLAIM_REMOTE_CONTROL, // a SETUP with isRemoteControlOnly: the
                             // connection becomes a remote control
} rtsp_claim_t;

// msg: one whole request (header and Content-Length body), len its length.
// remote_control_only: the connection is already a remote control.
rtsp_claim_t rtsp_request_claim(const uint8_t *msg, size_t len,
                                bool remote_control_only);
