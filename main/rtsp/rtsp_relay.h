// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

// MediaRemote relay, as Shairport Sync's mrp_relay.c does it (and an AirPort
// Express before it): nothing is made up here, messages are only passed on.
//
// A controller (a remote-control connection: another iPhone or iPad, or the
// playing iPhone's own) sends MediaRemote messages as POST /command with
// {params: {data}} and X-Apple-StreamID. Each of its streams gets a stream
// number of ours on the source, opened with remoteConrolSessionCreate on the
// source's event channel, and its messages go to the source as POST /command
// on that channel, tagged with that number. The source's replies and updates
// come back as POST /command on its own RTSP connection with the number, and
// go to the controller as POST /command on the controller's event channel.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rtsp_conn.h"

void rtsp_relay_init(void);

// POST /command on a remote-control connection. Until the source accepts the
// stream's session, its messages are held: a controller introduces itself and
// asks for updates only once, so without them it would show nothing.
void rtsp_relay_from_controller(rtsp_conn_t *conn, uint32_t controller_stream,
                                const uint8_t *body, size_t body_len);

// Open the sessions of this controller that are still waiting for the source,
// and send what was held. Call regularly from the controller's own task.
void rtsp_relay_retry(rtsp_conn_t *conn);

// POST /command with X-Apple-StreamID on the source's connection. Returns
// false if the stream is none of ours.
bool rtsp_relay_from_source(uint32_t source_stream, const uint8_t *body,
                            size_t body_len);

// A controller's event connection was accepted (sock) or has closed (-1).
// Serialised with the writes to it.
void rtsp_relay_set_event_client(rtsp_conn_t *conn, int sock);

// A controller connection is going away: forget its streams. Call before its
// sockets are closed.
void rtsp_relay_forget(rtsp_conn_t *conn);

// The source has gone, and its sessions with it: forget every stream. The
// server closes the controller connections; they come back when the relay
// is advertised again.
void rtsp_relay_reset(void);
