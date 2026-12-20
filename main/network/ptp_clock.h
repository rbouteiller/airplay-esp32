// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

/**
 * Simple PTP (IEEE 1588) slave for AirPlay time synchronization.
 * Listens for SYNC/FOLLOW_UP messages and tracks offset to PTP master.
 */

/**
 * Initialize and start PTP clock synchronization.
 * Creates a task that listens for PTP multicast messages.
 */
esp_err_t ptp_clock_init(void);

/**
 * Stop PTP clock and free resources.
 */
void ptp_clock_stop(void);

/**
 * Clear PTP clock synchronization state.
 * Resets offset and lock status without stopping the clock.
 * Used when a new session cannot safely reuse the previous clock state.
 */
void ptp_clock_clear(void);

/**
 * Called at TEARDOWN.  If the master is still sending (an accepted sample
 * within the last 2 s), keep the offset, lock and master filter, so the next
 * session from the same master starts without re-locking;
 * otherwise behave like ptp_clock_clear().
 */
void ptp_clock_end_session(void);

/**
 * Check if PTP is locked to a master clock.
 * @return true if synchronized with acceptable accuracy
 */
bool ptp_clock_is_locked(void);

/**
 * Get current PTP time in nanoseconds.
 * Returns local time adjusted by PTP offset.
 * @return PTP time in nanoseconds since epoch
 */
uint64_t ptp_clock_get_time_ns(void);

/**
 * Get current offset from local clock to PTP time in nanoseconds.
 * PTP_time = local_time + offset
 */
int64_t ptp_clock_get_offset_ns(void);

/**
 * Notify the PTP clock that playback is resuming after a pause.
 *
 * If the pause lasted longer than PTP_LONG_PAUSE_THRESHOLD_MS, this
 * resets the asymmetric smoothing filter so the next received PTP sample is
 * accepted unconditionally — mirroring the nqptp "B" (begin) signal behaviour
 * described in nqptp-shm-structures.h.
 *
 * Without this, after a pause long enough for the local crystal to drift,
 * the 1/256-negative-jitter damping would take several minutes to re-converge,
 * causing audible multi-room sync loss on resume.
 *
 * @param pause_duration_ms  Wall-clock length of the pause in milliseconds.
 */
void ptp_clock_notify_resume(uint32_t pause_duration_ms);

/**
 * Enable or disable the Delay_Req exchange.  While enabled, each SYNC from the
 * master (rate limited) is answered with a Delay_Req on UDP 319, which some
 * senders (AirFlash on Windows) require before they start streaming.  Enable
 * it for the duration of an AirPlay session; it is silent otherwise.
 */
void ptp_clock_set_delay_req_enabled(bool enabled);

/**
 * Get synchronization statistics.
 */
typedef struct {
  uint32_t sync_count;        // Number of SYNC messages received
  uint32_t followup_count;    // Number of FOLLOW_UP messages received
  int64_t last_offset_ns;     // Last RAW measured offset (pre-smoothing)
  int64_t filtered_offset_ns; // Filtered/averaged offset (what timing uses)
  uint32_t lock_time_ms;      // Time since lock achieved (0 if not locked)
  uint32_t outlier_count;     // Samples rejected as outliers since start
} ptp_stats_t;

void ptp_clock_get_stats(ptp_stats_t *stats);

/**
 * Restrict the PTP clock to a single master identified by its 8-byte
 * clockIdentity (the value carried in the AirPlay 2 0xD7 anchor packet at
 * offset +20, and in the PTP common-header sourcePortIdentity field at
 * bytes 20-27).
 *
 * Pass 0 to clear the filter (accept any master — the default at startup).
 *
 * When the expected clock_id changes, the filter resets samples and lock
 * state so a stale offset to a previous (possibly wrong) master is not
 * carried over -- unless every sample already came from the new master and
 * the latest, accepted, is under 2 s old, in which case they are kept.  On a
 * network with multiple PTP-speaking Apple devices (HomePods, AppleTVs, other
 * receivers), this is what prevents us from locking to the wrong master and
 * computing nonsense early/late deltas.
 */
void ptp_clock_set_master_clock_id(uint64_t clock_id);

/**
 * Read the current expected master clock_id (0 if none / filter cleared).
 */
uint64_t ptp_clock_get_master_clock_id(void);

/**
 * The group's peers, from SETPEERS/SETPEERSX (IPv4, network byte order; at
 * most 8 are kept).  A PTP master's time is its own device clock, so when the
 * grandmaster moves -- a HomePod joining a playing group takes it from the
 * phone, which sends no new anchor -- the timeline jumps by the difference
 * between the two clocks.  The clock measures that jump and keeps reporting
 * offsets in the anchor's timeline (see ptp_clock_anchor_rebase_ns()), whether
 * the new timeline arrives under the anchor's clock identity or from one of
 * these peers once the anchor's master has been silent for 1 s.  Kept until
 * ptp_clock_clear().
 */
void ptp_clock_set_peers(const uint32_t *ipv4, size_t count);

/**
 * What to subtract from an anchor's network time naming clock_id, to put it in
 * the timeline the offset is reported in: nonzero only for a master followed
 * by handover (see ptp_clock_set_peers()).  Call after
 * ptp_clock_set_master_clock_id() with the same clock_id.
 */
int64_t ptp_clock_anchor_rebase_ns(uint64_t clock_id);
