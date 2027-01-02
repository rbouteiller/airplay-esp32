// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

/**
 * Initialize mDNS and advertise AirPlay 2 services
 *
 * This publishes:
 * - _airplay._tcp service (AirPlay 2)
 * - _raop._tcp service (Remote Audio Output Protocol)
 *
 * With all required TXT records for iOS to recognize the device
 */
void mdns_airplay_init(void);

/**
 * Re-read the advertised model from settings and update the TXT records
 *
 * Edits the records of the services already published, so it takes effect
 * without a restart and without dropping a sender's connection. Ignored
 * before mdns_airplay_init() has run.
 */
void mdns_airplay_refresh(void);
