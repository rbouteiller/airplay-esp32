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
 * Drop the published TXT records and publish them again from the current
 * settings. Unlike init this does not touch the hostname, so it is cheap and
 * safe to call at runtime after changing the model (picker artwork) or the
 * speaker name. A no-op before mdns_airplay_init().
 */
void mdns_airplay_refresh(void);

/** Model identifier currently advertised (override applied, else default). */
const char *mdns_airplay_effective_model(void);
