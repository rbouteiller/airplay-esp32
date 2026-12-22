# Prebuilt firmware

Builds of this tree, kept here so a device can be flashed without a toolchain.

| File | Version | Target | Size | SHA-256 |
|---|---|---|---|---|
| `airplay2-receiver-0.3.11-Astra-esp32c5.bin` | `0.3.11-Astra` (2026-12-22, app only) | ESP32-C5 (ESP32-C5-WROOM-1-N16R8, 16 MB flash / 8 MB PSRAM) | 1,780,656 B | `9FB2B5E37A865EE97CB74246627ACC826894BE20214A7CCB55325D73755AA057` |
| `airplay2-receiver-0.3.11-Astra-factory16m.bin` | `0.3.11-Astra` (2026-12-22, **whole chip, 0x0**) | ESP32-C5 (ESP32-C5-WROOM-1-N16R8, 16 MB flash / 8 MB PSRAM) | 16,777,216 B | `B02541266F0F7193EA073050F8C4F0C032AC0F6B41C9423B1E3B631A553A0097` |

Built with ESP-IDF v6.1, defaults `config/sdkconfig.defaults` + `config/sdkconfig.defaults.c5wroom16`.

## Flashing

Over the air, from the running device (the WebUI does the same thing):

```sh
curl -X POST --data-binary @airplay2-receiver-0.3.11-Astra-esp32c5.bin \
     http://<device-ip>/api/ota/update
```

Over USB (replaces the app partition only, keeps NVS settings):

```sh
esptool --chip esp32c5 -b 460800 --before default-reset --after hard-reset \
    write-flash 0x20000 airplay2-receiver-0.3.11-Astra-esp32c5.bin
```

On a blank or foreign chip that is not enough: the web pages live in the
`storage` partition, not in the app image, so a chip flashed with the app alone
serves whatever pages it already had (or none). The `-factory16m` image is the
bootloader, partition table, OTA data, app and the SPIFFS image with those pages
merged, padded to the whole 16 MB of flash, and goes at 0x0:

```sh
esptool --chip esp32c5 -b 460800 --before default-reset --after hard-reset \
    write-flash 0x0 airplay2-receiver-0.3.11-Astra-factory16m.bin
```

Its NVS region (0x9000-0x18FFF) is left as erased flash on purpose. That region
is the only place in a working chip that ever holds a WiFi SSID and its
password, which is why a flash dump of a configured speaker cannot be published.
From this image a speaker comes up in its own setup access point and joins a
network when someone types the credentials into the web UI; nothing about your
network is in the file, so the same bytes work for anybody.

Full chip erase + partitions: use `build/bootloader/bootloader.bin` at `0x2000`,
`build/partition_table/partition-table.bin` at `0x8000`,
`build/ota_data_initial.bin` at `0x19000`, `build/storage.bin` at `0x620000`.

## What this build does that upstream 35be6fc does not

See [`docs/octopus-fork.md`](../docs/octopus-fork.md). The short version: IPv4
fragment reassembly is on (without it every large ALAC datagram was dropped),
24-bit ALAC decodes at all, the WebUI grew a resource monitor, and the single
RGB LED became a standard-ballistics VU meter with switchable flat/K/A
weighting.

The meter runs in fixed point. The C5 is RV32IMAC with no FPU, so the
per-sample flat/K/A weighting was a stream of libgcc soft-float calls — 9% of
the core back on an active stream once the coefficients are Q28 and the state
carries 14 bits below one int16 LSB. The die temperature comes from the sensor
in the package, every five seconds, as `util.temp_c` and `util.hist_temp` on
`/api/status`.

This board is a separate variant, `BOARD_ESP32C5_WROOM16` in
`components/boards/esp32c5-wroom16/`. The Seeed XIAO ESP32-C5 keeps its own
directory and identity, so a XIAO build no longer reports the WROOM name or its
16 MB / 8 MB description.

Earlier builds (0.3.0, 0.3.1, 0.3.2) are not kept here: they are superseded by
these bytes, and a firmware directory full of near-identical 1.8 MB images
invites flashing the wrong one.

0.3.2 brought the pages up to date: the monitor is one grid carrying CPU, die
temperature and free RAM over the minute, the detail plots fold out behind a
button, PSRAM reads in kilobytes, and the static files answer
`Cache-Control: no-store` so an upload over `/api/fs/upload` shows on the next
reload instead of whenever the browser feels like it.

0.3.3 is a correctness pass on the network side and on the settings page:

- `/ws/logs` drains every WebSocket frame. A frame larger than the 128-byte
  scratch buffer used to leave its payload in the socket, so the next frame was
  parsed out of that payload and the server dropped the connection. A probe that
  sends a 200-byte frame is now answered normally, where before the follow-up
  send died with a reset.
- `log_stream.c` copies the `va_list` before handing it to the original
  `vprintf`; C99 7.15p3 leaves the original indeterminate afterwards.
- The latency card has one Apply for all three fields, instead of an Apply that
  silently belonged to the buffer-depth row only.
- The log page opens the socket before fetching history and drops the overlap,
  so lines emitted while the history request was in flight are no longer lost.
- `CONFIG_LWIP_IP4_REASSEMBLY` and `CONFIG_LWIP_IP_REASS_MAX_PBUFS` are pinned in
  the board defaults. They were only ever set in the local, git-ignored
  `sdkconfig`; a fresh clone got IDF 6.x's default of `n` for reassembly and
  dropped fragmented ALAC frames before the decoder saw them.

0.3.4 fixes the history merge on the log page, which 0.3.3 got wrong: it
compared a WebSocket message against a history line, but a message there is a
ring chunk of up to 1024 bytes — several lines, or half of one — so nothing
matched and the overlapping backlog was drawn twice. The merge now compares the
uptime in the line prefix (`I (2457300) ...`), which is unique and ordered, and
holds a partial trailing line until the rest of it arrives. A much smaller
number means the device rebooted, so those lines are kept.

0.3.5 fixes what 0.3.4's merge still got wrong. The uptime prefix is not the
first character of the line: this build has `CONFIG_LOG_COLORS=y`, so every
line starts with an ANSI SGR sequence (`[0;32m` for info), and a pattern
that looked for a level letter at position 0 never matched. Nothing was
deduplicated, and the backlog the history fetch had already drawn was drawn a
second time by the socket; that is the duplication seen on the page. Leading
SGR sequences are now skipped before the uptime is read.

The rest of the page state is reset where it belongs. A partial line left in
the carry buffer used to survive a reconnect and be glued onto the first line
of the new connection, so the close handler now clears it, and clears the
uptime baseline too: a reboot restarts uptimes at zero and a stale baseline
would drop everything after it. The baseline after the history fetch is the
last non-empty line of the snapshot, whole or cut, and the history is treated
as a stream of lines rather than as a unit, so a chunk that starts mid-line no
longer shifts every later comparison.

0.3.6 changes how the log page decides that a line has already been drawn.
0.3.5 keyed on the uptime alone and dropped anything at or below the newest one
seen; the uptime has millisecond resolution, so the second and later messages of
a burst that lands in the same millisecond were thrown away -- at boot several
lines share `I (2046)`, and only the first survived. The key is now the pair
(uptime, text), kept in a 512-entry window, which also makes a chunk that
arrives slightly out of order harmless.

The reboot check moved from the line to the chunk: a fresh socket legitimately
replays backlog that starts hundreds of seconds in the past, and testing a
single line against the newest uptime read that as a reboot and cleared the
window, which put the whole backlog back on screen. Only when even the newest
line of a chunk is far behind what has been drawn is the window dropped.

Measured on the device with the page open for 12 s: 738 lines, no duplicated
tail, and the 39 same-millisecond groups all present, where 0.3.5 had kept only
the first line of each.

0.3.7 stops the log page from guessing a reboot out of the stream, and makes the
view survive one.

0.3.6 tested the newest uptime of each incoming chunk against the newest drawn
one with a 5 s allowance. That held for a page that was open while the ring
drained, but the ring keeps 8 KB and a socket without a viewer leaves the data
there: reattaching after ~80 s of a closed page delivered backlog whose newest
line sat a minute behind, the window was cleared, and the whole overlap was
drawn again -- measured 50 duplicated lines. The stream cannot tell that case
apart from a reboot, so the page now asks the device: /api/system/info returns
uptime_s, sampled once per connection, and a sample that lags the wall clock by
more than 5 s (the field is seconds, so the allowance is seconds too) is a
reboot and drops the window.

The sample has to land before the first chunk is judged -- the boot lines of a
restarted device share their uptimes and text with the previous run, and only a
cleared window lets them through -- so lines are held in a pending buffer until
that promise resolves, and only the newest connection may release it: a socket
is created only when none is open, and each connection carries a generation tag
that invalidates the callbacks of the one it replaced.

A reboot also means the early boot lines are gone. The broadcast ring holds the
last ~100 lines and the page reattaches seconds after boot, so a device that has
written ~18 s of startup log before the page returns leaves nothing of it in the
stream: the new run began at `I (18766)` while the device had logged from
`I (1926)`, and those lines were simply not sent. They are still in the 512 KB
history, so a detected reboot rebuilds the whole view from
/api/log/history?tail=131072 and then continues live.

Measured on the device: with the page open across an /api/system/restart, the
view came back with a single continuous run from `I (1926)` to `I (48006)` and no
duplicated line; leaving the page for 95 s and returning gave 280 lines with no
duplicates at all.

0.3.8 deletes the reboot inference instead of repairing it a fourth time. The
0.3.7 sample answered "did the device restart" with one number taken once per
connection, and each of the four ways that number can be wrong was a way to
draw the log twice or not at all: a sample that fails is never retried on that
socket; a sample taken in the first seconds of uptime is close enough to the
elapsed time that a restart stays inside the 5 s allowance; a socket that drops
while the reload triggered by a reboot is in flight throws the reload away and
the replacement believes the reboot was already handled; and a reload that
fails has already emptied the queue of chunks that arrived meanwhile.

None of that machinery is needed. The history endpoint holds the whole run --
512 KB, rewritten from the first line after a restart -- while the ring holds
8 KB and a socket is only ever a live tail. So every connection now rebuilds
the view from `/api/log/history?tail=131072`, and nothing is inferred from
uptime arithmetic, from sampling, or from the shape of the stream:

- The snapshot replaces the view only once it is in hand. A failed request
  leaves what is on screen untouched and then feeds the chunks it held, so no
  line is dropped and nothing is cleared blindly.
- Chunks that arrive while the request is in flight are queued and replayed
  through the same (uptime, text) filter that the snapshot seeded, so the
  overlap between snapshot and ring is drawn once.
- Every connection starts its own reload, including the one that replaced a
  socket which died mid-reload, so a reboot's history is fetched as often as it
  takes to land.
- The half line held from an old socket is dropped on close, and the snapshot's
  own partial last line is shown but not carried.

Measured on the device: first load 813 history lines plus the live tail, one
duplicate -- and that one is in the device's own history, two identical
`httpd_sock_err` lines at the same millisecond. Reloading the page gives 181
lines from `I (1926)` with none duplicated. Restarting the device with the page
open gives 151 lines from `I (1926)`, all unique, and the newer run continues
from there.

0.3.9 fixes what 0.3.8 assumed about the snapshot. It treated any resolved
`fetch` as a history: `/api/log/history` answers 403 for an untrusted client,
500 when it cannot allocate the copy, and an empty 200 when the history ring was
never allocated in PSRAM (the firmware says so: "History ring unavailable"), and
`fetch` resolves for all three. The view was cleared and the error body drawn in
its place, or cleared to nothing, on every reconnect.

A response is now a snapshot only if it carries at least one line with an uptime
prefix. A dropped request or a busy 500 is asked again twice, two seconds apart;
with no usable snapshot the view is rebuilt from the ring the socket replayed
from its oldest byte instead. That fallback is also what keeps the boot lines of
a restart when history cannot be fetched: an empty view has no keys, so the new
run's lines cannot be mistaken for the previous run's and dropped. And no
connection keeps keys describing a run it could not load -- which is what made a
failed reload after a reboot swallow the repeated boot lines.

Measured on the device: 628 lines from `I (1926)` on load, none duplicated;
`/api/system/restart` with the page open gives 156 lines from `I (1926)`, all
unique. A 7-case node test of the merge -- first load, reconnect with backlog,
500 `No memory`, 403 `Forbidden`, empty 200, one dropped request, two sockets
dying mid-reload -- passes with no duplicates and no error text in the view.

0.3.10 stops asking again the questions that have already been answered. 0.3.9
treated every unusable response as temporary: two retries, two seconds apart,
before falling back. But a 4xx answers something about this client and an empty
200 answers something about the history ring itself -- the firmware allocates
the ring once at startup and warns when it cannot -- and neither can turn into a
snapshot four seconds later. While those retries ran, `bootReady` was false and
the socket's chunks were held back, so every load and every reconnect on such a
device stalled for seconds before showing the replay it already had.

The three answers are now told apart. A 403 is not retried and an empty 200 is
not retried; a 500 (the copy failing under memory pressure) and a dropped
request are, because those can clear. The fallback path itself is unchanged:
with no snapshot, the view is rebuilt from the ring the socket replayed, and no
connection keeps keys describing a run it could not load.

Measured on the device: 0.3.10 loads 0.3.9's numbers unchanged -- history from
`I (1926)` with no duplication, restart with the page open continuous from
`I (1926)` -- and the 7-case node test now also asserts how many times the
history is asked for: three times for a 500, once for a 403, once for an empty
200, twice for one dropped request.

0.3.11 closes the other half of the same hole. 0.3.10 taught `resync()` which
answers are worth asking for again, but it hung that judgement off a rejected
`fetch` -- and a resolved `fetch` only promises headers.  If the body transfer
then died, `r.text()` rejected, the chain stopped there with `bootReady` still
false, and the socket's lines stayed held until the socket closed: exactly the
freeze the retry rules exist to prevent, reached by a different door.

The body's rejection is now treated as a dropped request (two more asks, 2 s
apart), and a last-resort catch rebuilds from the ring instead of leaving the
view waiting on a promise that died.  Nothing else moved: the classification of
403 / empty 200 / 5xx from 0.3.10 is unchanged.

Measured on the device: 341 lines from `I (1926)`, all unique.  The node test is
now 9 cases -- the seven from 0.3.9 plus a body failure that clears on the second
ask (2 history requests, snapshot lands) and one that never clears (3 requests,
then the ring's replay, no stall).
