# Room Calibration

The calibration page at `http://<device-ip>/calibrate` measures a speaker in its room
using a microphone connected to the browser (PC or phone) and fits parametric EQ filters
directly into the [TAS58xx](tas58xx.md) or [Software EQ](software-eq.md) `/bq` chain. It
needs no external measurement software, audio cables, or hardware changes.

!!! note "Tested hardware"

    The sweep generator and browser calibration workflow have been verified on hardware
    with a calibrated USB measurement microphone (miniDSP UMIK-1, from both Windows and
    Android) on a TAS5825M board in single-amp **2-Way Bi-Amp** mode. The Stereo, Mono,
    2.1, dual-amp routing, and software-EQ fallback paths are implemented in the same way,
    but have not yet been verified on hardware.

## How it works

1. The firmware's built-in sweep generator (`/api/sweep`) plays a phase-continuous Farina
   exponential (logarithmic) sine sweep directly through `audio_output` at the active
   hardware sample rate, bypassing resampling and optionally muting the inactive output(s)
   for single-channel sweeps.
2. The browser captures the room response through the Web Audio API (`getUserMedia` with
   echo cancellation, noise suppression, and auto-gain control turned off), applies an
   optional microphone calibration file, and computes the frequency response via Farina
   FFT deconvolution.
3. The page fits per-channel biquad filters and relative output trims (`trim_db`) using
   the same filter model as `/bq`, previews the predicted result, and writes it through
   `/api/bq` and `/api/bq/commit`.

## Browser microphone access over LAN HTTP

Browsers only expose `navigator.mediaDevices.getUserMedia()` in a **secure context**
(`https://` or `localhost`). Because the speaker serves its web UI over plain `http://`
on the local network, one of the following is needed before clicking **Enable Mic**:

- **Chrome / Edge / Brave (desktop and Android):** open
  `chrome://flags/#unsafely-treat-insecure-origin-as-secure` (or `edge://flags/...`),
  add `http://<device-ip>`, set the flag to **Enabled**, and relaunch the browser.
- **Safari (macOS):** enable **Safari → Settings → Advanced → Show features for web
  developers**, then turn on **Develop → WebRTC → Allow Media Capture on Insecure Sites**
  and reload the page. *(iOS Safari does not expose this toggle; use an HTTPS reverse
  proxy or a desktop/Android browser.)*
- **HTTPS reverse proxy:** if the speaker is already reached through a local HTTPS proxy,
  open `https://<your-host>/calibrate` directly — `/api/sweep` accepts same-origin
  `https://` requests.

## Microphone setup

1. Connect a microphone (a calibrated USB measurement mic is recommended, though any
   browser-accessible microphone works) and place it at the listening position.
2. Open `http://<device-ip>/calibrate` and click **Enable Mic**. Check the live input
   meter to confirm signal is reaching the browser.
3. *(Optional)* Under **Mic calibration (.txt, optional)**, click **Choose file** to load
   a microphone calibration file (`.txt`, `.cal`, `.frd`, or `.csv` with frequency and
   offset columns). The file is kept in the browser's `localStorage` across visits.

## Using the page

When the page loads, it reads `/api/bq` and pre-selects a matching speaker setup
(**2-Way Bi-Amp**, **2.1 (Sub + Satellites)**, **Stereo Pair (L + R)**, or **Mono /
Single Speaker**) and crossover frequency if one is already configured.

On boards with two TAS58xx amplifiers, an **Amp routing** selector appears for **2.1**
and **2-Way Bi-Amp** setups (`Amp 1 = Highs/Sats, Amp 2 = Lows/Sub`, `Amp 1 = Lows/Sub,
Amp 2 = Highs/Sats`, or `Amp 1 only`). It is pre-selected automatically when one
amplifier is in PBTL mode or already carries low-pass/high-pass crossover filters.

### Safety checks

- **Master volume:** warns if the speaker is muted or below `-25 dB` (with a **Set Volume
  to −15 dB** shortcut) or above `-5 dB` (to avoid microphone clipping or driver
  overload).
- **Analog gain headroom:** on TAS58xx boards that report their supply voltage, warns
  when manual analog gain exceeds the clean rail limit and offers a one-click reset to
  `Auto`.
- **Crossover protection (Bi-Amp / 2.1):** if no active crossover is loaded for the
  selected routing, sweeping the high-frequency output in Bi-Amp mode is blocked until a
  high-pass filter is active. On single-amp boards, **Install LR24** installs a
  4th-order Linkwitz-Riley split at the chosen crossover frequency (plus a 44 Hz
  Butterworth 2nd-order subsonic high-pass on Output A); on dual-amp boards, configure the
  crossover on `/bq` first. Switching from a single-amp bi-amp crossover back to
  **Stereo** or **Mono** prompts to remove the crossover filters first.

### Steps 1 & 2 — Driver sweeps

Click **Measure** for each driver or channel step and stay quiet while the sweep plays.
If room EQ is already active on the speaker, the page temporarily bypasses non-crossover
room-EQ slots in RAM during baseline sweeps while preserving any low-pass, high-pass,
and polarity-invert filters **regardless of which biquad slot they occupy**, then
restores the previous EQ as soon as the sweep finishes (or if the sweep is aborted or the
tab is closed). Nothing in flash changes until Step 3.

Each capture checks for microphone clipping (`> -0.5 dBFS`) and low signal-to-noise ratio
(`< 15 dB`) before advancing.

### Step 3 — Review & apply

The fitter calculates per-channel parametric EQ filters (including a low-mid baffle-step
shelf candidate when the midrange sits above the bass) and relative `trim_db` level
matching between outputs, preserving any existing low-pass, high-pass, and
polarity-invert sections in place at their original slot indices and leaving spare biquad
slots free for Step 4. If a stereo amplifier is ganged on a single-amp multi-channel
setup, it is un-ganged automatically so left and right receive independent correction.

Click **Apply & Save to Speaker** to write the filters and trims via `/api/bq` and commit
them to flash (`/api/bq/commit`).

### Step 4 — Verify & fine-tune

Run a combined sweep with both outputs active and the saved EQ and trims in place:

- **Polarity check:** in **Bi-Amp / 2.1** mode, flags a cancellation dip (`> 4 dB`)
  around the crossover frequency and offers a one-click polarity invert on the secondary
  output (Output B on single-amp boards, or the low/sub amp on dual-amp boards). In
  **Stereo** mode, flags combined bass cancellation (`60–250 Hz`) relative to the
  individual L/R sweeps and offers **Invert Right**.
- **Fine-tuning:** if polarity is aligned and 1/6-octave deviation remains above
  `1.3 dB`, the page offers **Apply Fine-Tune EQ** using narrow filters (`Q >= 1.2`,
  `>= 1.0 dB` gain). Repeat runs update nearby fine-tune filters in place rather than
  filling all 15 slots.

To re-verify or polish an existing tuning later without re-running Steps 1–3, open
`/calibrate`, enable the microphone, and click directly onto the **Verify & Fine-Tune**
step in the top bar.

## Advanced settings & exports

Expand **Advanced settings & exports** at the bottom of the calibration card to change:

- **Sweep dBFS** (`-35` to `-6 dBFS`, default `-12`; Output B in Bi-Amp mode is capped at
  `-12 dBFS`).
- **Duration** (`2 s`, `3 s`, or `5 s`) and **Averages** (`1x`, `2x`, or `3x` power
  averaging).
- **Max boost** / **Max cut** (`dB`) for the Auto-EQ fitter and **Plot smooth** (`1/12`,
  `1/6`, or `1/3` octave).
- **Export REW .txt** to download the current smoothed frequency response, **Revert EQ to
  Flash** to discard unsaved changes, or **Open Equaliser** to inspect and edit the
  resulting biquad sections on `/bq`.

## HTTP API

The firmware exposes three endpoints used by `/calibrate`:

| Method & Path | Description |
| --- | --- |
| `GET /api/sweep` | Returns current sweep status (`active`, `rate_hz`, `f_start`, `f_end`, `duration_s`, `level_dbfs`, `channel`, `amp`, `pre_silence_ms`, `post_silence_ms`, `total_ms`, `elapsed_ms`). |
| `POST /api/sweep` | Starts a log-sine sweep. Returns `409 Conflict` if another audio source is playing, Bluetooth A2DP is connected, or a sweep is already running. |
| `POST /api/sweep/stop` | Stops an active sweep immediately and restores temporary isolation mutes and the previous source sample rate. |

Example `POST /api/sweep` payload (all fields optional; defaults shown):

```json
{
  "f_start": 20,
  "f_end": 20000,
  "duration_s": 3.0,
  "level_dbfs": -12.0,
  "channel": "both",
  "amp": -1,
  "pre_silence_ms": 400,
  "post_silence_ms": 400,
  "isolate_output": true
}
```

- `channel` accepts `"both"`, `"left"` (or `"a"`), and `"right"` (or `"b"`).
- `amp` selects which TAS58xx amplifier to drive when `isolate_output` is `true`:
  `-1` (default) drives all attached amplifiers, `0` isolates Amp 1 (muting Amp 2 in
  RAM), and `1` isolates Amp 2 (muting Amp 1 in RAM), including PBTL mono amplifiers.
- When `isolate_output` is `true` on a single-channel or single-amp sweep, inactive
  outputs are muted temporarily in RAM (TAS58xx channel mutes across attached amplifiers,
  or a separate volatile software-EQ mute mask that is never written to flash) and both
  I2S channels are driven equally so mono-mix DSPs do not lose 6 dB.
- Any active sweep is stopped automatically before an OTA firmware update starts.
