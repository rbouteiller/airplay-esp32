# Contributing

## Requirements

ESP-IDF **v6.1 or newer**. PlatformIO installs the platform and matching toolchain pinned
in `platformio.ini`, so no manual ESP-IDF install is needed for that route. Clone with
submodules:

```bash
git clone --recursive https://github.com/rbouteiller/airplay-esp32
```

## Licensing of contributions

airplay-esp32 is GPL-3.0-or-later. Contributions are accepted on the same terms — inbound
equals outbound — so by opening a pull request you license your changes under
GPL-3.0-or-later and agree that they may be distributed with the Espressif binary
component exception in `LICENSE-EXCEPTION`. You keep the copyright on what you write.

Please sign off your commits to certify that you have the right to submit them under
[the Developer Certificate of Origin](https://developercertificate.org/):

```bash
git commit -s
```

New C and H files should start with the SPDX header used throughout the tree:

```c
// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later
```

Do not paste code in from projects under a license that is incompatible with the GPL, and
say where it came from when you bring in code that is compatible, so it can be recorded in
`THIRD-PARTY-NOTICES.md`.

## Formatting

C and header files are formatted with `clang-format` 22.1.4 in LLVM style: 2-space indent,
80-column limit. See `.clang-format`.

```bash
python3 -m pip install --user -r requirements-dev.txt
scripts/format.sh           # format everything
scripts/format.sh --check   # check without modifying
```

## Linting

`clang-tidy` runs with the bugprone, performance, portability and readability checks
configured in `.clang-tidy`. Run it from an ESP-IDF environment; it installs `esp-clang`
on first use (a stock `clang-tidy` can't parse the GCC build).

```bash
scripts/lint.sh               # check every source
scripts/lint.sh main/foo.c    # check only these files
scripts/lint.sh --fix         # attempt auto-fixes
```

The configs listed in `scripts/lint.sh` together compile every source. A source none of
them compiles fails the check, so a new board or driver needs a config there.

## Pre-commit hook

A hook auto-formats staged C and H files and runs clang-tidy. Enable it once per clone:

```bash
git config core.hooksPath .githooks
```

## Branches

**Open pull requests against `staging`, not `main`.**

`staging` is the integration branch. Every push to it rebuilds the firmware matrix and
replaces the rolling `beta` pre-release, so anything merged there is immediately
installable from the [browser installer](getting-started/flashing.md#beta-builds) and can
be tried on real hardware before it reaches anyone running a release.

`main` carries stable releases. It is what the documentation site is published from and
what the release install buttons serve, and it moves only when `staging` has proved itself
and a version is tagged.

`version.txt` on `staging` must stay ahead of the latest release or the beta job fails, so
bump it as soon as a release goes out.

!!! warning "Rebase before merging"

    A pull request is checked against `staging` **as it was when the check ran**. If
    another PR merges in the meantime, a green tick can go red on merge — two branches
    that touch different files merge without conflict but can still break the build
    together, which is exactly how the SPIFFS partition overflowed once already.
    Enable *Require branches to be up to date before merging* on `staging`, or rebase
    and wait for a fresh run before merging anything non-trivial.

## CI

On every pull request to `main` or `staging`, and on every push to `main`:

| Job | What it does |
| --- | --- |
| `format-check` | `clang-format` dry run over all C/H files, excluding `components/u8g2` |
| `lint-check` | `scripts/lint.sh`: `clang-tidy` over every source, across the configs that build them |
| `build` | Builds every image, and stamps boards from them |

A pull request that touches only Markdown skips the firmware jobs, so a docs typo does not
cost an ESP-IDF toolchain build.

What gets built is `config/targets.json`. Each **image** there is one compiled firmware,
a chip and its sdkconfig layers. Each **board** is an image with a default board preset
from `config/boards/` stamped in, which only regenerates one source file and relinks, so a
build job compiles its image once and then stamps its boards. Every pull request compiles
every image; a pull request stamps only the boards flagged `"core": true`, while a push to
`main` or `staging` stamps them all. The matrix does not fail fast, and the beta job
publishes whatever succeeded, so one image failing to compile does not withhold the
others.

`scripts/targets.py` turns `config/targets.json` into `CMakePresets.json` and the board
environments of `platformio.ini`, and `scripts/targets.py check` (run in `format-check`)
fails if they are out of date or a published name has no manifest. To build what CI
builds for one image, with ESP-IDF exported:

```bash
scripts/ci_build_image.sh esp32s3 esp32s3 OFF esp32s3 louder-esp32-s3:louder-esp32-s3
```

Binaries land in `out/`.

Tagging `vMAJOR.MINOR.PATCH` triggers a release, which validates the tag against
`version.txt` and publishes merged firmware binaries.

## Adding a board

A board is a board config, not a build, so most boards need no code at all.

1. Write `config/boards/<id>.json`: the board's pins, DAC and display (see
   [Custom board configuration](boards/custom.md)). Its `id` must match the file name and
   its `chip` the chip it is built on. It then appears in the preset list on the Hardware
   page of every image for that chip.
2. For a published firmware, add it to `boards` in `config/targets.json` with its `image`
   and `"publish": true`, run `python3 scripts/targets.py presets`, and add a
   `docs/firmware/<id>.json` manifest whose `parts[0].path` is
   `airplay2-receiver-<id>.bin`. Set `"core": true` only if the board exercises something
   no other core board does. The docs workflow drops a manifest whose binary is missing
   from the release, so a board shows up in the browser installer only once a release
   carries it.
3. Add an install card to `docs/getting-started/flashing.md`, a page under `docs/boards/`
   and its entry in `nav:` in `mkdocs.yml`.

A board that needs code of its own (a power latch, a battery gauge, a touch panel) gets a
`components/boards/support_<name>.c`, selected by the config's `support` value, rather than
a build of its own.

## Testing

Host tests under `tests/` compile the real drivers, the board core and the board config
parser against small mocks, and run in CI's `format-check` job. Beyond those, testing
means flashing real hardware. When submitting a change, say which board and image you
tested on.

## Editing these docs

The site is built with [Zensical](https://zensical.org/) from Markdown in `docs/`. Every
page has an edit link in its top-right corner that takes you straight to the GitHub
editor, so small corrections need no local setup at all.

To preview locally:

```bash
python3 -m pip install -r docs/requirements.txt
zensical serve
```

Then open <http://127.0.0.1:8000>.

Configuration lives in `mkdocs.yml`. Zensical reads that format natively — it is the
successor to Material for MkDocs by the same team, so the file is unchanged from a
Material setup and switching back is just a dependency change.

The build runs in **strict mode**, so a broken internal link fails CI rather than shipping
a dead link. Adding a page means adding it to the `nav` section of `mkdocs.yml`.

Docs and code live in the same repository on purpose: a pull request that changes a GPIO
default or a Kconfig option should update the corresponding page in the same diff.
