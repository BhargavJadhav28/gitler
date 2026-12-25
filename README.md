# gitler

[![CI](https://github.com/BhargavJadhav28/gitler/actions/workflows/ci.yml/badge.svg)](https://github.com/BhargavJadhav28/gitler/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/BhargavJadhav28/gitler)](https://github.com/BhargavJadhav28/gitler/releases/latest)
[![MSRV](https://img.shields.io/badge/MSRV-Rust%201.88%2B-orange)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

Fast, private file drops between devices on the same local network.
`gitler` discovers receivers over mDNS and streams files over encrypted QUIC
with TLS 1.3 certificate pinning and BLAKE3 integrity verification.

[Install](#install) · [Usage](#usage) · [Command reference](#command-reference) · [Security](#security) · [Development](#development) · [Changelog](CHANGELOG.md)

### Highlights

- **Zero-config LAN discovery:** automatic mDNS (`_gitler._udp.local.`) with fast early-exit `--to` matching and direct `--addr` + `--fingerprint` bypass when multicast is blocked.
- **High-throughput QUIC v3 engine (`gitler/3`):** tuned UDP buffers, concurrent large-file streams, persistent small-file batching, streamed manifests (up to 1,000,000 files), and a zero-copy BLAKE3 pipeline.
- **Modern adaptive TUI & CLI UX:** fullscreen `gitler receive` cockpit (virtualized manifest inspector, transition-safe approval queue, concurrent transfers, sparkline details, log drawer, 64-hex fingerprint modal, OSC 52 copy), live streaming `gitler send` peer radar with flicker-free delayed inline progress, and `gitler peers --watch`.
- **Safe by default:** explicit transfer approval, human-readable per-file & per-transfer size limits, atomic `.part` staging without overwriting existing files, symlink confinement, and strict ANSI/bidi/control/invisible terminal sanitization.
- **Single native binary:** zero runtime dependencies, with `--json`, `--quiet`, `--plain`, `--ascii`, `--dry-run`, `gitler doctor`, and `--no-default-features` for minimal non-TUI builds.

### Contents

- [Supported platforms](#supported-platforms)
- [Install](#install) — [Quick install](#quick-install) · [Inspect first](#inspect-first) · [Exact version](#install-an-exact-version) · [PATH options](#path-options) · [Uninstall](#uninstall)
- [Usage](#usage) — [Quick start](#quick-start) · [Interactive TUI controls](#interactive-tui-controls) · [Preview & direct connect](#preview--direct-connect-without-mdns) · [Limits & scripting](#limits-unattended-mode-and-scripting) · [Local diagnostics](#local-diagnostics)
- [Command reference](#command-reference)
- [Troubleshooting](#troubleshooting)
- [Security](#security) — [Verify release downloads](#verify-release-downloads)
- [Development](#development) — [Prerequisites](#prerequisites) · [Build & install](#build--install-from-source) · [Run locally](#run-locally-end-to-end-with-cargo-run) · [Test, lint & docs](#test-lint-docs--packaging) · [Benchmarks](#benchmarks) · [Repository layout](#repository-layout)
- [License](#license)

## Supported platforms

| Platform | Architecture | Minimum requirement | Release asset |
| --- | --- | --- | --- |
| Linux | `x86_64` | glibc 2.35+ | `gitler-vX.Y.Z-linux-x86_64-gnu` |
| macOS | Apple Silicon (`arm64`) | macOS 11+ | `gitler-vX.Y.Z-macos-aarch64` |
| macOS | Intel (`x86_64`) | macOS 11+ | `gitler-vX.Y.Z-macos-x86_64` |
| Windows | `x86_64` | Windows 10/11 x64 (static CRT) | `gitler-vX.Y.Z-windows-x86_64.exe` |

Linux ARM64 and Windows ARM64 prebuilt binaries are not currently published (build from source with Cargo below).

---

## Install

The native release installers require no Rust, Cargo, compiler, administrator
access, or external runtime.

### Quick install

Linux or macOS:

```sh
curl -fsSL https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.ps1 | iex
```

Open a new terminal (or run the printed shell command) and verify:

```sh
gitler --version
gitler doctor
```

Normal installs automatically configure `PATH` when possible:

- **Linux:** adds a managed block to `.bashrc`, `.zshrc`, or `~/.config/fish/conf.d/gitler.fish`.
- **macOS:** adds a managed block to `~/.zshrc` by default (or the detected shell profile).
- **Windows:** adds the per-user install directory to User `Path`.
- If `PATH` cannot be edited automatically, the installer prints copy-paste commands and still completes the install.

Default install locations:

- **Linux / macOS:** `${XDG_DATA_HOME:-$HOME/.local/share}/gitler/bin`
- **Windows:** `%LOCALAPPDATA%\Programs\gitler`

> **Platform notices:** macOS binaries are not notarized and Windows binaries are
> not Authenticode-signed, so Gatekeeper or SmartScreen may show a warning.
> Verify the release source, checksum, and attestation below before allowing the
> executable; do not disable OS security controls globally.

### Inspect first

The convenience commands above execute scripts fetched over HTTPS. To review
the installer before running it:

Linux or macOS:

```sh
mkdir -p "$HOME/Downloads/gitler"
curl --proto '=https' --proto-redir '=https' -fsSL \
  https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.sh \
  -o "$HOME/Downloads/gitler/install.sh"
cat "$HOME/Downloads/gitler/install.sh"
sh "$HOME/Downloads/gitler/install.sh"
```

Windows PowerShell:

```powershell
$installer = Join-Path $env:TEMP 'gitler-install.ps1'
Invoke-WebRequest `
  -Uri 'https://github.com/BhargavJadhav28/gitler/releases/latest/download/install.ps1' `
  -OutFile $installer
Get-Content -LiteralPath $installer
& $installer
```

### Install an exact version

Replace `vX.Y.Z` with a published stable tag (for example `v0.3.0`):

Linux or macOS:

```sh
version=v0.3.0
curl --proto '=https' --proto-redir '=https' -fsSL \
  "https://github.com/BhargavJadhav28/gitler/releases/download/$version/install.sh" \
  -o install.sh
sh install.sh --version "$version"
```

Windows PowerShell:

```powershell
$version = 'v0.3.0'
$installer = Join-Path $env:TEMP 'gitler-install.ps1'
Invoke-WebRequest `
  -Uri "https://github.com/BhargavJadhav28/gitler/releases/download/$version/install.ps1" `
  -OutFile $installer
& $installer -Version $version
```

### PATH options

Disable automatic `PATH` updates:

```sh
sh install.sh --no-modify-path
```

```powershell
& $installer -NoAddToPath
```

To fail the install if `PATH` cannot be updated, pass `--modify-path` (Unix) or
`-AddToPath` (PowerShell).

### Uninstall

Use the installer to remove only managed `gitler` files and an unchanged
installer-owned `PATH` entry (unrelated files are preserved):

```sh
sh install.sh --uninstall --remove-path
```

```powershell
& $installer -Uninstall -RemovePath
```

---

## Usage

### Quick start

1. Start a receiver on the destination device:

```sh
gitler receive --output ./Downloads
```

2. (Optional) List or live-watch receivers on your LAN from the sending device:

```sh
gitler peers
gitler peers --timeout 5
gitler peers --watch
```

3. Send files or directories (including `.` for the current directory):

```sh
gitler send ./report.pdf
gitler send . --to workstation
gitler send ./report.pdf ./photos --to workstation
```

When `--to` is omitted in an interactive terminal, `gitler send` opens a live
streaming mDNS peer radar with arrow/`j`/`k` navigation, `/` filtering, `f`
grouped 64-hex fingerprint inspection, and `r` rescan. Selection focus stays
pinned to the peer's full 32-byte fingerprint so late arrivals never shift the
highlight and departing peers clear focus instead of arming another target.

When `--to` matches a receiver's exact 12-hex ID, discovery returns
immediately; name or ID-prefix matches use a short settle window so ambiguous
peers are still caught.

Streaming inline progress waits `200ms` before drawing so fast LAN transfers
finish directly with a clean permanent receipt and no transient flicker.

### Interactive TUI controls

| View | Keybindings |
| --- | --- |
| `gitler receive` cockpit | `a` accept all files in focused transfer, `n`/`x`/`Esc` decline, `Enter` advance approval barrier (after disconnect or before next queued request), `/` filter manifest, `s` cycle sort (`original` / `size desc` / `path asc`), `j`/`k`/`↑`/`↓` scroll, `←`/`→` pan selected path horizontally, `p` scrollable full sanitized path modal, `d` toggle throughput sparkline details, `l` toggle sanitized log drawer, `f` grouped 64-hex fingerprint modal, `i` cycle local IPv4, `c` copy direct-connect command (OSC 52), `?` help, `q`/`Ctrl+C` graceful shutdown |
| `gitler send` peer radar | `↑`/`↓`/`j`/`k` move focus, `/` filter, `f` fingerprint modal, `r` rescan, `Enter` select, `q`/`Esc`/`Ctrl+C` cancel |
| `gitler peers --watch` | `↑`/`↓`/`j`/`k` move focus, `/` filter, `f` fingerprint modal, `q`/`Esc`/`Ctrl+C` quit |

Note: the fullscreen receiver cockpit displays a deterministic 3×6 fingerprint
sigil and 2-word callsign as a **human recognition aid** only. They are never a
substitute for comparing the full 64-hex SHA-256 fingerprint (press `f` or pass
`--fingerprint`). Trust provenance labels distinguish each state explicitly:
`Discovered via mDNS` (pre-transfer radar), `Encrypted · Discovery fingerprint matched`,
and `Encrypted · Pinned fingerprint`.

### Preview & direct connect (without mDNS)

Validate inputs and inspect the transfer manifest without touching the network:

```sh
gitler send ./photos --dry-run
gitler send . --dry-run --json
```

When multicast mDNS (`UDP 5353`) is blocked (for example on corporate or guest
Wi-Fi), connect directly using the receiver's UDP address and 64-hex SHA-256
certificate fingerprint printed by `gitler receive`:

```sh
gitler send ./report.pdf --addr 192.168.1.20:4242 --fingerprint <64-hex>
```

### Limits, unattended mode, and scripting

Set size caps using human-readable units (`500MB`, `2GiB`, `1.5TiB`, or raw
bytes; defaults are `10GiB` per file and `50GiB` per transfer):

```sh
gitler receive --once --max-size 2GiB --max-total-size 10GiB --output ./Downloads
```

For unattended receiving on a **trusted** local network only:

```sh
gitler receive --accept-all --output ./Downloads
```

For scripting, plain terminals, and automation:

- Pass `--json` to `peers`, `doctor`, `send`, or `receive` (newline-delimited JSON events for `receive`). Conflicts with `--watch` on `peers` and `--quiet` on `send`/`receive`.
- Pass `-q` / `--quiet` to `send` or `receive` to suppress progress bars and non-error stdout messages (conflicts with `--json`).
- Pass `--plain` (or set `GITLER_PLAIN=1`) anywhere to force static plain-text output without dynamic TUI rendering.
- Pass `--ascii` anywhere to use pure ASCII glyphs instead of Unicode box-drawing and icons.
- Respects `NO_COLOR`, `CLICOLOR=0`, `CLICOLOR_FORCE`, `TERM=dumb` (static plain ASCII), and non-UTF-8 locales automatically.
- Set `GITLER_THEME=dark` or `GITLER_THEME=light` to override background polarity detection (otherwise auto-detected from `COLORFGBG` or kept legible on both backgrounds); adapts automatically between TrueColor, ANSI-16, and plain output.
- Pass `-v` (info) or `-vv` (debug) anywhere for diagnostic logs (written to `stderr` outside fullscreen mode so `--json` stdout stays clean; captured in the sanitized `l` log drawer in fullscreen mode).

### Local diagnostics

```sh
gitler doctor
gitler doctor --json
```

Checks `gitler` version, protocol (`v3 / gitler/3`), granted UDP `SO_RCVBUF` /
`SO_SNDBUF` sizes, local mDNS daemon start/stop health (does not test LAN peer
discovery), route-based local IPv4 address candidates, and firewall port
requirements.

---

## Command reference

Global flags: `-v` / `-vv` (verbose logging), `--plain` (disable dynamic TUI / force static text; env: `GITLER_PLAIN=1`), `--ascii` (pure ASCII glyphs).

| Command | Key flags (defaults) | Purpose |
| --- | --- | --- |
| `gitler receive` | `-o, --output <DIR>` (`.`), `-n, --name <NAME>` (hostname), `--once`, `--accept-all`, `--max-size <SIZE>` (`10GiB`), `--max-total-size <SIZE>` (`50GiB` per transfer), `--bind <IPV4>` (`0.0.0.0`), `--port <PORT>` (`0`), `--json`, `-q, --quiet` | Advertise this device over mDNS and receive QUIC transfers |
| `gitler send <PATH>...` | `-t, --to <NAME_OR_ID>`, `--timeout <SECS>` (`3`, max `86400`), `--dry-run`, `--addr <IP:PORT>` + `--fingerprint <64-HEX>`, `--json`, `-q, --quiet` | Send one or more files or directories |
| `gitler peers` | `-t, --timeout <SECS>` (`3`, max `86400`), `-w, --watch`, `--json` | Scan once or live-monitor compatible receivers on the local network |
| `gitler doctor` | `--json` | Run read-only local network, UDP buffer, and mDNS daemon diagnostics |

Run `gitler --help` or `gitler <subcommand> --help` for full details.

---

## Troubleshooting

- **`gitler` is not recognized:** open a new terminal, or run the `export PATH=...` command printed during install.
- **No receivers found:**
  - Confirm both devices are on the same subnet and both run `gitler v0.2.0+` (protocol `v3` / `gitler/3`; `v0.1.x` peers use `v2` and are not shown).
  - Confirm firewalls allow **UDP `5353`** (mDNS) and the receiver's displayed QUIC UDP port.
  - Run `gitler doctor`, or bypass mDNS with `--addr <IP:PORT> --fingerprint <64-hex>`.
- **GitHub API rate limit during install:** pass `--version vX.Y.Z` on Unix (automatically falls back to direct release asset downloads on HTTP 403/429 with strict `SHA256SUMS` and binary verification) or `-Version vX.Y.Z` in PowerShell.

---

## Security

- **Transport & identity:** TLS 1.3 over QUIC (preferring `TLS13_AES_128_GCM_SHA256`). Senders pin the receiver's exact 32-byte SHA-256 certificate fingerprint advertised over mDNS or passed via `--fingerprint`.
- **Integrity & atomicity:** Every file is verified with a **BLAKE3** digest before publication. Incoming data is written to hidden sibling `.part` files (cleaned up automatically on error or cancellation) and published atomically without overwriting existing files (colliding names receive ` (1)`, ` (2)`, ... suffixes).
- **Filesystem & terminal safety:** Destination paths enforce symlink confinement at every parent component and reject traversal, backslashes, Windows reserved device names, and file/directory prefix collisions (`foo` vs `foo/bar`). Peer names, file paths, logs, and top-level error output are stripped of ANSI/VT escape sequences, C0/C1 control characters, Unicode bidi overrides, and invisible format characters; inside the approval inspector they are replaced with exact `[ESC]` and `[U+XXXX]` markers (escaping literal `[ESC]` and `[U+` substrings with a leading backslash) so distinct malicious filenames cannot visually collide.
- **Approval & shutdown safety:** Interactive approval pauses behind explicit transition barriers on sender disconnect or before promoting the next queued request (requiring explicit `Enter` in fullscreen mode or clearing stale buffered input on line-oriented prompts) and blocks fullscreen acceptance below `30x10` while keeping the scrollable `p` full-path modal and decline keys usable. On Unix, `SIGTERM` triggers the same graceful shutdown and terminal restoration path as `SIGINT`.
- **Clipboard safety (OSC 52):** Direct-connect copy (`c` in `gitler receive`) is strictly opt-in, disabled outside fullscreen human mode or when `TERM=dumb`, validated as printable ASCII (≤ 512 bytes), and emits only `gitler send --addr <IP>:<PORT> --fingerprint <64-HEX> -- ` (validated IPv4, numeric port, lowercase hex fingerprint, and trailing `-- ` positional separator — never untrusted device names or paths).
- **Trust boundary & recognition aids:** mDNS itself is unauthenticated, so avoid sending sensitive files on hostile networks without out-of-band fingerprint verification (`--addr` + `--fingerprint`). Deterministic fingerprint sigils and 2-word callsigns are low-entropy **human recognition aids** and never substitute for comparing the full 64-hex fingerprint. Use `--accept-all` only on trusted LANs.

### Verify release downloads

Verify downloaded release assets against `SHA256SUMS`:

```sh
# Linux
sha256sum -c --ignore-missing SHA256SUMS

# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS
```

```powershell
# Windows PowerShell
Get-FileHash .\gitler-vX.Y.Z-windows-x86_64.exe -Algorithm SHA256
```

Verify GitHub build and repository provenance with the GitHub CLI:

```sh
gh attestation verify ./gitler-vX.Y.Z-linux-x86_64-gnu \
  -R BhargavJadhav28/gitler
```

Report vulnerabilities through [`SECURITY.md`](SECURITY.md).

---

## Development

### Prerequisites

- **Rust 1.88+** (MSRV `1.88`). If you use `rustup`, the pinned development toolchain in [`rust-toolchain.toml`](rust-toolchain.toml) (`clippy` and `rustfmt` included) is picked up automatically.
- **Python 3** (Unix only): required to run the real-PTY interactive TUI tests (`tests/pty_tui.rs`).
- Optional for installer checks on Unix: `bash`, `sh`, and `shellcheck`.

Clone the repository:

```sh
git clone https://github.com/BhargavJadhav28/gitler.git
cd gitler
```

### Build & install from source

```sh
# Debug build (fast compilation for development)
cargo build --all-features --locked

# Optimized release build (target/release/gitler)
cargo build --release --all-features --locked

# Build library + plain CLI without optional TUI dependencies (ratatui/crossterm)
cargo build --no-default-features --locked

# Install the locally built binary onto your Cargo PATH (~/.cargo/bin/gitler)
cargo install --path . --locked
```

Cargo features:
- `tui` (default): enables Ratatui `0.30` / Crossterm `0.29` fullscreen cockpits, live peer radar, `peers --watch`, delayed single-line inline progress, and adaptive borderless static views.
- `--no-default-features`: keeps the core library, JSON/NDJSON machine output, plain CLI fallbacks, and line-oriented approval without pulling in TUI crates.

### Run locally end-to-end with `cargo run`

Pass `gitler` flags after `--` (use `--release` when testing transfer speed):

```sh
# 1. Check local UDP buffers & mDNS
cargo run -- doctor

# 2. Terminal 1: start a receiver
cargo run --release -- receive --output /tmp/gitler-out --name dev-box

# 3. Terminal 2: discover and send files
cargo run --release -- peers
cargo run --release -- send ./README.md --to dev-box

# 4. Preview manifest without connecting
cargo run -- send . --dry-run --json

# 5. Direct loopback transfer (copy port & fingerprint from Terminal 1)
cargo run --release -- send ./README.md --addr 127.0.0.1:<PORT> --fingerprint <64-HEX>
```

### Test, lint, docs & packaging

```sh
# Formatting & Clippy (zero warnings allowed)
cargo fmt --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings

# Run the entire Rust test suite (unit, integration, adversarial, CLI E2E, and PTY TUI tests)
cargo test --all-features --locked
cargo test --no-default-features --locked

# Run only unit tests or specific integration suites
cargo test --lib --locked
cargo test --test integration --locked
cargo test --test pty_tui --locked

# Verify rustdoc builds with zero warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked

# Verify crate packaging (checks Cargo.toml exclude rules)
cargo package --locked --allow-dirty

# Validate POSIX installer and release manifest scripts
sh -n install.sh
bash tests/installers/test-manifests.sh
bash tests/installers/test-install-sh.sh
shellcheck install.sh check.sh scripts/release/*.sh tests/installers/*.sh
```

### One-command local workflow (`check.sh`)

```sh
bash check.sh fast   # cargo fmt --check + clippy + all Rust tests
bash check.sh bench  # release loopback benchmark suite
bash check.sh full   # fast + debug/release builds + --help + installer/manifest tests + git diff --check
```

### Benchmarks

Run the zero-dependency empirical benchmark harness ([`benches/transfer.rs`](benches/transfer.rs)):

```sh
cargo bench --bench transfer --locked
```

Measures end-to-end loopback performance in `/dev/shm` when at least `768 MiB` is free (falling back to temp dir) for:
- `single_256m` / `single_256m_metrics`: 256 MiB single-file throughput (MiB/s) + Linux UDP `RcvbufErrors` delta, comparing unobserved vs active `EventSink` + 20 Hz `TransferMetrics` sampling on both sender and receiver (awaiting observer drain inside the timed window)
- `small_200` / `small_1000` / `small_1000_metrics`: batched small-file throughput (`files/s`) including live telemetry verification (zero `FileSaved` flood above 20 files)
- `small_10000_metrics`: 10,000 × 1 KiB small-file batch stress test with active `EventSink` + 20 Hz sampler
- `tiny_4k`: 4 KiB end-to-end connect + transfer + close latency
- `dir_walk_2000`: nested directory traversal speed
- `concurrent_4_recv`: 4 simultaneous 64 MiB loopback senders into 1 receiver with shared `EventSink` + 20 Hz sampler, verifying aggregate throughput and `transfer_id` isolation

### Repository layout

```text
src/
  main.rs                    # Thin CLI entry point with sanitized top-level error formatting
  lib.rs                     # Public library API, CLI command dispatch, and `doctor`
  cli.rs                     # Clap argument model (`--plain`, `--ascii`, `peers --watch`), parsers
  error.rs                   # Unified `GitlerError` hierarchy
  discovery.rs               # mDNS advertisement, streaming `PeerBrowser`, IPv4 ranking/candidates
  security.rs                # Ephemeral TLS 1.3 identity, cipher prefs, SHA-256 pinning
  transport.rs               # `socket2` UDP buffer tuning and LAN QUIC `TransportConfig`
  protocol.rs                # Protocol v3 (`gitler/3`) streamed manifests & binary stream headers
  path.rs                    # Fast walker, path validation, symlink confinement, atomic `StagedFile`
  transfer/                  # UI-agnostic sender, receiver, metrics, and 3-stage BLAKE3 pipeline
  ui/
    mod.rs                   # Always-on core vs `feature = "tui"` module boundary
    policy.rs                # Orthogonal 3-axis `RuntimePolicy` & env/TTY detection
    sanitize.rs              # Plain & inspection-marker (`[ESC]`/`[U+XXXX]`) sanitizer
    identity.rs              # Short ID, callsign, sigil crest, grouped fingerprint, `TrustCopy`
    telemetry.rs             # Unit formatters & `tui`-gated EWMA/ETA/sparkline tracker
    tracing_sink.rs          # Single-subscriber `LogRouter` (stderr vs bounded `LogBuffer`)
    approval.rs              # `LineApprovalHandler` + `tui`-gated cancellation-safe `ApprovalBroker`
    machine.rs               # JSON/NDJSON stdout formatters and plain-text fallbacks
    terminal.rs              # `TerminalGuard` RAII, panic hook, OSC 52 helper (`feature = "tui"`)
    theme.rs                 # Adaptive TrueColor/ANSI-16/Plain theme (`GITLER_THEME`) & glyphs (`feature = "tui"`)
    inline.rs                # Delayed single-line progress & permanent receipts (`feature = "tui"`)
    manifest_inspector.rs    # Virtualized manifest sort/filter/summary (`feature = "tui"`)
    static_views.rs          # `doctor`, `--dry-run`, `peers`, and error blocks (`feature = "tui"`)
    send_ui.rs               # Live streaming `gitler send` peer radar (`feature = "tui"`)
    peers_ui.rs              # Inline scan & fullscreen `peers --watch` (`feature = "tui"`)
    receive_ui.rs            # Fullscreen `gitler receive` cockpit (`feature = "tui"`)
benches/transfer.rs          # Empirical loopback, telemetry, and concurrency benchmark harness
tests/integration.rs         # Behavioral, adversarial QUIC/FS, lifecycle, and CLI E2E tests
tests/pty_tui.rs             # Real-PTY interactive TUI, resize, cleanup, and plain-mode tests
tests/installers/            # POSIX installer & SHA256SUMS manifest fixture tests
install.sh, install.ps1
docs/architecture.md         # Architecture, wire flow, and security design
docs/release.md              # Maintainer release checklist
```

See [`docs/architecture.md`](docs/architecture.md) for architecture details and
[`docs/release.md`](docs/release.md) when preparing a release.

---

## License

Licensed under either of:

- [`MIT`](LICENSE-MIT)
- [`Apache-2.0`](LICENSE-APACHE)
