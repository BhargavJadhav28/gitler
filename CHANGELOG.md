# Changelog

All notable changes to `gitler` are documented here.

## [Unreleased]

## [0.3.0] - 2026-12-25

### Breaking Changes (Rust Library API — wire protocol remains `v3` / `gitler/3`)
- Marked `TransferEvent` as `#[non_exhaustive]`, added `TransferId` correlation across transfer lifecycle events, introduced the `Finalizing` state, and attached shared `Arc<TransferMetrics>` / `Arc<[ManifestEntry]>` payloads on `Approved` and `Prepared`.
- Updated `ApprovalRequest` to carry `transfer_id: TransferId` and share immutable `Arc<[ManifestEntry]>` instead of cloning manifest entry vectors.
- Added `approval_timeout: Option<Duration>` to `ReceiveOptions` and `ConnectionConfig`.
- Wire protocol remains **`v3` (`gitler/3`)** — `gitler v0.3.0` is fully wire-compatible with `gitler v0.2.0` peers.

### TUI & UX Overhaul
- Replaced `indicatif` with an optional, default-enabled `tui` Cargo feature built on Ratatui `0.30` and Crossterm `0.29` (with `futures-util`, `unicode-segmentation`, and `unicode-width`). Use `--no-default-features` for library-only or plain CLI builds without TUI dependencies.
- Added orthogonal 3-axis `RuntimePolicy` (`OutputContract`, `Presentation`, `Interaction`) plus global `--plain` (and `GITLER_PLAIN=1`), `--ascii`, `NO_COLOR`, `CLICOLOR=0`, `CLICOLOR_FORCE`, `GITLER_THEME=dark|light`, `TERM=dumb`, and UTF-8 locale detection, with adaptive TrueColor / ANSI-16 / Plain theming (`src/ui/theme.rs`).
- Added fullscreen `gitler receive` cockpit (`src/ui/receive_ui.rs`) with a cancellation-safe `ApprovalBroker` queue, explicit `ApprovalFocus::Barrier` (`Disconnected` / `NextQueued`) transitions, `>= 30×10` acceptance viewport guard, virtualized scrollable/filterable/sortable `ManifestInspector` (lazy `Option<Vec<u32>>` indices memory-safe up to 1,000,000 files, with `←`/`→` horizontal path pan and scrollable `p` full-path inspect modal), concurrent multi-transfer tracking, bounded session history, toggleable throughput sparkline details (`d`), sanitized log drawer (`l`), grouped 64-hex fingerprint modal (`f`), local IPv4 cycling (`i`), explicit opt-in OSC 52 direct-connect copy (`c`, emitting `gitler send --addr <IP>:<PORT> --fingerprint <64-HEX> -- `), help modal (`?`), and clean permanent exit receipts.
- Added live streaming mDNS Peer Radar (`src/ui/send_ui.rs`) in `gitler send` with fingerprint-keyed stable focus, fuzzy filtering (`/`), rescan (`r`), and fingerprint modal (`f`), paired with delayed (`200ms`) single-line inline progress (`src/ui/inline.rs`) so fast LAN transfers emit no transient flicker.
- Added `gitler peers --watch` / `-w` fullscreen monitor (`src/ui/peers_ui.rs`) and live inline scan counter.
- Added deterministic 3×6 Fingerprint Sigil and 2-word Callsign human recognition aids (`src/ui/identity.rs`, explicitly never a substitute for the full 64-hex fingerprint) with honest trust provenance labels (`Encrypted · Discovery fingerprint matched` vs `Encrypted · Pinned fingerprint`).
- Updated `gitler doctor` wording for truthful diagnostics (noting mDNS daemon start/stop does not test LAN peer discovery and reporting granted UDP buffer sizes), explicitly labeled `max_total_size` as `per transfer`, and added sanitized top-level error formatting (`format_cli_error`).
- Extended terminal sanitization (`src/ui/sanitize.rs`) with `sanitize_for_inspection`, rendering exact `[ESC]` and `[U+XXXX]` markers (escaping literal `[ESC]` and `[U+` substrings with a leading backslash) and full-manifest ASCII fast-path suspicious-name detection shared across fullscreen and line-oriented approval surfaces so distinct malicious filenames cannot visually collide.

### Performance & Reliability
- Added lock-free `TransferMetrics` (including `bytes_committed` in `TransferMetricsSnapshot`) with RAII `StreamGuard` and lazy `emit_with` event construction so unobserved transfers avoid event allocation overhead.
- Bounded `--timeout` on `send` and `peers` to `0..=86400` seconds (24h max).
- Kept `receive_small_file_batch` writer paths zero-clone over shared `Arc<[ManifestEntry]>` and `Bytes`, suppressing `FileSaved` event floods on transfers larger than 20 files unless info logging is enabled.
- Added multi-instance `PeerBrowser` / `DiscoveryEvent` state machine (`PeerCatalogue`) and route-based `local_ipv4_candidates()` in `src/discovery.rs`.
- Added single-subscriber `LogRouter` tracing sink (`src/ui/tracing_sink.rs`) switching atomically between `stderr` and bounded in-memory `LogBuffer`, preventing alternate-screen corruption and keeping machine-mode `--json` stdout pure, flushed per line, and fail-fast on stdout write errors.
- Added `TerminalGuard` RAII mode restoration with an atomic, deadlock-free chained panic restore hook (`src/ui/terminal.rs`) and Unix `SIGTERM` graceful terminal restoration.
- Enforced receiver-side `approval_timeout`, `LinePromptBroker` cancellation barrier clearing stale buffered input before prompting the next sender, `ActiveWriterTracker` blocking-writer settlement before terminal accounting, and clean shutdown coordination for interactive and fullscreen approval flows.
- Expanded `benches/transfer.rs` with `single_256m_metrics`, `small_1000_metrics`, `small_10000_metrics`, and `concurrent_4_recv`, and added real-PTY interactive TUI verification (`tests/pty_tui.rs`).

## [0.2.0] - 2026-12-24

### Breaking Changes
- Upgraded wire protocol from **v2 (`gitler/2`)** to **v3 (`gitler/3`)** (BLAKE3 integrity, streamed manifests, and compact binary data streams). Update both sender and receiver to `v0.2.0+`.

### Protocol v3 & Performance
- Upgraded wire protocol to **v3 (`gitler/3`)** with streamed `ManifestChunk` framing (supporting up to 1,000,000 files and 64 MiB manifests, replacing the old 16 KiB single-frame limit).
- Switched per-file wire integrity hashing from SHA-256 to **BLAKE3** with compact binary data stream headers and status replies (`0x00` OK / `0x01` error).
- Added a 3-stage zero-copy transfer pipeline (`Bytes` with pooled 1 MiB buffers, `write_chunk`/`read_chunk`), concurrent large-file streams (up to 8 for files `>= 256 KiB`), and persistent small-file batch streams (up to 4 for files `< 256 KiB`).
- Added shared `socket2` UDP buffer tuning (`SO_RCVBUF`/`SO_SNDBUF` ladder from 8 MiB to 1 MiB), PLPMTUD probing up to 4096 bytes, and hardware-friendly TLS 1.3 cipher preference (`TLS13_AES_128_GCM_SHA256`).
- Added zero-extra-dependency empirical loopback benchmark harness (`benches/transfer.rs`).

### Security & Reliability
- Modularized the transfer engine into `error`, `transport`, `path`, and `transfer/{mod,pipeline,sender,receiver}`.
- Added atomic sibling `.part` staging (`StagedFile`) with automatic drop cleanup and hard-link publication (with locked `rename` fallback) so partial transfers never appear and existing files are never overwritten.
- Added symlink-confinement checks (`ensure_safe_directory`), prefix-collision validation (`foo` vs `foo/bar`), and cross-platform filename/path rejection.
- Added terminal sanitization stripping ANSI escape sequences, control characters, and Unicode bidi overrides from untrusted peer and file names.
- Made approval and transfers promptly cancellable on sender disconnect, Ctrl+C, or shutdown watch signals, running interactive stdin reads on a dedicated OS thread so Tokio runtime shutdown never blocks.
- Ensured rejected control and data streams wait briefly on `SendStream::stopped()` before dropping the connection so peers receive the actual rejection reason instead of a raced connection close.

### CLI UX
- Added human-readable byte-size parsing for `--max-size` and `--max-total-size` (defaulting to `10GiB` / `50GiB`).
- Added `--dry-run`, `--json` (including JSON-line receiver lifecycle events), and `--quiet` / `-q` flags.
- Added direct connect (`--addr` + `--fingerprint`) bypassing mDNS discovery.
- Added `gitler doctor` (with `--json`) for read-only diagnostics of protocol version, UDP buffers, mDNS health, local IPv4 addresses, and firewall setup.
- Supported `gitler send .`, fast early-exit `--to` discovery (exact 12-hex ID or settled match), and fail-fast input collection before mDNS scanning.
- Replaced per-file progress spam with a throttled aggregate progress bar.

### Testing, Installers & CI/Release
- Added `tests/integration.rs` covering behavioral E2E transfers, concurrent collision safety, raw-QUIC adversarial protocol/crypto/path/symlink/integrity cases, cancellation lifecycles, and CLI binary E2E tests.
- Hardened `install.sh` with direct release download fallback on HTTP 403/429 when `--version vX.Y.Z` is specified, strict size bounds before execution, improved PATH snapshot rollback, and expanded installer tests.
- Updated `install.ps1`, `check.sh`, `docs/release.md`, and CI/release workflows (added macOS CI matrix job, toolchain pinning from `rust-toolchain.toml`, Cargo caching, concurrency cancellation, and dynamic version lookup).
- Updated `README.md` with new CLI flags, security details, and SHA-256 / `gh attestation verify` instructions.

## [0.1.3] - 2026-08-30

- Automatically configure PATH on normal installs when the shell supports it.
- Added `--no-modify-path` and `-NoAddToPath` opt-outs with copy-paste fallback commands.

## [0.1.2] - 2026-08-30

- Fixed PowerShell installer execution through `irm | iex`.
- Hardened Unix release resolution, path safety, and PATH/state rollback.
- Validate PowerShell installer syntax and no-write behavior on PowerShell 5.1 and 7+ in CI.

## [0.1.1] - 2026-08-30

- Added the native binary release, installer, checksum, and provenance
  infrastructure described in the release plan.
- Added security reporting and dual-license distribution files.
- Validate exact-version Release metadata before downloading an installer binary.
- Exercise the PowerShell installer's no-write `-WhatIf` path in CI.
