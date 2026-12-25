# Architecture

## Overview

`gitler` ships as a CLI binary backed by a UI-agnostic Rust library (`src/lib.rs`).
Discovery, path safety, framing, TLS pinning, QUIC transport tuning, and file
transfer live in independent modules so a future GUI can drive the same core
services without owning sockets.

## Module boundaries

```mermaid
flowchart TD
    Main[main / lib] --> CLI[cli]
    Main --> UI[ui core / optional tui]
    Main --> Discovery[discovery]
    Main --> Transfer[transfer]
    Main --> Path[path]
    UI --> Discovery
    UI --> Transfer
    Transfer --> Error[error]
    Transfer --> Path
    Transfer --> Protocol[protocol v3]
    Transfer --> Security[security]
    Transfer --> Transport[transport]
    Discovery --> Protocol
    Security --> Transport
    subgraph TransferEngine["transfer/"]
        Mod[mod.rs]
        Sender[sender.rs]
        Receiver[receiver.rs]
        Pipeline[pipeline.rs]
    end
    subgraph UISystem["ui/"]
        UICore["Always-on: policy, sanitize, identity, telemetry, tracing_sink, approval, machine"]
        UITui["feature = tui: terminal, theme, inline, manifest_inspector, static_views, send_ui, peers_ui, receive_ui"]
    end
    Transfer --- TransferEngine
    UI --- UISystem
```

- `cli`: clap argument parsing (including global `--plain`, `--ascii`, `-v` / `-vv`, `peers --watch` / `-w`, and bounded `--timeout` `0..=86400` / 24h), human-readable byte-size parser (`B`, `KB`/`KiB`, `MB`/`MiB`, `GB`/`GiB`, `TB`/`TiB`), and 64-hex fingerprint parser.
- `discovery`: mDNS DNS-SD advertisement, IPv4 LAN address ranking, route-based `local_ipv4_candidates()`, peer validation, fast `--to` early-exit browsing (`discover_peers_fast`), and multi-instance streaming `PeerBrowser` / `DiscoveryEvent` (`PeerUp`, `PeerUpdated`, `PeerDown`, `Error`) backed by `PeerCatalogue` so multiple mDNS records sharing one fingerprint stay unified.
- `error`: unified `GitlerError` enum aggregating module-specific `thiserror` error types.
- `path`: iterative blocking file collection (`collect_files`), cross-platform manifest path validation, prefix-collision rejection, symlink-confined directory creation (`ensure_safe_directory`), and atomic sibling `.part` staging (`StagedFile`).
- `protocol`: wire protocol v3 (`gitler/3`) constants, length-prefixed JSON control frames, streamed `ManifestChunk` framing, and compact binary data stream headers/status replies.
- `security`: ephemeral self-signed certificate generation, TLS 1.3 cipher-suite ordering (`TLS13_AES_128_GCM_SHA256` preferred), and exact SHA-256 certificate fingerprint pinning.
- `transport`: shared `socket2` UDP buffer tuning (`SO_RCVBUF`/`SO_SNDBUF` ladder from 8 MiB down to 1 MiB) and Quinn `TransportConfig`/`EndpointConfig` (large flow-control windows, PLPMTUD up to 4096 bytes, Cubic congestion control, keep-alive and idle timers).
- `transfer`:
  - `mod.rs`: shared configuration structs (`ReceiveOptions`, `ConnectionConfig` with `approval_timeout: Option<Duration>`), correlated `#[non_exhaustive]` `TransferEvent` enum keyed by `TransferId` (`next_transfer_id()`, including `Finalizing`), lock-free `TransferMetrics` / `TransferMetricsSnapshot` (including `bytes_committed` alongside `bytes_transferred` and `files_committed`) + RAII `StreamGuard`, lazy `emit_with` helper (skips constructing events when the sink is absent or closed), `ApprovalRequest` holding shared `Arc<[ManifestEntry]>`, `ApprovalHandler` trait (`AutoApprove`, `RejectAll`), `TransferError`, and shutdown coordination helpers (including `wait_for_termination_signal` handling `SIGINT` and Unix `SIGTERM`).
  - `sender.rs`: manifest preparation, control handshake, cancellation handling, and dispatch across concurrent large-file and batched small-file streams.
  - `receiver.rs`: mDNS advertisement lifecycle, connection concurrency cap, header/manifest validation, cancellable approval with receiver-side `approval_timeout` enforcement, stream dispatch, blocking-writer settlement via `ActiveWriterTracker` before terminal accounting, and graceful rejection flushing before connection drop.
  - `pipeline.rs`: 3-stage zero-copy BLAKE3 pipeline (`Bytes` + pooled 1 MiB buffers, `write_chunk`/`read_chunk`), lock-free `CompletionTracker`, `ActiveWriterTracker` RAII guard keeping shutdown settlement accurate, zero-clone `receive_small_file_batch` writer path (borrows manifest paths from shared `Arc<[ManifestEntry]>` and streams verified `Bytes` straight into `StagedFile`; suppresses `FileSaved` events when `manifest.len() > 20` unless info logging is active), and shared verified-directory cache.
- `ui/` (split into always-on core modules and optional default-enabled `feature = "tui"` Ratatui `0.30` / Crossterm `0.29` views):
  - Always-on core (`--no-default-features` compatible):
    - `policy.rs`: orthogonal 3-axis `RuntimePolicy` resolving `OutputContract` (`Human`, `Json`, `Quiet`), `Presentation` (`Static`, `Inline`, `Fullscreen`), and `Interaction` (`Unavailable`, `LineOriented`, `RawKeyboard`) alongside `ColorMode`, `ColorDepth` (`TrueColor`, `Ansi16`, `None`), `ThemePolarity` (`GITLER_THEME=dark|light` override or `COLORFGBG`/auto), `unicode`, and `osc52_allowed` from CLI flags, `EnvSnapshot` (`GITLER_PLAIN`, `NO_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, `GITLER_THEME`, `COLORFGBG`, `TERM`, `COLORTERM`, UTF-8 locale, multiplexer flags), and `TtySnapshot`.
    - `sanitize.rs`: presentation security boundary — `sanitize_plain` strips ANSI/VT escape sequences (including 8-bit C1 CSI/OSC/DCS/SOS/PM/APC), C0/C1 controls, Unicode bidi overrides/isolates, and invisible format characters; `sanitize_for_inspection` replaces them with exact `[ESC]` and `[U+XXXX]` markers (escaping literal `[ESC]` and `[U+` substrings with a leading backslash) so distinct malicious filenames cannot visually collide.
    - `identity.rs`: deterministic 12-hex short ID (`fingerprint[0..6]`), 16-bit 2-word callsign (`fingerprint[6..8]`), 3×6 symmetric sigil crest (`fingerprint[8..12]`), grouped 64-hex fingerprint display, and honest `TrustCopy` labels (`Encrypted · Discovery fingerprint matched` vs `Encrypted · Pinned fingerprint`).
    - `telemetry.rs`: byte/duration/rate formatters and `tui`-gated `ThroughputTracker` (EWMA rate, peak, gated ETA, rolling 60-bucket sparkline).
    - `tracing_sink.rs`: single-subscriber `LogRouter` installed once at startup switching atomically between `LogTarget::Stderr` and bounded sanitized `LogBuffer` (256 entries × 512 bytes) so background logs never corrupt active alternate-screen frames or `--json` stdout.
    - `approval.rs`: `LineApprovalHandler` (dedicated OS thread so disconnect/Ctrl+C never stalls Tokio shutdown; routes prompts to `stderr` when stdout is JSON/quiet) coordinated by `LinePromptBroker` with an explicit cancellation barrier that clears stale buffered input before prompting the next sender, plus `tui`-gated cancellation-safe bounded `ApprovalBroker` (`APPROVAL_BROKER_CAPACITY = 32`) carrying `ApprovalDropGuard` to emit `BrokerEvent::Cancelled` and fail closed on drop. Both fullscreen and line-oriented approval surfaces share full-manifest ASCII fast-path suspicious-name detection.
    - `machine.rs`: pure JSON/NDJSON stdout formatters (flushing immediately after every NDJSON event line, with fail-fast shutdown when NDJSON stdout writes fail), line peer selector, and plain-text fallbacks for `--no-default-features` builds.
  - Optional `feature = "tui"` interactive and styled views:
    - `terminal.rs`: `TerminalGuard` RAII owner for raw mode, alternate screen, bracketed paste, and cursor hiding with an atomic, deadlock-free chained panic restore hook; `format_direct_connect_command`; and validated `encode_osc52_clipboard`.
    - `theme.rs`: adaptive TrueColor / ANSI-16 / Plain palette using `Color::Reset` backgrounds with `GITLER_THEME=dark|light` polarity adaptation and Unicode/ASCII glyph sets.
    - `inline.rs`: delayed (`200ms`) single-line progress writer (`\r\x1b[2K`, zero DSR queries, cell-accurate truncation to `width - 1`) and permanent send/receive receipts.
    - `manifest_inspector.rs`: virtualized `ManifestInspector` holding lazy `Option<Vec<u32>>` indices (`None` in original order) over shared `Arc<[ManifestEntry]>` (no string cloning or nested folder trees), cooperative async sort/filter offloaded above `5,000` entries with generation-counter cancellation, bounded prefix extension summaries over the first `50,000` entries, and full-manifest ASCII fast-path suspicious-name detection.
    - `static_views.rs`: sanitized cards/tables for `doctor`, `--dry-run`, `peers`, and top-level CLI error blocks (`format_cli_error`).
    - `send_ui.rs`: streaming `PeerRadarState` with focus strictly keyed by full 32-byte fingerprint (late arrivals never shift focus; departing peers clear focus rather than arming another receiver).
    - `peers_ui.rs`: inline `peers` scan progress and fullscreen `PeersWatchState` monitor (`peers --watch`).
    - `receive_ui.rs`: pure, `TestBackend`-testable `ReceiveAppState` cockpit unifying the approval queue with explicit `ApprovalFocus::Barrier` (`Disconnected` / `NextQueued`) transitions, `>= 30×10` acceptance viewport guard, virtualized manifest inspector (with `←`/`→` horizontal path pan and scrollable `p` full-path inspect modal), concurrent multi-transfer view, bounded session history, toggleable sparkline details (`d`), sanitized log drawer (`l`), fingerprint modal (`f`), local IPv4 cycling (`i`), opt-in OSC 52 copy (`c`), and help overlay (`?`).

## Wire flow (`v3` / `gitler/3`)

Wire framing remains unchanged from `v0.2.0`; `gitler v0.3.0` is fully wire-compatible with `v0.2.0` peers.

```mermaid
sequenceDiagram
    participant R as Receiver
    participant M as mDNS
    participant S as Sender

    R->>M: Advertise version=3, name, id, port, SHA-256 fingerprint
    S->>M: Browse _gitler._udp.local (or bypass with --addr + --fingerprint)
    M-->>S: Resolved peer record (early exit on exact ID / settle window on match)
    S->>R: QUIC TLS 1.3 (ALPN gitler/3, AES-128-GCM preferred, pinned fingerprint)
    S->>R: Control bi-stream: TransferHeader + streamed ManifestChunk frames + empty terminator
    R->>R: Validate version, hash ("blake3"), limits, paths, prefix collisions
    R->>R: Run cancellable ApprovalHandler (sender close / shutdown watch)
    R-->>S: TransferResponse (accepted / rejected)
    par Large files (>= 256 KiB, up to 8 concurrent streams)
        S->>R: [0x01][u32 BE index][file bytes][32B BLAKE3 digest]
        R-->>S: [0x00] OK or [0x01][u16 BE len][UTF-8 error]
    and Small files (< 256 KiB, up to 4 persistent batch streams)
        S->>R: [0x02] then repeated ([u32 BE index][bytes][32B BLAKE3 digest]), ending with [u32::MAX]
        R-->>S: [0x00] OK or [0x01][u16 BE len][UTF-8 error]
    end
```

### Framing and integrity details

- Control frames use a big-endian `u32` length prefix followed by JSON, capped at `256 KiB` per frame (`MAX_MESSAGE_LENGTH`).
- Manifests stream as `ManifestChunk` frames terminated by an empty chunk, supporting up to `64 MiB` cumulative JSON (`MAX_MANIFEST_BYTES`) and `1,000,000` files (`MAX_MANIFEST_FILES`).
- Large files (`>= 256 KiB`) flow through a 3-stage zero-copy pipeline: a blocking reader hashes 1 MiB pooled buffers with BLAKE3 and sends immutable `Bytes` to the async QUIC writer (`write_chunk`); the receiver reads via `read_chunk`, streams bytes into a hidden sibling `.part` file while hashing with BLAKE3, verifies the 32-byte digest, and atomically publishes via `hard_link` + unlink (with locked `rename` fallback when hard links are unsupported).
- Small files (`< 256 KiB`) are multiplexed over up to 4 persistent batch streams and verified in memory with BLAKE3 before touching the filesystem.
- Rejection paths flush `TransferResponse { accepted: false }` or `STATUS_ERROR` and wait briefly on `SendStream::stopped()` so peers receive the real rejection reason instead of a raced `CONNECTION_CLOSE`.

## Security decisions

- Receiver identity is ephemeral per process (server-only TLS 1.3). The SHA-256 certificate fingerprint travels in mDNS TXT records (or explicitly via `--fingerprint`) and is pinned during the TLS 1.3 handshake. This detects mismatch between advertisement and endpoint, but mDNS itself is unauthenticated; active first-contact spoofing remains possible on untrusted networks.
- Deterministic fingerprint sigils (3×6 crest) and 2-word callsigns are low-entropy **human recognition aids** only and never substitute for comparing the full 64-hex SHA-256 fingerprint. UI trust labels report provenance honestly (`Encrypted · Discovery fingerprint matched` vs `Encrypted · Pinned fingerprint`).
- Interactive approval is the default with receiver-side `approval_timeout` enforcement; `--accept-all` is intended only for trusted LANs. Size limits are labeled explicitly as `per transfer` (`max_total_size`) alongside per-file `max_size`.
- All untrusted manifest paths are validated before approval and verified against symlinks (`symlink_metadata`) on disk during write.
- Untrusted peer names, device names, file paths, logs, and top-level CLI errors pass through `sanitize_plain` to strip ANSI/VT escape sequences, C0/C1 control characters, Unicode bidi overrides/isolates, and invisible format characters. The approval inspector uses `sanitize_for_inspection` to replace stripped sequences with exact `[ESC]` and `[U+XXXX]` markers (escaping literal `[ESC]` and `[U+` substrings with a leading backslash) so distinct malicious filenames cannot visually collide.
- OSC 52 clipboard emission (`c` in `gitler receive`) is strictly opt-in, disabled outside fullscreen human mode or when `TERM=dumb`, validated as printable ASCII (≤ 512 bytes), and contains only the formatted direct-connect command built from the validated IPv4 address, numeric port, and lowercase hex fingerprint (`gitler send --addr <IP>:<PORT> --fingerprint <64-HEX> -- `) — never untrusted device names or paths.

Recommended next security milestone:

1. Persist Ed25519 device identity in OS config directory with owner-only permissions.
2. Derive TLS identity binding from the persistent key.
3. Store known peer fingerprints using trust-on-first-use.
4. Show a short authentication string for first contact when sensitive mode is enabled.
5. Bind approval decisions to persistent peer identities.

## Benchmarks and testing

- `benches/transfer.rs` provides a zero-extra-dependency empirical loopback harness (using `/dev/shm` when at least `768 MiB` is free, otherwise falling back to temp dir) covering the 5 baseline cases (`single_256m`, `small_200`, `small_1000`, `tiny_4k`, `dir_walk_2000`) plus 4 telemetry and concurrency cases (`single_256m_metrics`, `small_1000_metrics`, `small_10000_metrics`, `concurrent_4_recv`) running an active `EventSink` and 20 Hz `TransferMetrics` sampler across both sender and receiver with observer drain awaited inside the timed window.
- `tests/integration.rs` covers end-to-end behavioral transfers, concurrent collision safety, raw-QUIC adversarial protocol/crypto/path/symlink/integrity attacks, cancellation lifecycles, and CLI binary end-to-end tests.
- `tests/pty_tui.rs` exercises real-PTY interactive TUI flows, terminal resize behavior, mode restoration cleanup, and `--plain` / machine-mode output purity.

## Planned evolution

1. IPv6 scoped-address support.
2. Resumable chunks with content-addressed verification.
3. Persistent trusted peers and configurable approval policy.
4. Core API exposed over event channels for a desktop GUI.
