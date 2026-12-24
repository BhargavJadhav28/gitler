# Architecture

## Overview

`gitler` ships as a CLI binary backed by a UI-agnostic Rust library (`src/lib.rs`).
Discovery, path safety, framing, TLS pinning, QUIC transport tuning, and file
transfer live in independent modules so a future GUI can drive the same core
services without owning sockets.

## Module boundaries

```mermaid
flowchart TD
    CLI[cli / main / ui] --> Discovery[discovery]
    CLI --> Transfer[transfer]
    CLI --> Path[path]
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
    Transfer --- TransferEngine
```

- `cli`: clap argument parsing, human-readable byte-size parser (`B`, `KB`/`KiB`, `MB`/`MiB`, `GB`/`GiB`, `TB`/`TiB`), and 64-hex fingerprint parser.
- `discovery`: mDNS DNS-SD advertisement, IPv4 LAN address ranking, peer validation, and fast `--to` early-exit browsing (`discover_peers_fast`).
- `error`: unified `GitlerError` enum aggregating module-specific `thiserror` error types.
- `path`: iterative blocking file collection (`collect_files`), cross-platform manifest path validation, prefix-collision rejection, symlink-confined directory creation (`ensure_safe_directory`), and atomic sibling `.part` staging (`StagedFile`).
- `protocol`: wire protocol v3 (`gitler/3`) constants, length-prefixed JSON control frames, streamed `ManifestChunk` framing, and compact binary data stream headers/status replies.
- `security`: ephemeral self-signed certificate generation, TLS 1.3 cipher-suite ordering (`TLS13_AES_128_GCM_SHA256` preferred), and exact SHA-256 certificate fingerprint pinning.
- `transport`: shared `socket2` UDP buffer tuning (`SO_RCVBUF`/`SO_SNDBUF` ladder from 8 MiB down to 1 MiB) and Quinn `TransportConfig`/`EndpointConfig` (large flow-control windows, PLPMTUD up to 4096 bytes, Cubic congestion control, keep-alive and idle timers).
- `transfer`:
  - `mod.rs`: shared configuration structs, `TransferEvent` enum, `ApprovalHandler` trait (`AutoApprove`, `RejectAll`), `TransferError`, and shutdown coordination helpers.
  - `sender.rs`: manifest preparation, control handshake, cancellation handling, and dispatch across concurrent large-file and batched small-file streams.
  - `receiver.rs`: mDNS advertisement lifecycle, connection concurrency cap, header/manifest validation, cancellable approval, stream dispatch, and graceful rejection flushing before connection drop.
  - `pipeline.rs`: 3-stage zero-copy BLAKE3 pipeline (`Bytes` + pooled 1 MiB buffers, `write_chunk`/`read_chunk`), lock-free `CompletionTracker`, and shared verified-directory cache.
- `ui`: aggregate throttled progress bar, JSON/quiet/normal output modes, peer selection, interactive approval (on a dedicated OS thread so disconnect/Ctrl+C never stalls Tokio shutdown), and ANSI/control/bidi terminal sanitization.

## Wire flow (`v3` / `gitler/3`)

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

- Receiver identity is ephemeral per process. The SHA-256 certificate fingerprint travels in mDNS TXT records (or explicitly via `--fingerprint`) and is pinned during the TLS 1.3 handshake. This detects mismatch between advertisement and endpoint, but mDNS itself is unauthenticated; active first-contact spoofing remains possible on untrusted networks.
- Interactive approval is the default; `--accept-all` is intended only for trusted LANs.
- All untrusted manifest paths are validated before approval and verified against symlinks (`symlink_metadata`) on disk during write.
- Untrusted peer names, device names, and file paths are sanitized to strip ANSI CSI/OSC/escape sequences, control characters, and Unicode bidi overrides before terminal rendering.

Recommended next security milestone:

1. Persist Ed25519 device identity in OS config directory with owner-only permissions.
2. Derive TLS identity binding from the persistent key.
3. Store known peer fingerprints using trust-on-first-use.
4. Show a short authentication string for first contact when sensitive mode is enabled.
5. Bind approval decisions to persistent peer identities.

## Benchmarks and testing

- `benches/transfer.rs` provides a zero-extra-dependency empirical loopback harness covering `single_256m`, `small_200`, `small_1000`, `tiny_4k`, and `dir_walk_2000` (using `/dev/shm` when writable).
- `tests/integration.rs` covers end-to-end behavioral transfers, concurrent collision safety, raw-QUIC adversarial protocol/crypto/path/symlink/integrity attacks, cancellation lifecycles, and CLI binary end-to-end tests.

## Planned evolution

1. IPv6 scoped-address support.
2. Resumable chunks with content-addressed verification.
3. Persistent trusted peers and configurable approval policy.
4. Core API exposed over event channels for a desktop GUI.
