//! UI-agnostic QUIC file transfer engine for senders and receivers.

mod pipeline;
mod receiver;
mod sender;

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use tokio::{
    sync::{mpsc, watch},
    time::timeout,
};

use crate::protocol::{ManifestEntry, ProtocolError};

pub use pipeline::{
    BATCH_WORKER_COUNT, MAX_CONCURRENT_LARGE_STREAMS, PIPELINE_CHUNK_SIZE, SMALL_FILE_THRESHOLD,
};
pub use receiver::{handle_connection, receive_files_with_events};
pub use sender::{send_collected_files_with_events, send_files, send_files_with_events};

/// Default maximum permitted size for a single received file (10 GiB).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 10 * 1024 * 1024 * 1024;
/// Default maximum permitted total size for an entire received transfer (50 GiB).
pub const DEFAULT_MAX_TOTAL_SIZE: u64 = 50 * 1024 * 1024 * 1024;
/// Maximum time a sender waits for interactive human approval on the receiver.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) const CONTROL_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const MANIFEST_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const CHUNK_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const REJECTION_FLUSH_TIMEOUT: Duration = Duration::from_millis(250);
pub(crate) const MAX_ACTIVE_TRANSFERS: usize = 8;
pub(crate) const VERBOSE_SAVE_THRESHOLD: usize = 20;

static NEXT_TRANSFER_ID: AtomicU64 = AtomicU64::new(1);

/// Unique identifier correlating all lifecycle events and metrics for a single transfer.
pub type TransferId = u64;

/// Returns a monotonically increasing [`TransferId`] starting at `1`.
pub fn next_transfer_id() -> TransferId {
    NEXT_TRANSFER_ID.fetch_add(1, Ordering::Relaxed)
}

/// Lock-free progress telemetry shared between a transfer engine and observers.
///
/// All counters use [`Ordering::Relaxed`] because each field is an independent observational metric.
#[derive(Debug)]
pub struct TransferMetrics {
    bytes_transferred: AtomicU64,
    bytes_committed: AtomicU64,
    files_committed: AtomicU64,
    active_streams: AtomicUsize,
    sampled_file_index: AtomicUsize,
}

impl Default for TransferMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferMetrics {
    /// Creates zeroed metrics with no sampled file index yet.
    pub const fn new() -> Self {
        Self {
            bytes_transferred: AtomicU64::new(0),
            bytes_committed: AtomicU64::new(0),
            files_committed: AtomicU64::new(0),
            active_streams: AtomicUsize::new(0),
            sampled_file_index: AtomicUsize::new(usize::MAX),
        }
    }

    /// Adds `bytes` to the transferred payload byte counter.
    pub fn add_bytes(&self, bytes: u64) {
        self.bytes_transferred.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Adds `bytes` to the committed/acknowledged payload byte counter.
    pub fn add_bytes_committed(&self, bytes: u64) {
        self.bytes_committed.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Adds `count` to the committed/acknowledged file counter.
    pub fn inc_files_committed(&self, count: u64) {
        self.files_committed.fetch_add(count, Ordering::Relaxed);
    }

    /// Records `index` as the most recently sampled manifest file index.
    pub fn set_sampled_file_index(&self, index: usize) {
        self.sampled_file_index.store(index, Ordering::Relaxed);
    }

    /// Increments the active stream count and returns an RAII guard that decrements it on drop.
    pub fn enter_stream(self: &Arc<Self>) -> StreamGuard {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        StreamGuard {
            metrics: Arc::clone(self),
        }
    }

    /// Captures a point-in-time snapshot of all telemetry counters.
    pub fn snapshot(&self) -> TransferMetricsSnapshot {
        let sampled = self.sampled_file_index.load(Ordering::Relaxed);
        TransferMetricsSnapshot {
            bytes_transferred: self.bytes_transferred.load(Ordering::Relaxed),
            bytes_committed: self.bytes_committed.load(Ordering::Relaxed),
            files_committed: self.files_committed.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            sampled_file_index: (sampled != usize::MAX).then_some(sampled),
        }
    }
}

/// Point-in-time snapshot of [`TransferMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferMetricsSnapshot {
    /// Total payload bytes written by the sender or verified by the receiver.
    pub bytes_transferred: u64,
    /// Total payload bytes acknowledged by the receiver (sender) or committed to disk (receiver).
    pub bytes_committed: u64,
    /// Number of files acknowledged by the receiver (sender) or committed to disk (receiver).
    pub files_committed: u64,
    /// Number of data stream tasks currently active.
    pub active_streams: usize,
    /// Most recently sampled zero-based manifest index, if any.
    pub sampled_file_index: Option<usize>,
}

/// RAII guard that decrements [`TransferMetrics`] active stream count when dropped.
#[derive(Debug)]
pub struct StreamGuard {
    metrics: Arc<TransferMetrics>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.metrics.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Waits until a shutdown watch channel observes `true`, or pends forever when unset or closed.
pub(crate) async fn wait_for_shutdown(shutdown: &mut Option<watch::Receiver<bool>>) {
    match shutdown {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Returns `true` if the optional shutdown watch channel currently holds `true`.
pub(crate) fn is_shutdown_requested(shutdown: Option<&watch::Receiver<bool>>) -> bool {
    shutdown.is_some_and(|rx| *rx.borrow())
}

/// Resolves when the process receives `SIGINT` (`Ctrl+C`) or, on Unix, `SIGTERM`.
pub(crate) async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                match sigterm.as_mut() {
                    Some(stream) => {
                        let _ = stream.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Awaits `future` bounded by `limit`, returning [`TransferError::Cancelled`] if `shutdown` fires.
pub(crate) async fn run_cancellable_timeout<T, E>(
    limit: Duration,
    timeout_message: &'static str,
    shutdown: &mut Option<watch::Receiver<bool>>,
    future: impl Future<Output = Result<T, E>>,
) -> Result<T, TransferError>
where
    E: Into<TransferError>,
{
    if is_shutdown_requested(shutdown.as_ref()) {
        return Err(TransferError::Cancelled);
    }
    tokio::select! {
        biased;
        () = wait_for_shutdown(shutdown) => Err(TransferError::Cancelled),
        result = timeout(limit, future) => {
            result
                .map_err(|_| TransferError::Timeout(timeout_message))?
                .map_err(Into::into)
        }
    }
}

/// Channel sender used by transfer operations to emit progress and lifecycle events.
pub type EventSink = mpsc::UnboundedSender<TransferEvent>;

/// Boxed future returned by [`ApprovalHandler::approve`].
pub type ApprovalFuture<'a> =
    Pin<Box<dyn Future<Output = Result<bool, TransferError>> + Send + 'a>>;

/// Summary statistics returned when a transfer completes successfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStats {
    /// Number of files transferred.
    pub files: usize,
    /// Total number of payload bytes transferred.
    pub total_bytes: u64,
    /// Wall-clock duration of the transfer phase.
    pub elapsed: Duration,
}

/// Configuration for starting a QUIC receiver listener.
#[derive(Debug, Clone)]
pub struct ReceiveOptions {
    /// Directory where received files are created.
    pub output: PathBuf,
    /// Friendly device name advertised over mDNS.
    pub name: String,
    /// Whether to exit after handling a single incoming connection.
    pub once: bool,
    /// Maximum permitted size in bytes for any single file.
    pub max_size: u64,
    /// Maximum permitted combined size in bytes for an entire transfer.
    pub max_total_size: u64,
    /// Whether valid transfers are accepted without interactive confirmation.
    pub accept_all: bool,
    /// Local IPv4 interface address to bind.
    pub bind: Ipv4Addr,
    /// UDP port to bind (`0` lets the OS choose an available port).
    pub port: u16,
    /// Optional timeout applied to interactive or custom approval handlers.
    pub approval_timeout: Option<Duration>,
}

/// Per-connection limits and shutdown coordination passed to [`handle_connection`].
#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    /// Directory where received files are created.
    pub output: PathBuf,
    /// Maximum permitted size in bytes for any single file.
    pub max_size: u64,
    /// Maximum permitted combined size in bytes for an entire transfer.
    pub max_total_size: u64,
    /// Optional timeout applied to interactive or custom approval handlers.
    pub approval_timeout: Option<Duration>,
    /// Optional shutdown signal; firing `true` cancels approval and in-flight streams.
    pub shutdown: Option<watch::Receiver<bool>>,
}

/// Metadata presented to an [`ApprovalHandler`] before accepting a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Unique identifier for this incoming transfer.
    pub transfer_id: TransferId,
    /// Remote sender socket address.
    pub remote: SocketAddr,
    /// Validated manifest entries offered by the sender.
    pub files: Arc<[ManifestEntry]>,
    /// Total size of all files in bytes.
    pub total_bytes: u64,
}

/// Lifecycle and progress events emitted during send and receive operations.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TransferEvent {
    /// Receiver bound its socket and began mDNS advertisement.
    ReceiverReady {
        /// Advertised device name.
        name: String,
        /// Destination directory path.
        output: PathBuf,
        /// Bound IPv4 interface address.
        bind: Ipv4Addr,
        /// Bound UDP port.
        port: u16,
        /// Local IPv4 addresses reachable for direct connections.
        local_addresses: Vec<Ipv4Addr>,
        /// SHA-256 certificate fingerprint for direct-connect pinning.
        fingerprint: [u8; 32],
        /// Whether the receiver stops after one transfer.
        once: bool,
        /// Maximum permitted size per file in bytes.
        max_size: u64,
        /// Maximum permitted combined transfer size in bytes.
        max_total_size: u64,
        /// Whether automatic approval is enabled.
        accept_all: bool,
    },
    /// Sender finished inspecting inputs and prepared the manifest.
    Prepared {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// Number of files in the transfer.
        file_count: usize,
        /// Combined size of all files in bytes.
        total_bytes: u64,
        /// Target receiver display name.
        peer_name: String,
        /// Target receiver short ID.
        peer_id: String,
        /// Expected target receiver SHA-256 certificate fingerprint.
        peer_fingerprint: [u8; 32],
        /// Shared manifest entries to be sent.
        manifest: Arc<[ManifestEntry]>,
    },
    /// Sender is initiating a QUIC connection to `address`.
    Connecting {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// Receiver UDP socket address.
        address: SocketAddr,
    },
    /// QUIC connection is established with the peer.
    Connected {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// Remote peer socket address.
        remote: SocketAddr,
    },
    /// Transfer header and manifest negotiation is underway on the control stream.
    Negotiating {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// Remote peer socket address.
        remote: SocketAddr,
    },
    /// Waiting for receiver approval decision.
    AwaitingApproval {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// Remote peer socket address.
        remote: SocketAddr,
        /// Number of files offered in the manifest.
        file_count: usize,
        /// Combined size of all files in bytes.
        total_bytes: u64,
        /// `true` on the sender side, `false` on the receiver side.
        outgoing: bool,
    },
    /// Receiver approved the manifest and data streaming is starting.
    Approved {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// Number of approved files.
        file_count: usize,
        /// Combined size of all approved files in bytes.
        total_bytes: u64,
        /// `true` on the sender side, `false` on the receiver side.
        outgoing: bool,
        /// Lock-free telemetry updated during data streaming.
        metrics: Arc<TransferMetrics>,
        /// Shared approved manifest entries.
        manifest: Arc<[ManifestEntry]>,
    },
    /// All data streams finished; completing final acknowledgements or connection close.
    Finalizing {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// `true` on the sender side, `false` on the receiver side.
        outgoing: bool,
    },
    /// Receiver committed a file to disk (emitted only when verbose or small transfers).
    FileSaved {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// Zero-based manifest index.
        index: usize,
        /// Normalized manifest relative path.
        path: String,
        /// Final saved filesystem path.
        destination: PathBuf,
    },
    /// Entire transfer completed successfully.
    TransferCompleted {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// `true` on the sender side, `false` on the receiver side.
        outgoing: bool,
        /// Number of files transferred.
        files: usize,
        /// Combined payload bytes transferred.
        total_bytes: u64,
        /// Wall-clock duration of the transfer.
        elapsed: Duration,
    },
    /// Transfer was declined by the receiver's approval policy.
    TransferDeclined {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// `true` on the sender side, `false` on the receiver side.
        outgoing: bool,
        /// Human-readable decline reason.
        reason: String,
    },
    /// Transfer was cancelled via shutdown signal or peer disconnect before completion.
    TransferCancelled {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// `true` on the sender side, `false` on the receiver side.
        outgoing: bool,
        /// Number of files already committed/acknowledged before cancellation.
        files_committed: u64,
    },
    /// Transfer failed due to a validation, approval timeout, transport, or integrity error.
    TransferFailed {
        /// Unique correlation identifier for this transfer.
        transfer_id: TransferId,
        /// `true` on the sender side, `false` on the receiver side.
        outgoing: bool,
        /// Number of files already committed/acknowledged before failure.
        files_committed: u64,
        /// Human-readable failure reason.
        reason: String,
    },
}

/// Decides whether an incoming validated transfer should be accepted.
pub trait ApprovalHandler: Send + Sync {
    /// Evaluates `request` and returns `Ok(true)` to accept or `Ok(false)` to decline.
    fn approve<'a>(&'a self, request: &'a ApprovalRequest) -> ApprovalFuture<'a>;
}

/// [`ApprovalHandler`] that accepts every valid incoming transfer without prompting.
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoApprove;

impl ApprovalHandler for AutoApprove {
    fn approve<'a>(&'a self, _request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        Box::pin(async { Ok(true) })
    }
}

/// [`ApprovalHandler`] that rejects every incoming transfer without prompting.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectAll;

impl ApprovalHandler for RejectAll {
    fn approve<'a>(&'a self, _request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        Box::pin(async { Ok(false) })
    }
}

/// Errors produced during QUIC transfer setup, negotiation, approval, or streaming.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    /// Total file size overflowed `u64`.
    #[error("selected files exceed supported total size")]
    TotalSizeOverflow,

    /// Combined transfer size exceeded the receiver's configured limit.
    #[error("transfer total size ({actual} bytes) exceeds receiver limit ({maximum} bytes)")]
    TotalSizeExceeded {
        /// Declared or summed total transfer bytes.
        actual: u64,
        /// Configured maximum total bytes.
        maximum: u64,
    },

    /// Transfer was cancelled locally via shutdown signal or Ctrl+C.
    #[error("transfer cancelled")]
    Cancelled,

    /// Connecting to the target peer failed.
    #[error("failed to connect to {peer_name} at {address}: {source}")]
    ConnectPeer {
        /// Target peer display name.
        peer_name: String,
        /// Target peer socket address.
        address: SocketAddr,
        /// Underlying QUIC connection error.
        #[source]
        source: quinn::ConnectionError,
    },

    /// Quinn rejected the outgoing connect parameters.
    #[error(transparent)]
    Connect(#[from] quinn::ConnectError),

    /// QUIC connection failed after establishment or during handshake.
    #[error(transparent)]
    Connection(#[from] quinn::ConnectionError),

    /// Writing to a QUIC send stream failed.
    #[error(transparent)]
    WriteStream(#[from] quinn::WriteError),

    /// Reading from a QUIC receive stream failed.
    #[error(transparent)]
    ReadStream(#[from] quinn::ReadError),

    /// Finishing a QUIC send stream failed because it was already closed.
    #[error(transparent)]
    ClosedStream(#[from] quinn::ClosedStream),

    /// An operation timed out waiting for the peer.
    #[error("{0}")]
    Timeout(&'static str),

    /// Peer rejected the transfer or a file.
    #[error("{context}: {reason}")]
    Rejected {
        /// What was rejected.
        context: String,
        /// Reason reported by the peer.
        reason: String,
    },

    /// Receiver declined the transfer via its [`ApprovalHandler`].
    #[error("transfer was declined by receiver")]
    Declined,

    /// Interactive approval was required without an attached terminal.
    #[error("receiver requires interactive approval, but standard input is not a terminal; rerun in a terminal or use --accept-all only on a trusted network")]
    NonInteractiveApprovalRequired,

    /// Received manifest used an unsupported protocol version.
    #[error("unsupported protocol version {actual}; expected {expected}")]
    UnsupportedVersion {
        /// Protocol version sent by peer.
        actual: u16,
        /// Protocol version expected by this receiver.
        expected: u16,
    },

    /// Received transfer header advertised an unsupported hash algorithm.
    #[error("unsupported hash algorithm `{actual}`; expected `{expected}`")]
    UnsupportedHashAlgorithm {
        /// Hash algorithm sent by peer.
        actual: String,
        /// Hash algorithm expected by this receiver.
        expected: String,
    },

    /// Received manifest entry count did not match header `total_files`.
    #[error("manifest declared {header} files in header but sent {received}")]
    ManifestCountMismatch {
        /// File count declared in header.
        header: u64,
        /// Actual number of entries received.
        received: usize,
    },

    /// Received manifest total bytes did not match header `total_bytes`.
    #[error("manifest declared {header} bytes in header but entries sum to {received}")]
    ManifestSizeMismatch {
        /// Total bytes declared in header.
        header: u64,
        /// Actual sum of manifest entry sizes.
        received: u64,
    },

    /// Received manifest contained zero files.
    #[error("transfer manifest contains no files")]
    EmptyManifest,

    /// A file in the manifest exceeded the receiver's configured limit.
    #[error("file `{path}` exceeds receiver size limit")]
    FileTooLarge {
        /// Manifest path of the oversized file.
        path: String,
    },

    /// Received manifest listed the same path more than once.
    #[error("transfer manifest contains duplicate path `{path}`")]
    DuplicateManifestPath {
        /// Duplicated manifest path.
        path: String,
    },

    /// Sender opened a data stream with an unknown stream kind byte.
    #[error("unknown data stream kind: 0x{0:02x}")]
    InvalidStreamKind(u8),

    /// Sender referenced a manifest index outside `[0, total)`.
    #[error("received out-of-range file index {index} for manifest of {total} files")]
    OutOfRangeFileIndex {
        /// Index sent by peer.
        index: usize,
        /// Number of files in the manifest.
        total: usize,
    },

    /// Sender transmitted the same manifest index more than once.
    #[error("received duplicate file index {index}")]
    DuplicateFileIndex {
        /// Duplicated manifest index.
        index: usize,
    },

    /// Sender sent a file exceeding [`SMALL_FILE_THRESHOLD`] on a batch stream.
    #[error("file index {index} ({size} bytes) exceeds batch stream limit")]
    BatchFileTooLarge {
        /// Manifest index sent on the batch stream.
        index: usize,
        /// File size in bytes.
        size: u64,
    },

    /// Source file became shorter during streaming.
    #[error("file changed while sending: reached end before declared size")]
    SourceShrank,

    /// Source file grew past its declared size during streaming.
    #[error("file changed while sending: grew beyond declared size")]
    SourceGrew,

    /// Sender closed the stream before sending all declared file bytes.
    #[error("sender ended file data early")]
    EarlyEof,

    /// Sender closed the stream before sending the trailing BLAKE3 digest.
    #[error("sender omitted file digest")]
    MissingDigest,

    /// Computed BLAKE3 digest did not match the sender's digest.
    #[error("BLAKE3 digest mismatch")]
    DigestMismatch,

    /// QUIC server endpoint closed before accepting a connection.
    #[error("QUIC endpoint closed before a connection arrived")]
    EndpointClosed,

    /// Background transfer task failed to join.
    #[error("background transfer task failed: {0}")]
    TaskJoin(String),

    /// Background approval task failed to join.
    #[error("receiver approval task failed: {0}")]
    ApprovalTask(String),

    /// Reading interactive approval input failed.
    #[error("failed to read receiver approval: {0}")]
    ApprovalIo(String),

    /// Listening for the shutdown signal failed.
    #[error("failed to listen for Ctrl+C: {0}")]
    Signal(#[source] std::io::Error),

    /// Wire protocol error encountered during control or data stream framing.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

/// Lazily constructs and sends a [`TransferEvent`] only when an active sink is attached.
pub(crate) fn emit_with(events: Option<&EventSink>, make: impl FnOnce() -> TransferEvent) {
    if let Some(sink) = events {
        if !sink.is_closed() {
            let _ = sink.send(make());
        }
    }
}

/// Emits the single terminal event corresponding to an error exit path.
pub(crate) fn emit_terminal_error(
    events: Option<&EventSink>,
    transfer_id: TransferId,
    outgoing: bool,
    files_committed: u64,
    error: &crate::error::GitlerError,
) {
    emit_with(events, || match error {
        crate::error::GitlerError::Transfer(TransferError::Declined) => {
            TransferEvent::TransferDeclined {
                transfer_id,
                outgoing,
                reason: error.to_string(),
            }
        }
        crate::error::GitlerError::Transfer(TransferError::Rejected { context, reason })
            if outgoing
                && context == "receiver rejected transfer"
                && reason == &TransferError::Declined.to_string() =>
        {
            TransferEvent::TransferDeclined {
                transfer_id,
                outgoing,
                reason: reason.clone(),
            }
        }
        crate::error::GitlerError::Transfer(TransferError::Cancelled) => {
            TransferEvent::TransferCancelled {
                transfer_id,
                outgoing,
                files_committed,
            }
        }
        _ => TransferEvent::TransferFailed {
            transfer_id,
            outgoing,
            files_committed,
            reason: error.to_string(),
        },
    });
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::Duration,
    };

    use tokio::sync::{mpsc, watch};

    use crate::error::GitlerError;

    use super::{
        emit_terminal_error, emit_with, next_transfer_id, run_cancellable_timeout, TransferError,
        TransferEvent, TransferMetrics,
    };

    #[test]
    fn next_transfer_id_should_be_nonzero_and_strictly_increasing() {
        let first = next_transfer_id();
        let second = next_transfer_id();
        assert!(first >= 1);
        assert!(second > first);
    }

    #[test]
    fn transfer_metrics_should_track_counters_and_sampled_index() {
        let metrics = TransferMetrics::new();
        let initial = metrics.snapshot();
        assert_eq!(initial.bytes_transferred, 0);
        assert_eq!(initial.bytes_committed, 0);
        assert_eq!(initial.files_committed, 0);
        assert_eq!(initial.active_streams, 0);
        assert_eq!(initial.sampled_file_index, None);

        metrics.add_bytes(1024);
        metrics.add_bytes_committed(512);
        metrics.inc_files_committed(2);
        metrics.set_sampled_file_index(7);
        let updated = metrics.snapshot();
        assert_eq!(updated.bytes_transferred, 1024);
        assert_eq!(updated.bytes_committed, 512);
        assert_eq!(updated.files_committed, 2);
        assert_eq!(updated.active_streams, 0);
        assert_eq!(updated.sampled_file_index, Some(7));
    }

    #[tokio::test]
    async fn run_cancellable_timeout_should_return_cancelled_for_pending_future() {
        let (tx, rx) = watch::channel(false);
        let mut shutdown = Some(rx);
        let cancel_task = tokio::spawn(async move {
            tokio::task::yield_now().await;
            let _ = tx.send(true);
        });

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run_cancellable_timeout(
                Duration::from_secs(60),
                "timed out",
                &mut shutdown,
                std::future::pending::<Result<(), TransferError>>(),
            ),
        )
        .await;
        let _ = cancel_task.await;
        assert!(matches!(result, Ok(Err(TransferError::Cancelled))));

        let already = tokio::time::timeout(
            Duration::from_secs(2),
            run_cancellable_timeout(
                Duration::from_secs(60),
                "timed out",
                &mut shutdown,
                std::future::pending::<Result<(), TransferError>>(),
            ),
        )
        .await;
        assert!(matches!(already, Ok(Err(TransferError::Cancelled))));
    }

    #[tokio::test]
    async fn stream_guard_should_decrement_active_streams_on_abort_and_error() {
        let metrics = Arc::new(TransferMetrics::new());

        let abort_metrics = Arc::clone(&metrics);
        let started = Arc::new(tokio::sync::Notify::new());
        let started_signal = Arc::clone(&started);
        let handle = tokio::spawn(async move {
            let _guard = abort_metrics.enter_stream();
            started_signal.notify_one();
            std::future::pending::<()>().await;
        });
        started.notified().await;
        assert_eq!(metrics.snapshot().active_streams, 1);
        handle.abort();
        let _ = handle.await;
        assert_eq!(metrics.snapshot().active_streams, 0);

        let err_metrics = Arc::clone(&metrics);
        let result = async {
            let _guard = err_metrics.enter_stream();
            assert_eq!(err_metrics.snapshot().active_streams, 1);
            Err::<(), TransferError>(TransferError::DigestMismatch)
        }
        .await;
        assert!(result.is_err());
        assert_eq!(metrics.snapshot().active_streams, 0);
    }

    #[test]
    fn emit_with_should_skip_closure_when_sink_is_absent_or_closed() {
        let called = AtomicBool::new(false);
        emit_with(None, || {
            called.store(true, Ordering::Relaxed);
            TransferEvent::Finalizing {
                transfer_id: 1,
                outgoing: true,
            }
        });
        assert!(!called.load(Ordering::Relaxed));

        let (tx, rx) = mpsc::unbounded_channel();
        drop(rx);
        emit_with(Some(&tx), || {
            called.store(true, Ordering::Relaxed);
            TransferEvent::Finalizing {
                transfer_id: 1,
                outgoing: true,
            }
        });
        assert!(!called.load(Ordering::Relaxed));
    }

    #[test]
    fn emit_terminal_error_should_map_sender_declined_rejection_to_declined() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let declined = GitlerError::Transfer(TransferError::Rejected {
            context: "receiver rejected transfer".to_owned(),
            reason: TransferError::Declined.to_string(),
        });
        emit_terminal_error(Some(&tx), 42, true, 0, &declined);
        assert!(matches!(
            rx.try_recv(),
            Ok(TransferEvent::TransferDeclined {
                transfer_id: 42,
                outgoing: true,
                ..
            })
        ));

        let timeout = GitlerError::Transfer(TransferError::Rejected {
            context: "receiver rejected transfer".to_owned(),
            reason: "receiver approval timed out".to_owned(),
        });
        emit_terminal_error(Some(&tx), 43, true, 0, &timeout);
        assert!(matches!(
            rx.try_recv(),
            Ok(TransferEvent::TransferFailed {
                transfer_id: 43,
                outgoing: true,
                files_committed: 0,
                ..
            })
        ));
    }
}
