//! UI-agnostic QUIC file transfer engine for senders and receivers.

mod pipeline;
mod receiver;
mod sender;

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    time::Duration,
};

use tokio::sync::{mpsc, watch};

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
    /// Optional shutdown signal; firing `true` cancels approval and in-flight streams.
    pub shutdown: Option<watch::Receiver<bool>>,
}

/// Metadata presented to an [`ApprovalHandler`] before accepting a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Remote sender socket address.
    pub remote: SocketAddr,
    /// Validated manifest entries offered by the sender.
    pub files: Vec<ManifestEntry>,
    /// Total size of all files in bytes.
    pub total_bytes: u64,
}

/// Lifecycle and progress events emitted during send and receive operations.
#[derive(Debug, Clone)]
pub enum TransferEvent {
    /// Sender finished inspecting inputs and prepared the manifest.
    Prepared {
        /// Number of files in the transfer.
        file_count: usize,
        /// Combined size of all files in bytes.
        total_bytes: u64,
        /// Target receiver display name.
        peer_name: String,
        /// Target receiver short ID.
        peer_id: String,
    },
    /// Sender is initiating a QUIC connection to `address`.
    Connecting {
        /// Receiver UDP socket address.
        address: SocketAddr,
    },
    /// Receiver accepted a QUIC connection from `remote`.
    Connected {
        /// Remote sender socket address.
        remote: SocketAddr,
    },
    /// Receiver approved the manifest and data streaming is starting.
    Approved {
        /// Number of approved files.
        file_count: usize,
        /// Combined size of all approved files in bytes.
        total_bytes: u64,
    },
    /// Receiver bound its socket and began mDNS advertisement.
    ReceiverReady {
        /// Advertised device name.
        name: String,
        /// Destination directory path.
        output: PathBuf,
        /// Bound UDP port.
        port: u16,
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
    /// Streaming started for a single file.
    FileStarted {
        /// Zero-based manifest index.
        index: usize,
        /// Normalized manifest relative path.
        path: String,
        /// Declared file length in bytes.
        size: u64,
        /// `true` when sending, `false` when receiving.
        outgoing: bool,
    },
    /// Additional payload bytes were transferred for a file.
    Progress {
        /// Zero-based manifest index.
        index: usize,
        /// Newly transferred byte count.
        bytes: u64,
    },
    /// A single file transfer finished and passed integrity verification.
    FileCompleted {
        /// Zero-based manifest index.
        index: usize,
        /// Normalized manifest relative path.
        path: String,
        /// Final saved filesystem path (populated on receiver only).
        destination: Option<PathBuf>,
        /// `true` when sending, `false` when receiving.
        outgoing: bool,
    },
    /// A single file transfer failed before completion.
    FileAborted {
        /// Zero-based manifest index.
        index: usize,
    },
    /// Entire transfer completed successfully.
    TransferCompleted {
        /// Number of files transferred.
        files: usize,
        /// Combined payload bytes transferred.
        total_bytes: u64,
        /// Wall-clock duration of the transfer.
        elapsed: Duration,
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

pub(crate) fn emit(events: Option<&EventSink>, event: TransferEvent) {
    if let Some(sink) = events {
        let _ = sink.send(event);
    }
}
