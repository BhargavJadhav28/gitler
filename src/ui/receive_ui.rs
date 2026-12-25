//! Fullscreen `gitler receive` cockpit state machine, narrow-first renderer, and async runner.
//!
//! Keeps all session state transitions, input safety rules, and Ratatui rendering pure and
//! testable via [`ratatui::backend::TestBackend`] without requiring a PTY.

use std::{
    collections::{HashSet, VecDeque},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    symbols,
    text::{Line, Span},
    widgets::{Clear, Paragraph, Sparkline, Wrap},
    Frame, Terminal,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::MissedTickBehavior,
};
use unicode_width::UnicodeWidthStr;

use crate::{
    protocol::ManifestEntry,
    transfer::{ApprovalRequest, TransferEvent, TransferId, TransferMetrics},
};

use super::{
    approval::BrokerEvent,
    identity::{callsign, fingerprint_rows, short_id, sigil_rows},
    manifest_inspector::ManifestInspector,
    policy::RuntimePolicy,
    sanitize::{sanitize_plain, truncate_cells, truncate_path_preserve_ext, wrap_display_cells},
    telemetry::{format_bytes, format_duration, format_rate, ThroughputTracker},
    terminal::{encode_osc52_clipboard, format_direct_connect_command, TerminalGuard},
    theme::Theme,
    tracing_sink::LogBuffer,
};

/// Minimum dwell time after promoting a queued approval request before `a` can accept it.
///
/// Prevents rapid or buffered consecutive `'a'` keypresses from approving two different transfers
/// unless the operator has explicitly interacted with the newly promoted request.
pub const APPROVAL_ARM_DELAY: Duration = Duration::from_millis(350);

const MAX_HISTORY_ENTRIES: usize = 64;
const MAX_TERMINAL_IDS: usize = 4_096;
const MAX_NOTE_CHARS: usize = 200;
const INSPECTOR_PAGE_SIZE: usize = 10;
const ACTIVE_TICK: Duration = Duration::from_millis(66);
const IDLE_TICK: Duration = Duration::from_millis(1_000);
const TOAST_TTL: Duration = Duration::from_secs(4);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_EVENT_BATCH: usize = 128;
const MIN_APPROVAL_WIDTH: u16 = 30;
const MIN_APPROVAL_HEIGHT: u16 = 10;

const ASCII_SPARK_SET: symbols::bar::Set<'static> = symbols::bar::Set {
    full: "#",
    seven_eighths: "*",
    three_quarters: "+",
    five_eighths: "=",
    half: "-",
    three_eighths: ":",
    one_quarter: ".",
    one_eighth: ".",
    empty: " ",
};

/// Receiver listener metadata advertised by [`TransferEvent::ReceiverReady`].
#[derive(Debug, Clone)]
pub struct ReceiveSessionInfo {
    /// Advertised device name (sanitized before display).
    pub name: String,
    /// Destination directory where received files are written.
    pub output: PathBuf,
    /// Bound IPv4 interface address.
    pub bind: Ipv4Addr,
    /// Bound UDP listening port.
    pub port: u16,
    /// Local reachable IPv4 addresses offered for direct connections.
    pub local_addresses: Vec<Ipv4Addr>,
    /// Index of the currently selected address within `local_addresses`.
    pub selected_ip_idx: usize,
    /// SHA-256 certificate fingerprint for direct-connect pinning.
    pub fingerprint: [u8; 32],
    /// Whether the receiver exits after handling a single transfer.
    pub once: bool,
    /// Maximum allowed size per file in bytes.
    pub max_size: u64,
    /// Maximum allowed combined size per transfer in bytes.
    pub max_total_size: u64,
    /// Whether automatic approval is enabled for incoming transfers.
    pub accept_all: bool,
}

/// Lifecycle phase of an active incoming transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferStage {
    /// QUIC connection established.
    Connecting,
    /// Transfer header and manifest negotiation underway.
    Negotiating,
    /// Waiting for interactive human approval.
    AwaitingApproval,
    /// Receiving and verifying file streams.
    Streaming,
    /// Completing final acknowledgements and connection close.
    Finalizing,
}

impl TransferStage {
    /// Returns a concise human-readable label for the stage.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Connecting => "Connecting",
            Self::Negotiating => "Negotiating",
            Self::AwaitingApproval => "Awaiting approval",
            Self::Streaming => "Receiving",
            Self::Finalizing => "Finalizing",
        }
    }
}

/// Live cockpit view of a single concurrent incoming transfer.
#[derive(Debug)]
pub struct ActiveTransferView {
    /// Correlation identifier matching emitted [`TransferEvent`]s.
    pub transfer_id: TransferId,
    /// Remote sender socket address.
    pub remote: SocketAddr,
    /// Current lifecycle stage.
    pub stage: TransferStage,
    /// Number of files declared in the manifest.
    pub file_count: usize,
    /// Combined declared transfer size in bytes.
    pub total_bytes: u64,
    /// Lock-free progress counters once approved.
    pub metrics: Option<Arc<TransferMetrics>>,
    /// Shared manifest held only while the transfer is active.
    pub manifest: Option<Arc<[ManifestEntry]>>,
    /// Per-transfer EWMA rate, ETA, and sparkline tracker anchored at approval.
    pub tracker: ThroughputTracker,
    /// Wall-clock timestamp when the transfer entered the cockpit.
    pub started_at: Instant,
    /// Latest polled transferred byte count.
    pub bytes_snapshot: u64,
    /// Latest polled byte count committed to disk.
    pub bytes_committed: u64,
    /// Latest polled committed file count.
    pub files_committed: u64,
    /// Latest polled active stream task count.
    pub active_streams: usize,
}

/// Terminal outcome recorded for a finished incoming transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryOutcome {
    /// All files verified and committed successfully.
    Completed,
    /// Declined by the receiver user.
    Declined,
    /// Cancelled by disconnect or shutdown signal.
    Cancelled,
    /// Failed due to protocol, validation, timeout, or integrity error.
    Failed,
}

impl HistoryOutcome {
    /// Returns a concise textual label accompanying status icons.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Completed => "Completed",
            Self::Declined => "Declined",
            Self::Cancelled => "Cancelled",
            Self::Failed => "Failed",
        }
    }
}

/// Bounded record of a completed, declined, cancelled, or failed transfer.
#[derive(Debug, Clone)]
pub struct HistoryEntry {
    /// Correlation identifier of the finished transfer.
    #[expect(
        dead_code,
        reason = "retains transfer correlation ID on history entries for diagnostics"
    )]
    pub transfer_id: TransferId,
    /// Remote sender address if known.
    pub remote: Option<SocketAddr>,
    /// Final transfer outcome.
    pub outcome: HistoryOutcome,
    /// Files committed to disk before termination.
    pub files_committed: u64,
    /// Total files declared in the transfer, if known.
    pub total_files: usize,
    /// Total bytes declared for the transfer (or transferred on completion).
    pub total_bytes: u64,
    /// Exact payload bytes committed to disk before termination.
    pub bytes_committed: u64,
    /// Elapsed wall-clock duration.
    pub elapsed: Duration,
    /// Sanitized, length-bounded reason or failure note.
    pub note: Option<String>,
}

/// Queued incoming approval request whose [`ManifestInspector`] is constructed lazily on focus.
#[derive(Debug)]
pub struct QueuedApproval {
    /// Broker-assigned monotonic request identifier.
    pub request_id: u64,
    /// Transfer metadata and shared immutable manifest slice.
    pub request: ApprovalRequest,
    /// Reply channel consumed exactly once upon explicit decision.
    pub reply: Option<oneshot::Sender<bool>>,
    /// Virtualized manifest inspector (`None` while waiting behind another request).
    pub inspector: Option<ManifestInspector>,
}

impl QueuedApproval {
    fn ensure_inspector(&mut self) -> &mut ManifestInspector {
        self.inspector.get_or_insert_with(|| {
            ManifestInspector::new(Arc::clone(&self.request.files), self.request.total_bytes)
        })
    }

    fn transfer_id_matches(&self, transfer_id: TransferId) -> bool {
        self.request.transfer_id == transfer_id
    }
}

/// Cause for an explicit Enter barrier holding approval review paused.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ApprovalBarrierReason {
    Disconnected { disconnected_ip: IpAddr },
    NextQueued { decided_ip: IpAddr, accepted: bool },
}

/// Explicit interaction state machine preventing approval input carryover and silent promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ApprovalFocus {
    None,
    Barrier {
        reason: ApprovalBarrierReason,
        remaining_queue: usize,
    },
    Reviewing {
        request_id: u64,
        entered_at: Instant,
        interacted: bool,
    },
}

/// Summary returned when the fullscreen receiver cockpit exits.
#[derive(Debug, Clone)]
pub struct ReceiveSessionSummary {
    /// Receiver destination directory (empty path if `ReceiverReady` never arrived).
    pub output: PathBuf,
    /// Total completed transfers during this session.
    pub completed_transfers: usize,
    /// Total declined transfers during this session.
    pub declined_transfers: usize,
    /// Total failed transfers during this session.
    pub failed_transfers: usize,
    /// Total cancelled transfers during this session.
    pub cancelled_transfers: usize,
    /// Number of transfers still active or awaiting approval without a terminal event.
    pub incomplete_transfers: usize,
    /// Cumulative files committed across all transfers.
    pub total_files_committed: u64,
    /// Cumulative bytes committed to disk across completed, partial, and cancelled transfers.
    pub total_bytes_committed: u64,
    /// Most recent finished transfer record, if any.
    pub last_outcome: Option<HistoryEntry>,
}

/// Side effect requested by [`ReceiveAppState::handle_key`] or [`ReceiveAppState::handle_paste`].
#[derive(Debug)]
pub enum ReceiveAction {
    /// Continue running the cockpit event loop.
    Continue,
    /// Trigger graceful receiver shutdown and drain cleanup events.
    Quit,
    /// Emit a validated OSC 52 clipboard escape sequence to the terminal.
    CopyOsc52(String),
    /// Poll the spawned cooperative manifest sort/filter worker for the active request.
    SpawnInspectorWork(oneshot::Receiver<(u64, Option<Vec<u32>>)>),
}

/// Pure, `TestBackend`-testable state machine for the fullscreen `gitler receive` cockpit.
#[derive(Debug)]
pub struct ReceiveAppState {
    session: Option<ReceiveSessionInfo>,
    active_transfers: Vec<ActiveTransferView>,
    terminal_ids: HashSet<TransferId>,
    terminal_id_order: VecDeque<TransferId>,
    pending_approvals: VecDeque<QueuedApproval>,
    approval_focus: ApprovalFocus,
    last_viewport: Option<(u16, u16)>,
    history: VecDeque<HistoryEntry>,
    aggregate_tracker: ThroughputTracker,
    aggregate_base_bytes: u64,
    completed_transfers: usize,
    declined_transfers: usize,
    failed_transfers: usize,
    cancelled_transfers: usize,
    total_files_committed: u64,
    total_bytes_committed: u64,
    last_outcome: Option<HistoryEntry>,
    details_open: bool,
    logs_open: bool,
    fingerprint_modal: bool,
    help_modal: bool,
    toast: Option<(String, Instant)>,
    quit_requested: bool,
    dirty: bool,
}

impl Default for ReceiveAppState {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

impl ReceiveAppState {
    /// Creates an empty receiver cockpit state anchored at `now`.
    pub fn new(now: Instant) -> Self {
        Self {
            session: None,
            active_transfers: Vec::new(),
            terminal_ids: HashSet::new(),
            terminal_id_order: VecDeque::new(),
            pending_approvals: VecDeque::new(),
            approval_focus: ApprovalFocus::None,
            last_viewport: None,
            history: VecDeque::with_capacity(MAX_HISTORY_ENTRIES),
            aggregate_tracker: ThroughputTracker::new(now),
            aggregate_base_bytes: 0,
            completed_transfers: 0,
            declined_transfers: 0,
            failed_transfers: 0,
            cancelled_transfers: 0,
            total_files_committed: 0,
            total_bytes_committed: 0,
            last_outcome: None,
            details_open: false,
            logs_open: false,
            fingerprint_modal: false,
            help_modal: false,
            toast: None,
            quit_requested: false,
            dirty: true,
        }
    }

    /// Records the latest terminal viewport size used to guard approval acceptance.
    pub fn set_viewport_size(&mut self, width: u16, height: u16) {
        self.last_viewport = Some((width, height));
    }

    /// Returns listener session metadata once [`TransferEvent::ReceiverReady`] arrives.
    #[cfg(test)]
    pub fn session(&self) -> Option<&ReceiveSessionInfo> {
        self.session.as_ref()
    }

    /// Returns currently active incoming transfers.
    #[cfg(test)]
    pub fn active_transfers(&self) -> &[ActiveTransferView] {
        &self.active_transfers
    }

    /// Returns queued pending approval requests (front item is reviewed first).
    #[cfg(test)]
    pub fn pending_approvals(&self) -> &VecDeque<QueuedApproval> {
        &self.pending_approvals
    }

    /// Returns bounded session transfer history (at most `64` entries).
    #[cfg(test)]
    pub fn history(&self) -> &VecDeque<HistoryEntry> {
        &self.history
    }

    /// Returns whether the help reference modal (`?`) is open.
    #[cfg(test)]
    pub fn help_modal(&self) -> bool {
        self.help_modal
    }

    /// Returns whether the cockpit is paused on a disconnected-request barrier.
    #[cfg(test)]
    pub fn is_disconnected_notice(&self) -> bool {
        matches!(
            self.approval_focus,
            ApprovalFocus::Barrier {
                reason: ApprovalBarrierReason::Disconnected { .. },
                ..
            }
        )
    }

    /// Returns whether the cockpit is paused on any explicit Enter approval barrier.
    #[cfg(test)]
    pub fn is_approval_barrier(&self) -> bool {
        matches!(self.approval_focus, ApprovalFocus::Barrier { .. })
    }

    /// Returns the currently active toast message, if any.
    #[cfg(test)]
    pub fn toast(&self) -> Option<&str> {
        self.toast.as_ref().map(|(msg, _)| msg.as_str())
    }

    /// Returns `true` after a quit action has been requested.
    pub fn quit_requested(&self) -> bool {
        self.quit_requested
    }

    /// Returns `true` when state changed since the last rendered frame.
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// Clears the dirty flag after a frame draw.
    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    /// Forces the next loop iteration to redraw (e.g. after terminal resize).
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// Returns the `request_id` of the request actively in [`ApprovalFocus::Reviewing`], if any.
    pub fn front_request_id(&self) -> Option<u64> {
        match self.approval_focus {
            ApprovalFocus::Reviewing { request_id, .. } => self
                .pending_approvals
                .front()
                .filter(|slot| slot.request_id == request_id)
                .map(|slot| slot.request_id),
            ApprovalFocus::None | ApprovalFocus::Barrier { .. } => None,
        }
    }

    /// Returns `true` when transfers are actively streaming/finalizing or an inspector sort runs.
    pub fn has_active_work(&self) -> bool {
        self.active_transfers.iter().any(|t| {
            matches!(
                t.stage,
                TransferStage::Streaming | TransferStage::Finalizing
            )
        }) || self
            .focused_review_inspector()
            .is_some_and(ManifestInspector::is_computing)
    }

    /// Builds the exit summary for this receive session.
    pub fn summary(&self) -> ReceiveSessionSummary {
        let output = self
            .session
            .as_ref()
            .map(|info| info.output.clone())
            .unwrap_or_default();
        // Deduplicate by transfer ID so an awaiting-approval transfer present in both
        // active_transfers and pending_approvals counts once.
        let mut incomplete_ids: HashSet<TransferId> = self
            .active_transfers
            .iter()
            .map(|t| t.transfer_id)
            .collect();
        for pending in &self.pending_approvals {
            incomplete_ids.insert(pending.request.transfer_id);
        }
        ReceiveSessionSummary {
            output,
            completed_transfers: self.completed_transfers,
            declined_transfers: self.declined_transfers,
            failed_transfers: self.failed_transfers,
            cancelled_transfers: self.cancelled_transfers,
            incomplete_transfers: incomplete_ids.len(),
            total_files_committed: self.total_files_committed,
            total_bytes_committed: self.total_bytes_committed,
            last_outcome: self.last_outcome.clone(),
        }
    }

    /// Applies an engine lifecycle [`TransferEvent`], ignoring stale events for finished transfers.
    pub fn apply_transfer_event(&mut self, event: TransferEvent, now: Instant) {
        match event {
            TransferEvent::ReceiverReady {
                name,
                output,
                bind,
                port,
                local_addresses,
                fingerprint,
                once,
                max_size,
                max_total_size,
                accept_all,
            } => {
                self.session = Some(ReceiveSessionInfo {
                    name: sanitize_plain(&name),
                    output,
                    bind,
                    port,
                    local_addresses,
                    selected_ip_idx: 0,
                    fingerprint,
                    once,
                    max_size,
                    max_total_size,
                    accept_all,
                });
                self.dirty = true;
            }
            TransferEvent::Connected {
                transfer_id,
                remote,
            } => {
                if self.terminal_ids.contains(&transfer_id) {
                    return;
                }
                let view = self.upsert_active(transfer_id, remote, now);
                view.stage = TransferStage::Connecting;
                self.dirty = true;
            }
            TransferEvent::Negotiating {
                transfer_id,
                remote,
            } => {
                if self.terminal_ids.contains(&transfer_id) {
                    return;
                }
                let view = self.upsert_active(transfer_id, remote, now);
                view.stage = TransferStage::Negotiating;
                self.dirty = true;
            }
            TransferEvent::AwaitingApproval {
                transfer_id,
                remote,
                file_count,
                total_bytes,
                outgoing: false,
            } => {
                if self.terminal_ids.contains(&transfer_id) {
                    return;
                }
                let view = self.upsert_active(transfer_id, remote, now);
                view.stage = TransferStage::AwaitingApproval;
                view.file_count = file_count;
                view.total_bytes = total_bytes;
                self.dirty = true;
            }
            TransferEvent::Approved {
                transfer_id,
                file_count,
                total_bytes,
                outgoing: false,
                metrics,
                manifest,
            } => {
                if self.terminal_ids.contains(&transfer_id) {
                    return;
                }
                let view = self.upsert_active(
                    transfer_id,
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    now,
                );
                view.stage = TransferStage::Streaming;
                view.file_count = file_count;
                view.total_bytes = total_bytes;
                view.metrics = Some(metrics);
                view.manifest = Some(manifest);
                // Anchor rate/ETA tracking strictly when data streaming is approved.
                view.tracker = ThroughputTracker::new(now);
                self.remove_pending_by_transfer(transfer_id, false, now);
                self.dirty = true;
            }
            TransferEvent::Finalizing {
                transfer_id,
                outgoing: false,
            } => {
                if self.terminal_ids.contains(&transfer_id) {
                    return;
                }
                if let Some(view) = self
                    .active_transfers
                    .iter_mut()
                    .find(|v| v.transfer_id == transfer_id)
                {
                    view.stage = TransferStage::Finalizing;
                    self.dirty = true;
                }
            }
            TransferEvent::FileSaved { transfer_id, .. } => {
                if self.terminal_ids.contains(&transfer_id) {
                    return;
                }
                if let Some(view) = self
                    .active_transfers
                    .iter_mut()
                    .find(|v| v.transfer_id == transfer_id)
                {
                    if view.metrics.is_none() {
                        view.files_committed = view.files_committed.saturating_add(1);
                    }
                    self.dirty = true;
                }
            }
            TransferEvent::TransferCompleted {
                transfer_id,
                outgoing: false,
                files,
                total_bytes,
                elapsed,
            } => {
                if !self.mark_terminal(transfer_id, false, now) {
                    return;
                }
                let removed = self.remove_active(transfer_id);
                let remote = removed.as_ref().map(|v| v.remote);
                let carried_bytes = removed.as_ref().map_or(total_bytes, |v| {
                    let latest = v.metrics.as_ref().map_or(v.bytes_snapshot, |m| {
                        m.snapshot().bytes_transferred.max(v.bytes_snapshot)
                    });
                    latest.max(total_bytes)
                });
                self.aggregate_base_bytes = self.aggregate_base_bytes.saturating_add(carried_bytes);
                self.completed_transfers = self.completed_transfers.saturating_add(1);
                self.total_files_committed =
                    self.total_files_committed.saturating_add(files as u64);
                self.total_bytes_committed = self.total_bytes_committed.saturating_add(total_bytes);

                let entry = HistoryEntry {
                    transfer_id,
                    remote,
                    outcome: HistoryOutcome::Completed,
                    files_committed: files as u64,
                    total_files: files,
                    total_bytes,
                    bytes_committed: total_bytes,
                    elapsed,
                    note: None,
                };
                self.push_history(entry);
                self.set_toast(
                    format!(
                        "Received {} file{} ({})",
                        format_count(files),
                        plural_suffix(files),
                        format_bytes(total_bytes)
                    ),
                    now,
                );
                self.dirty = true;
            }
            TransferEvent::TransferDeclined {
                transfer_id,
                outgoing: false,
                reason,
            } => {
                if !self.mark_terminal(transfer_id, true, now) {
                    return;
                }
                let removed = self.remove_active(transfer_id);
                let meta = removed_metadata(removed, now);
                self.aggregate_base_bytes =
                    self.aggregate_base_bytes.saturating_add(meta.carried_bytes);
                self.declined_transfers = self.declined_transfers.saturating_add(1);
                let entry = HistoryEntry {
                    transfer_id,
                    remote: meta.remote,
                    outcome: HistoryOutcome::Declined,
                    files_committed: 0,
                    total_files: meta.total_files,
                    total_bytes: meta.total_bytes,
                    bytes_committed: 0,
                    elapsed: meta.elapsed,
                    note: Some(sanitize_and_cap(&reason, MAX_NOTE_CHARS)),
                };
                self.push_history(entry);
                self.dirty = true;
            }
            TransferEvent::TransferCancelled {
                transfer_id,
                outgoing: false,
                files_committed,
            } => {
                if !self.mark_terminal(transfer_id, true, now) {
                    return;
                }
                let removed = self.remove_active(transfer_id);
                let meta = removed_metadata(removed, now);
                self.aggregate_base_bytes =
                    self.aggregate_base_bytes.saturating_add(meta.carried_bytes);
                self.cancelled_transfers = self.cancelled_transfers.saturating_add(1);
                self.total_files_committed =
                    self.total_files_committed.saturating_add(files_committed);
                self.total_bytes_committed = self
                    .total_bytes_committed
                    .saturating_add(meta.bytes_committed);
                let entry = HistoryEntry {
                    transfer_id,
                    remote: meta.remote,
                    outcome: HistoryOutcome::Cancelled,
                    files_committed,
                    total_files: meta.total_files,
                    total_bytes: meta.total_bytes,
                    bytes_committed: meta.bytes_committed,
                    elapsed: meta.elapsed,
                    note: None,
                };
                self.push_history(entry);
                self.dirty = true;
            }
            TransferEvent::TransferFailed {
                transfer_id,
                outgoing: false,
                files_committed,
                reason,
            } => {
                if !self.mark_terminal(transfer_id, true, now) {
                    return;
                }
                let removed = self.remove_active(transfer_id);
                let meta = removed_metadata(removed, now);
                self.aggregate_base_bytes =
                    self.aggregate_base_bytes.saturating_add(meta.carried_bytes);
                self.failed_transfers = self.failed_transfers.saturating_add(1);
                self.total_files_committed =
                    self.total_files_committed.saturating_add(files_committed);
                self.total_bytes_committed = self
                    .total_bytes_committed
                    .saturating_add(meta.bytes_committed);
                let entry = HistoryEntry {
                    transfer_id,
                    remote: meta.remote,
                    outcome: HistoryOutcome::Failed,
                    files_committed,
                    total_files: meta.total_files,
                    total_bytes: meta.total_bytes,
                    bytes_committed: meta.bytes_committed,
                    elapsed: meta.elapsed,
                    note: Some(sanitize_and_cap(&reason, MAX_NOTE_CHARS)),
                };
                self.push_history(entry);
                self.dirty = true;
            }
            _ => {}
        }
    }

    /// Applies an approval [`BrokerEvent`], enqueueing lazily or cancelling safely.
    pub fn apply_broker_event(&mut self, event: BrokerEvent, now: Instant) {
        match event {
            BrokerEvent::Requested(pending) => {
                if self.terminal_ids.contains(&pending.request.transfer_id) {
                    // Transfer already ended before request reached UI: fail closed.
                    let _ = pending.reply.send(false);
                    return;
                }
                let transfer_id = pending.request.transfer_id;
                let remote = pending.request.remote;
                let file_count = pending.request.files.len();
                let total_bytes = pending.request.total_bytes;

                let view = self.upsert_active(transfer_id, remote, now);
                view.stage = TransferStage::AwaitingApproval;
                view.file_count = file_count;
                view.total_bytes = total_bytes;

                let was_empty = self.pending_approvals.is_empty();
                self.pending_approvals.push_back(QueuedApproval {
                    request_id: pending.request_id,
                    request: pending.request,
                    reply: Some(pending.reply),
                    inspector: None,
                });

                if was_empty && matches!(self.approval_focus, ApprovalFocus::None) {
                    self.focus_front_review(now);
                } else if let ApprovalFocus::Barrier {
                    remaining_queue, ..
                } = &mut self.approval_focus
                {
                    *remaining_queue = self.pending_approvals.len();
                }
                self.dirty = true;
            }
            BrokerEvent::Cancelled {
                request_id,
                transfer_id,
            } => {
                let Some(pos) = self.pending_approvals.iter().position(|slot| {
                    slot.request_id == request_id && slot.transfer_id_matches(transfer_id)
                }) else {
                    return;
                };
                let Some(removed) = self.pending_approvals.remove(pos) else {
                    return;
                };
                let lost_focus_ip = match self.approval_focus {
                    ApprovalFocus::Reviewing {
                        request_id: focused_id,
                        ..
                    } if focused_id == removed.request_id => Some(removed.request.remote.ip()),
                    _ => None,
                };
                // Dropping `removed` immediately aborts any in-flight inspector worker.
                drop(removed);
                self.reconcile_approval_focus(lost_focus_ip, true, now);
                self.dirty = true;
            }
        }
    }

    /// Applies completed async inspector sort/filter output only if it matches the focused request.
    pub fn apply_inspector_result(
        &mut self,
        request_id: u64,
        gen: u64,
        indices: Option<Vec<u32>>,
    ) -> bool {
        let Some(inspector) = self.focused_review_inspector_mut_for(request_id) else {
            return false;
        };
        let applied = inspector.apply_async_result(gen, indices);
        if applied {
            self.dirty = true;
        }
        applied
    }

    /// Polls lock-free metrics for active streaming/finalizing transfers and expires old toasts.
    pub fn sample_metrics(&mut self, now: Instant) {
        let mut active_bytes = 0_u64;
        let mut any_streaming = false;

        for view in &mut self.active_transfers {
            if matches!(
                view.stage,
                TransferStage::Streaming | TransferStage::Finalizing
            ) {
                any_streaming = true;
                if let Some(metrics) = &view.metrics {
                    let snap = metrics.snapshot();
                    view.bytes_snapshot = snap.bytes_transferred;
                    view.bytes_committed = snap.bytes_committed;
                    view.files_committed = snap.files_committed;
                    view.active_streams = snap.active_streams;
                }
                view.tracker.record_sample(view.bytes_snapshot, now);
                active_bytes = active_bytes.saturating_add(view.bytes_snapshot);
            }
        }

        if any_streaming {
            let total = self.aggregate_base_bytes.saturating_add(active_bytes);
            self.aggregate_tracker.record_sample(total, now);
            self.dirty = true;
        } else {
            self.aggregate_tracker.record_idle(now);
            if self.details_open {
                self.dirty = true;
            }
        }

        if let Some((_, set_at)) = &self.toast {
            if now.saturating_duration_since(*set_at) >= TOAST_TTL {
                self.toast = None;
                self.dirty = true;
            }
        }
    }

    /// Handles a keyboard event under strict release, repeat, focus, filter, and modal rules.
    pub fn handle_key(
        &mut self,
        key: KeyEvent,
        osc52_allowed: bool,
        now: Instant,
    ) -> ReceiveAction {
        if key.kind == KeyEventKind::Release {
            return ReceiveAction::Continue;
        }
        let is_repeat = key.kind == KeyEventKind::Repeat;
        let has_cmd_mod = key.modifiers.contains(KeyModifiers::CONTROL)
            || key.modifiers.contains(KeyModifiers::ALT);

        // Ctrl+C always triggers quit (ignoring held repeats).
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            if is_repeat {
                return ReceiveAction::Continue;
            }
            self.quit_requested = true;
            self.dirty = true;
            return ReceiveAction::Quit;
        }

        // Filter mode captures all character input so `a`/`n`/`x`/`p`/`q` never act as commands.
        if self.focused_filter_active() {
            return self.handle_filter_key(key, is_repeat, has_cmd_mod);
        }

        // Modals swallow all approval decisions so the user never decides blindly.
        if self.fingerprint_modal || self.help_modal {
            if is_repeat {
                return ReceiveAction::Continue;
            }
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.fingerprint_modal = false;
                    self.help_modal = false;
                    self.dirty = true;
                }
                KeyCode::Char('f') if !has_cmd_mod => {
                    self.fingerprint_modal = !self.fingerprint_modal;
                    self.help_modal = false;
                    self.dirty = true;
                }
                KeyCode::Char('?') if !has_cmd_mod => {
                    self.help_modal = !self.help_modal;
                    self.fingerprint_modal = false;
                    self.dirty = true;
                }
                _ => {}
            }
            return ReceiveAction::Continue;
        }

        // Expanded full-path overlay swallows approval decisions and supports vertical scrolling.
        if self.focused_expanded_path_open() {
            let max_scroll = self.focused_expanded_path_max_scroll();
            let step_down = |inspector: &mut ManifestInspector, delta: usize| {
                if let Some(limit) = max_scroll {
                    let next = inspector
                        .expanded_path_scroll()
                        .saturating_add(delta)
                        .min(limit);
                    inspector.set_expanded_path_scroll(next);
                } else {
                    inspector.scroll_expanded_path_down(delta);
                }
            };
            let step_up = |inspector: &mut ManifestInspector, delta: usize| {
                if let Some(limit) = max_scroll {
                    let current = inspector.expanded_path_scroll().min(limit);
                    inspector.set_expanded_path_scroll(current.saturating_sub(delta));
                } else {
                    inspector.scroll_expanded_path_up(delta);
                }
            };

            match key.code {
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Right if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        step_down(inspector, 1);
                        self.dirty = true;
                    }
                }
                KeyCode::Up | KeyCode::Char('k') | KeyCode::Left if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        step_up(inspector, 1);
                        self.dirty = true;
                    }
                }
                KeyCode::PageDown | KeyCode::Char(' ') if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        step_down(inspector, INSPECTOR_PAGE_SIZE);
                        self.dirty = true;
                    }
                }
                KeyCode::PageUp if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        step_up(inspector, INSPECTOR_PAGE_SIZE);
                        self.dirty = true;
                    }
                }
                KeyCode::Home if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        inspector.set_expanded_path_scroll(0);
                        self.dirty = true;
                    }
                }
                KeyCode::End if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        inspector.set_expanded_path_scroll(max_scroll.unwrap_or(usize::MAX));
                        self.dirty = true;
                    }
                }
                KeyCode::Esc if !is_repeat => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        inspector.close_expanded_path();
                        self.dirty = true;
                    }
                }
                KeyCode::Char('p' | 'q') if !is_repeat && !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        inspector.close_expanded_path();
                        self.dirty = true;
                    }
                }
                _ => {}
            }
            return ReceiveAction::Continue;
        }

        // Transition barriers block every approval/filter keypress until explicit Enter (or Esc
        // when no queued request remains).
        if matches!(self.approval_focus, ApprovalFocus::Barrier { .. }) {
            if is_repeat || has_cmd_mod {
                return ReceiveAction::Continue;
            }
            match key.code {
                KeyCode::Enter => {
                    if self.pending_approvals.is_empty() {
                        self.approval_focus = ApprovalFocus::None;
                    } else {
                        self.focus_front_review(now);
                    }
                    self.dirty = true;
                }
                KeyCode::Esc if self.pending_approvals.is_empty() => {
                    self.approval_focus = ApprovalFocus::None;
                    self.dirty = true;
                }
                KeyCode::Char('q') => {
                    self.quit_requested = true;
                    self.dirty = true;
                    return ReceiveAction::Quit;
                }
                KeyCode::Char('f') => {
                    self.fingerprint_modal = true;
                    self.dirty = true;
                }
                KeyCode::Char('?') => {
                    self.help_modal = true;
                    self.dirty = true;
                }
                _ => {}
            }
            return ReceiveAction::Continue;
        }

        // Focused approval binds explicit decisions strictly to the reviewed request_id.
        if let ApprovalFocus::Reviewing {
            request_id,
            entered_at,
            interacted,
        } = self.approval_focus
        {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.selected();
                        inspector.move_up();
                        if inspector.selected() != before {
                            self.mark_review_interacted();
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::Down | KeyCode::Char('j') if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.selected();
                        inspector.move_down();
                        if inspector.selected() != before {
                            self.mark_review_interacted();
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::Left if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.path_scroll();
                        inspector.scroll_path_left();
                        if inspector.path_scroll() != before {
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::Right if !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.path_scroll();
                        inspector.scroll_path_right();
                        if inspector.path_scroll() != before {
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::PageUp => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.selected();
                        inspector.page_up(INSPECTOR_PAGE_SIZE);
                        if inspector.selected() != before {
                            self.mark_review_interacted();
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::PageDown => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.selected();
                        inspector.page_down(INSPECTOR_PAGE_SIZE);
                        if inspector.selected() != before {
                            self.mark_review_interacted();
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::Home if !is_repeat => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.selected();
                        inspector.home();
                        if inspector.selected() != before {
                            self.mark_review_interacted();
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::End if !is_repeat => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        let before = inspector.selected();
                        inspector.end();
                        if inspector.selected() != before {
                            self.mark_review_interacted();
                            self.dirty = true;
                        }
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::Char('p') if !is_repeat && !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        inspector.toggle_expanded_path();
                        self.mark_review_interacted();
                        self.dirty = true;
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::Char('/') if !is_repeat && !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        inspector.enter_filter();
                        self.mark_review_interacted();
                        self.dirty = true;
                    }
                    return ReceiveAction::Continue;
                }
                KeyCode::Char('s') if !is_repeat && !has_cmd_mod => {
                    if let Some(inspector) = self.focused_review_inspector_mut() {
                        inspector.cycle_sort();
                        self.mark_review_interacted();
                    }
                    return self.refresh_front_inspector();
                }
                KeyCode::Char('a') if !is_repeat && !has_cmd_mod => {
                    if self.viewport_too_small() {
                        self.set_toast("Resize >= 30x10 to review & accept".to_owned(), now);
                        self.dirty = true;
                        return ReceiveAction::Continue;
                    }
                    let front_matches = self
                        .pending_approvals
                        .front()
                        .is_some_and(|slot| slot.request_id == request_id);
                    let armed = interacted
                        || now.saturating_duration_since(entered_at) >= APPROVAL_ARM_DELAY;
                    if !front_matches || !armed {
                        self.set_toast("Review next request before accepting".to_owned(), now);
                        self.dirty = true;
                        return ReceiveAction::Continue;
                    }
                    self.resolve_front_approval(true, now);
                    return ReceiveAction::Continue;
                }
                KeyCode::Char('n' | 'x') if !is_repeat && !has_cmd_mod => {
                    self.resolve_front_approval(false, now);
                    return ReceiveAction::Continue;
                }
                KeyCode::Esc if !is_repeat => {
                    self.resolve_front_approval(false, now);
                    return ReceiveAction::Continue;
                }
                _ => {}
            }
        }

        // Global actions strictly ignore key repeat.
        if is_repeat || has_cmd_mod {
            return ReceiveAction::Continue;
        }
        match key.code {
            KeyCode::Char('q') => {
                self.quit_requested = true;
                self.dirty = true;
                ReceiveAction::Quit
            }
            KeyCode::Char('d') => {
                self.details_open = !self.details_open;
                self.dirty = true;
                ReceiveAction::Continue
            }
            KeyCode::Char('l') => {
                self.logs_open = !self.logs_open;
                self.dirty = true;
                ReceiveAction::Continue
            }
            KeyCode::Char('f') => {
                self.fingerprint_modal = true;
                self.dirty = true;
                ReceiveAction::Continue
            }
            KeyCode::Char('?') => {
                self.help_modal = true;
                self.dirty = true;
                ReceiveAction::Continue
            }
            KeyCode::Char('i') => {
                if let Some(session) = &mut self.session {
                    if session.local_addresses.len() > 1 {
                        session.selected_ip_idx =
                            (session.selected_ip_idx + 1) % session.local_addresses.len();
                        self.dirty = true;
                    }
                }
                ReceiveAction::Continue
            }
            KeyCode::Char('c') => self.handle_copy_command(osc52_allowed, now),
            _ => ReceiveAction::Continue,
        }
    }

    /// Handles bracketed paste events.
    ///
    /// Pasted text is never interpreted as commands; it appends sanitized text strictly when an
    /// active approval inspector's filter box is focused.
    pub fn handle_paste(&mut self, text: &str) -> ReceiveAction {
        if !self.focused_filter_active() {
            return ReceiveAction::Continue;
        }
        let cleaned = sanitize_plain(text);
        let mut changed = false;
        if let Some(inspector) = self.focused_review_inspector_mut() {
            for ch in cleaned.chars() {
                if inspector.push_filter_char(ch) {
                    changed = true;
                }
            }
        }
        if changed {
            self.mark_review_interacted();
            self.refresh_front_inspector()
        } else {
            ReceiveAction::Continue
        }
    }

    fn handle_filter_key(
        &mut self,
        key: KeyEvent,
        is_repeat: bool,
        has_cmd_mod: bool,
    ) -> ReceiveAction {
        match key.code {
            KeyCode::Esc | KeyCode::Enter if !is_repeat => {
                if let Some(inspector) = self.focused_review_inspector_mut() {
                    inspector.exit_filter();
                    self.dirty = true;
                }
                ReceiveAction::Continue
            }
            KeyCode::Backspace => {
                let changed = self
                    .focused_review_inspector_mut()
                    .is_some_and(ManifestInspector::pop_filter_char);
                if changed {
                    self.mark_review_interacted();
                    self.refresh_front_inspector()
                } else {
                    ReceiveAction::Continue
                }
            }
            KeyCode::Up => {
                if let Some(inspector) = self.focused_review_inspector_mut() {
                    let before = inspector.selected();
                    inspector.move_up();
                    if inspector.selected() != before {
                        self.mark_review_interacted();
                        self.dirty = true;
                    }
                }
                ReceiveAction::Continue
            }
            KeyCode::Down => {
                if let Some(inspector) = self.focused_review_inspector_mut() {
                    let before = inspector.selected();
                    inspector.move_down();
                    if inspector.selected() != before {
                        self.mark_review_interacted();
                        self.dirty = true;
                    }
                }
                ReceiveAction::Continue
            }
            KeyCode::PageUp => {
                if let Some(inspector) = self.focused_review_inspector_mut() {
                    let before = inspector.selected();
                    inspector.page_up(INSPECTOR_PAGE_SIZE);
                    if inspector.selected() != before {
                        self.mark_review_interacted();
                        self.dirty = true;
                    }
                }
                ReceiveAction::Continue
            }
            KeyCode::PageDown => {
                if let Some(inspector) = self.focused_review_inspector_mut() {
                    let before = inspector.selected();
                    inspector.page_down(INSPECTOR_PAGE_SIZE);
                    if inspector.selected() != before {
                        self.mark_review_interacted();
                        self.dirty = true;
                    }
                }
                ReceiveAction::Continue
            }
            KeyCode::Char(ch) if !is_repeat && !has_cmd_mod => {
                let changed = self
                    .focused_review_inspector_mut()
                    .is_some_and(|inspector| inspector.push_filter_char(ch));
                if changed {
                    self.mark_review_interacted();
                    self.refresh_front_inspector()
                } else {
                    ReceiveAction::Continue
                }
            }
            _ => ReceiveAction::Continue,
        }
    }

    fn resolve_front_approval(&mut self, accepted: bool, now: Instant) {
        let ApprovalFocus::Reviewing { request_id, .. } = self.approval_focus else {
            return;
        };
        if self
            .pending_approvals
            .front()
            .is_none_or(|slot| slot.request_id != request_id)
        {
            return;
        }
        let Some(mut slot) = self.pending_approvals.pop_front() else {
            return;
        };
        let ip = slot.request.remote.ip();
        let delivered = match slot.reply.take() {
            Some(reply) => reply.send(accepted).is_ok(),
            None => false,
        };
        // Drop the decided request's inspector immediately before promoting the next item.
        drop(slot);

        if !delivered {
            self.set_toast(format!("Sender {ip} cancelled request"), now);
        } else if accepted {
            self.set_toast(format!("Accepted transfer from {ip}"), now);
        } else {
            self.set_toast(format!("Declined transfer from {ip}"), now);
        }

        if self.pending_approvals.is_empty() {
            self.approval_focus = ApprovalFocus::None;
        } else {
            // Require explicit Enter before exposing the next queued sender.
            self.approval_focus = ApprovalFocus::Barrier {
                reason: ApprovalBarrierReason::NextQueued {
                    decided_ip: ip,
                    accepted,
                },
                remaining_queue: self.pending_approvals.len(),
            };
        }
        self.dirty = true;
    }

    fn focus_front_review(&mut self, now: Instant) {
        if let Some(front) = self.pending_approvals.front_mut() {
            let request_id = front.request_id;
            let _ = front.ensure_inspector();
            self.approval_focus = ApprovalFocus::Reviewing {
                request_id,
                entered_at: now,
                interacted: false,
            };
        } else {
            self.approval_focus = ApprovalFocus::None;
        }
    }

    fn mark_review_interacted(&mut self) {
        if let ApprovalFocus::Reviewing { interacted, .. } = &mut self.approval_focus {
            *interacted = true;
        }
    }

    fn focused_review_slot(&self) -> Option<&QueuedApproval> {
        let ApprovalFocus::Reviewing { request_id, .. } = self.approval_focus else {
            return None;
        };
        self.pending_approvals
            .front()
            .filter(|slot| slot.request_id == request_id)
    }

    fn focused_review_inspector(&self) -> Option<&ManifestInspector> {
        self.focused_review_slot()
            .and_then(|slot| slot.inspector.as_ref())
    }

    fn focused_review_inspector_mut(&mut self) -> Option<&mut ManifestInspector> {
        let ApprovalFocus::Reviewing { request_id, .. } = self.approval_focus else {
            return None;
        };
        let front = self.pending_approvals.front_mut()?;
        if front.request_id != request_id {
            return None;
        }
        Some(front.ensure_inspector())
    }

    fn focused_review_inspector_mut_for(
        &mut self,
        expected_request_id: u64,
    ) -> Option<&mut ManifestInspector> {
        let ApprovalFocus::Reviewing { request_id, .. } = self.approval_focus else {
            return None;
        };
        if request_id != expected_request_id {
            return None;
        }
        let front = self.pending_approvals.front_mut()?;
        if front.request_id != expected_request_id {
            return None;
        }
        front.inspector.as_mut()
    }

    fn focused_filter_active(&self) -> bool {
        self.focused_review_inspector()
            .is_some_and(ManifestInspector::filter_active)
    }

    fn focused_expanded_path_open(&self) -> bool {
        self.focused_review_inspector()
            .is_some_and(ManifestInspector::expanded_path_open)
    }

    fn focused_expanded_path_max_scroll(&self) -> Option<usize> {
        let (width, height) = self.last_viewport?;
        let inspector = self.focused_review_inspector()?;
        let inspected = inspector.selected_display_path()?;
        let layout = expanded_path_modal_layout(
            Rect::new(0, 0, width, height),
            &inspected.display,
            inspected.had_suspicious,
        );
        Some(layout.max_scroll)
    }

    fn viewport_too_small(&self) -> bool {
        self.last_viewport
            .is_some_and(|(w, h)| w < MIN_APPROVAL_WIDTH || h < MIN_APPROVAL_HEIGHT)
    }

    fn handle_copy_command(&mut self, osc52_allowed: bool, now: Instant) -> ReceiveAction {
        if !osc52_allowed {
            self.set_toast("Clipboard copy disabled in this terminal".to_owned(), now);
            self.dirty = true;
            return ReceiveAction::Continue;
        }
        let cmd = self.session.as_ref().and_then(|session| {
            let ip = selected_address(session);
            format_direct_connect_command(ip, session.port, &session.fingerprint)
        });
        let encoded = cmd.as_deref().and_then(encode_osc52_clipboard);
        match encoded {
            Some(seq) => {
                self.set_toast(
                    "Copy sequence sent (if terminal supports OSC 52)".to_owned(),
                    now,
                );
                self.dirty = true;
                ReceiveAction::CopyOsc52(seq)
            }
            None => {
                self.set_toast("Direct-connect address unavailable".to_owned(), now);
                self.dirty = true;
                ReceiveAction::Continue
            }
        }
    }

    fn refresh_front_inspector(&mut self) -> ReceiveAction {
        self.dirty = true;
        if let Some(inspector) = self.focused_review_inspector_mut() {
            if let Some(rx) = inspector.spawn_sort_filter() {
                return ReceiveAction::SpawnInspectorWork(rx);
            }
        }
        ReceiveAction::Continue
    }

    fn upsert_active(
        &mut self,
        transfer_id: TransferId,
        remote: SocketAddr,
        now: Instant,
    ) -> &mut ActiveTransferView {
        if let Some(idx) = self
            .active_transfers
            .iter()
            .position(|v| v.transfer_id == transfer_id)
        {
            if !remote.ip().is_unspecified() || remote.port() != 0 {
                self.active_transfers[idx].remote = remote;
            }
            return &mut self.active_transfers[idx];
        }
        self.active_transfers.push(ActiveTransferView {
            transfer_id,
            remote,
            stage: TransferStage::Connecting,
            file_count: 0,
            total_bytes: 0,
            metrics: None,
            manifest: None,
            tracker: ThroughputTracker::new(now),
            started_at: now,
            bytes_snapshot: 0,
            bytes_committed: 0,
            files_committed: 0,
            active_streams: 0,
        });
        let last = self.active_transfers.len() - 1;
        &mut self.active_transfers[last]
    }

    fn remove_active(&mut self, transfer_id: TransferId) -> Option<ActiveTransferView> {
        let pos = self
            .active_transfers
            .iter()
            .position(|v| v.transfer_id == transfer_id)?;
        Some(self.active_transfers.remove(pos))
    }

    fn mark_terminal(
        &mut self,
        transfer_id: TransferId,
        notice_on_focus_loss: bool,
        now: Instant,
    ) -> bool {
        if !self.terminal_ids.insert(transfer_id) {
            return false;
        }
        self.terminal_id_order.push_back(transfer_id);
        while self.terminal_id_order.len() > MAX_TERMINAL_IDS {
            if let Some(evicted) = self.terminal_id_order.pop_front() {
                self.terminal_ids.remove(&evicted);
            }
        }
        self.remove_pending_by_transfer(transfer_id, notice_on_focus_loss, now);
        true
    }

    fn remove_pending_by_transfer(
        &mut self,
        transfer_id: TransferId,
        notice_on_focus_loss: bool,
        now: Instant,
    ) {
        let focused_id = match self.approval_focus {
            ApprovalFocus::Reviewing { request_id, .. } => Some(request_id),
            ApprovalFocus::None | ApprovalFocus::Barrier { .. } => None,
        };
        let mut lost_focus_ip: Option<IpAddr> = None;
        let mut idx = 0_usize;
        while idx < self.pending_approvals.len() {
            if self.pending_approvals[idx].transfer_id_matches(transfer_id) {
                if let Some(removed) = self.pending_approvals.remove(idx) {
                    if focused_id == Some(removed.request_id) {
                        lost_focus_ip = Some(removed.request.remote.ip());
                    }
                }
            } else {
                idx += 1;
            }
        }
        self.reconcile_approval_focus(lost_focus_ip, notice_on_focus_loss, now);
    }

    fn reconcile_approval_focus(
        &mut self,
        lost_focus_ip: Option<IpAddr>,
        notice_on_focus_loss: bool,
        now: Instant,
    ) {
        if let Some(disconnected_ip) = lost_focus_ip {
            if notice_on_focus_loss {
                // Always raise an explicit barrier even when the queue is empty so a late sender
                // arriving after a disconnect can never inherit stray input.
                self.approval_focus = ApprovalFocus::Barrier {
                    reason: ApprovalBarrierReason::Disconnected { disconnected_ip },
                    remaining_queue: self.pending_approvals.len(),
                };
            } else if self.pending_approvals.is_empty() {
                self.approval_focus = ApprovalFocus::None;
            } else {
                self.focus_front_review(now);
            }
            self.dirty = true;
        } else if let ApprovalFocus::Barrier {
            reason,
            remaining_queue,
        } = &mut self.approval_focus
        {
            if matches!(reason, ApprovalBarrierReason::NextQueued { .. })
                && self.pending_approvals.is_empty()
            {
                self.approval_focus = ApprovalFocus::None;
                self.dirty = true;
            } else if *remaining_queue != self.pending_approvals.len() {
                *remaining_queue = self.pending_approvals.len();
                self.dirty = true;
            }
        } else if matches!(self.approval_focus, ApprovalFocus::None)
            && !self.pending_approvals.is_empty()
        {
            self.focus_front_review(now);
            self.dirty = true;
        }
    }

    fn push_history(&mut self, entry: HistoryEntry) {
        self.last_outcome = Some(entry.clone());
        while self.history.len() >= MAX_HISTORY_ENTRIES {
            self.history.pop_front();
        }
        self.history.push_back(entry);
    }

    fn set_toast(&mut self, message: String, now: Instant) {
        self.toast = Some((sanitize_plain(&message), now));
    }
}

struct RemovedTransferMeta {
    remote: Option<SocketAddr>,
    total_files: usize,
    total_bytes: u64,
    bytes_committed: u64,
    elapsed: Duration,
    carried_bytes: u64,
}

fn removed_metadata(removed: Option<ActiveTransferView>, now: Instant) -> RemovedTransferMeta {
    match removed {
        Some(view) => {
            let snap = view.metrics.as_ref().map(|m| m.snapshot());
            let bytes_committed = snap.map_or(view.bytes_committed, |s| {
                s.bytes_committed.max(view.bytes_committed)
            });
            let carried_bytes = snap.map_or(view.bytes_snapshot, |s| {
                s.bytes_transferred.max(view.bytes_snapshot)
            });
            RemovedTransferMeta {
                remote: Some(view.remote),
                total_files: view.file_count,
                total_bytes: view.total_bytes,
                bytes_committed,
                elapsed: now.saturating_duration_since(view.started_at),
                carried_bytes,
            }
        }
        None => RemovedTransferMeta {
            remote: None,
            total_files: 0,
            total_bytes: 0,
            bytes_committed: 0,
            elapsed: Duration::ZERO,
            carried_bytes: 0,
        },
    }
}

fn selected_address(session: &ReceiveSessionInfo) -> Ipv4Addr {
    session
        .local_addresses
        .get(session.selected_ip_idx)
        .copied()
        .unwrap_or(session.bind)
}

fn sanitize_and_cap(raw: &str, max_chars: usize) -> String {
    let cleaned = sanitize_plain(raw);
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    cleaned.chars().take(max_chars).collect()
}

fn plural_suffix(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

fn format_count(count: usize) -> String {
    let digits = count.to_string();
    let len = digits.len();
    if len <= 3 {
        return digits;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn spans_width(spans: &[Span<'_>]) -> usize {
    spans.iter().map(|s| s.content.width()).sum()
}

fn compose_split_line(
    left: Vec<Span<'static>>,
    right: Vec<Span<'static>>,
    width: usize,
    theme: &Theme,
) -> Line<'static> {
    if right.is_empty() {
        return Line::from(left);
    }
    let left_w = spans_width(&left);
    let right_w = spans_width(&right);
    if left_w.saturating_add(1).saturating_add(right_w) <= width {
        let gap = width.saturating_sub(left_w.saturating_add(right_w));
        let mut spans = left;
        spans.push(Span::styled(" ".repeat(gap), theme.base()));
        spans.extend(right);
        return Line::from(spans);
    }
    Line::from(left)
}

fn split_parent_and_name(display_path: &str) -> (&str, &str) {
    match display_path.rfind('/') {
        Some(idx) => (&display_path[..=idx], &display_path[idx + 1..]),
        None => ("", display_path),
    }
}

fn selected_manifest_index(inspector: &ManifestInspector) -> Option<usize> {
    let (_, mut iter) = inspector.visible_rows_for_viewport(1);
    iter.next().map(|(_, manifest_idx, _)| manifest_idx)
}

fn horizontal_inset(area: Rect) -> Rect {
    let pad_x: u16 = if area.width >= 72 {
        2
    } else if area.width >= 44 {
        1
    } else {
        0
    };
    Rect {
        x: area.x.saturating_add(pad_x),
        y: area.y,
        width: area.width.saturating_sub(pad_x.saturating_mul(2)),
        height: area.height,
    }
}

fn arrow_right(theme: &Theme) -> &'static str {
    if theme.unicode() {
        "→"
    } else {
        "->"
    }
}

fn listen_dot(theme: &Theme) -> &'static str {
    if theme.unicode() {
        "●"
    } else {
        "+"
    }
}

fn spark_bar_set(theme: &Theme) -> symbols::bar::Set<'static> {
    if theme.unicode() {
        symbols::bar::NINE_LEVELS
    } else {
        ASCII_SPARK_SET
    }
}

/// Renders the fullscreen `gitler receive` cockpit into `frame`.
///
/// Designed narrow-first so viewports as small as `20×8` and `30×10` render without panicking
/// while preserving the `--accept-all` warning, full fingerprint modal, and approval controls.
pub fn render_receive(
    frame: &mut Frame<'_>,
    state: &ReceiveAppState,
    theme: &Theme,
    logs: Option<&LogBuffer>,
    now: Instant,
) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let content = horizontal_inset(area);
    let show_hairline = area.height >= 12;
    let accept_all = state.session.as_ref().is_some_and(|info| info.accept_all);
    let show_toast = state
        .toast
        .as_ref()
        .is_some_and(|(_, set_at)| now.saturating_duration_since(*set_at) < TOAST_TTL)
        && area.height >= 7;
    let show_logs = state.logs_open && area.height >= 12;
    let logs_height = if show_logs {
        (area.height / 4).clamp(3, 8)
    } else {
        0
    };

    let mut constraints = Vec::with_capacity(7);
    constraints.push(Constraint::Length(1));
    if show_hairline {
        constraints.push(Constraint::Length(1));
    }
    if accept_all {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Min(1));
    if show_logs {
        constraints.push(Constraint::Length(logs_height));
    }
    if show_toast {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Length(1));

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(content);

    let mut idx = 0_usize;
    render_header(frame, chunks[idx], state, theme);
    idx += 1;

    if show_hairline {
        frame.render_widget(
            Paragraph::new(theme.hairline_rule(usize::from(chunks[idx].width))).style(theme.base()),
            chunks[idx],
        );
        idx += 1;
    }

    if accept_all {
        render_accept_all_banner(frame, chunks[idx], theme);
        idx += 1;
    }

    let body = chunks[idx];
    idx += 1;
    let too_small = area.width < MIN_APPROVAL_WIDTH || area.height < MIN_APPROVAL_HEIGHT;
    match &state.approval_focus {
        ApprovalFocus::Barrier {
            reason,
            remaining_queue,
        } => {
            render_barrier_notice(frame, body, reason, *remaining_queue, theme);
        }
        ApprovalFocus::Reviewing { .. } => {
            render_approval_body(frame, body, state, theme, too_small);
        }
        ApprovalFocus::None => {
            render_cockpit_body(frame, body, state, theme, now);
        }
    }

    if show_logs {
        render_logs_drawer(frame, chunks[idx], theme, logs);
        idx += 1;
    }
    if show_toast {
        if let Some((msg, _)) = &state.toast {
            render_toast_bar(frame, chunks[idx], msg, theme);
            idx += 1;
        }
    }
    render_footer(frame, chunks[idx], state, theme);

    if state.fingerprint_modal {
        render_fingerprint_modal(frame, area, state, theme);
    } else if state.help_modal {
        render_help_modal(frame, area, theme);
    } else if state.focused_expanded_path_open() {
        render_expanded_path_modal(frame, area, state, theme);
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &ReceiveAppState, theme: &Theme) {
    let g = theme.glyphs();
    let width = usize::from(area.width);

    let mut left = vec![Span::styled(
        format!("{} gitler", g.down),
        theme.receive_bold(),
    )];
    if width >= 30 {
        left.push(theme.secondary_span("  receive"));
    }
    if width >= 44 && state.session.as_ref().is_some_and(|s| s.once) {
        left.push(theme.secondary_span(format!(" {} once", g.sep)));
    }

    let (status_text, status_style) = match state.approval_focus {
        ApprovalFocus::Barrier {
            reason: ApprovalBarrierReason::Disconnected { .. },
            ..
        } => {
            let label = if width >= 44 {
                format!("{} Sender disconnected", g.warn)
            } else if width >= 32 {
                format!("{} Disconnected", g.warn)
            } else {
                format!("{} Notice", g.warn)
            };
            (label, theme.warning())
        }
        ApprovalFocus::Barrier {
            reason: ApprovalBarrierReason::NextQueued { .. },
            ..
        } => {
            let label = if width >= 40 {
                format!("{} Next queued", g.warn)
            } else {
                format!("{} Queued", g.warn)
            };
            (label, theme.receive())
        }
        ApprovalFocus::Reviewing { .. } => {
            let label = if width >= 40 {
                format!("{} Review pending", g.warn)
            } else {
                format!("{} Review", g.warn)
            };
            (label, theme.warning())
        }
        ApprovalFocus::None => {
            let active_count = state.active_transfers.len();
            let streaming = state.active_transfers.iter().any(|t| {
                matches!(
                    t.stage,
                    TransferStage::Streaming | TransferStage::Finalizing
                )
            });
            if streaming {
                let label = if active_count > 1 && width >= 44 {
                    format!("{} Receiving ({active_count})", g.active)
                } else {
                    format!("{} Receiving", g.active)
                };
                (label, theme.receive())
            } else if active_count > 0 {
                (format!("{} Connecting", g.active), theme.receive())
            } else if state.session.is_some() {
                (format!("{} Listening", listen_dot(theme)), theme.success())
            } else {
                (format!("{} Starting", g.idle), theme.secondary())
            }
        }
    };

    let right = vec![Span::styled(status_text, status_style)];
    let line = compose_split_line(left, right, width, theme);
    frame.render_widget(Paragraph::new(line).style(theme.base()), area);
}

fn render_accept_all_banner(frame: &mut Frame<'_>, area: Rect, theme: &Theme) {
    let g = theme.glyphs();
    let width = usize::from(area.width);
    let raw = if width >= 56 {
        format!(
            "{} Automatic acceptance enabled {} Trusted networks only",
            g.warn, g.sep
        )
    } else if width >= 38 {
        format!("{} AUTO-ACCEPT {} Trusted networks only", g.warn, g.sep)
    } else if width >= 26 {
        format!("{} AUTO-ACCEPT trusted only", g.warn)
    } else {
        format!("{} AUTO-ACCEPT", g.warn)
    };
    let text = truncate_cells(&raw, width, g.ellipsis);
    frame.render_widget(
        Paragraph::new(Line::from(theme.span(text, theme.warning()))).style(theme.base()),
        area,
    );
}

fn render_barrier_notice(
    frame: &mut Frame<'_>,
    area: Rect,
    reason: &ApprovalBarrierReason,
    remaining_queue: usize,
    theme: &Theme,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let g = theme.glyphs();
    let (title, border_style) = match reason {
        ApprovalBarrierReason::Disconnected { .. } => (" Review Paused ", theme.warning()),
        ApprovalBarrierReason::NextQueued { .. } => (" Next Request Ready ", theme.receive()),
    };
    let use_border = area.width >= 40 && area.height >= 7;
    let inner = if use_border {
        let block = theme.padded_block(title).border_style(border_style);
        let max_w = 64.min(area.width);
        let max_h = 7.min(area.height);
        let card = centered_rect(area, max_w, max_h);
        let inner = block.inner(card);
        frame.render_widget(block, card);
        inner
    } else {
        area
    };
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let width = usize::from(inner.width);
    let (headline, headline_style, queue_line, action_line) = match reason {
        ApprovalBarrierReason::Disconnected { disconnected_ip } => {
            let headline = if width >= 44 {
                format!(
                    "{} Previous request from {disconnected_ip} disconnected",
                    g.warn
                )
            } else {
                format!("{} {disconnected_ip} disconnected", g.warn)
            };
            let queue_line = if remaining_queue > 0 {
                format!(
                    "{} pending request{} waiting in queue.",
                    format_count(remaining_queue),
                    plural_suffix(remaining_queue),
                )
            } else {
                "No pending requests in queue.".to_owned()
            };
            let action_line = if remaining_queue > 0 {
                if width >= 38 {
                    format!("Press Enter to review next ({remaining_queue} waiting)")
                } else {
                    format!("Enter: review next ({remaining_queue})")
                }
            } else if width >= 28 {
                "Press Enter or Esc to dismiss".to_owned()
            } else {
                "Enter/Esc: dismiss".to_owned()
            };
            (headline, theme.warning(), queue_line, action_line)
        }
        ApprovalBarrierReason::NextQueued {
            decided_ip,
            accepted,
        } => {
            let verb = if *accepted { "accepted" } else { "declined" };
            let headline = if width >= 46 {
                format!(
                    "Transfer from {decided_ip} {verb} {} {remaining_queue} waiting",
                    g.sep
                )
            } else {
                format!("{decided_ip} {verb} ({remaining_queue} waiting)")
            };
            let queue_line = format!(
                "{} pending request{} waiting in queue.",
                format_count(remaining_queue),
                plural_suffix(remaining_queue),
            );
            let action_line = if width >= 34 {
                "Press Enter to review next request".to_owned()
            } else {
                "Enter: review next".to_owned()
            };
            (headline, theme.receive(), queue_line, action_line)
        }
    };

    let mut lines = vec![Line::from(
        theme.span(truncate_cells(&headline, width, g.ellipsis), headline_style),
    )];
    if inner.height >= 3 {
        lines.push(Line::from(theme.secondary_span(truncate_cells(
            &queue_line,
            width,
            g.ellipsis,
        ))));
    }
    if inner.height >= 4 {
        lines.push(Line::from(""));
    }
    if inner.height >= 2 {
        lines.push(Line::from(theme.primary_span(truncate_cells(
            &action_line,
            width,
            g.ellipsis,
        ))));
    }

    let content_h = (lines.len() as u16).min(inner.height);
    let top_pad = inner.height.saturating_sub(content_h) / 2;
    let target = Rect {
        x: inner.x,
        y: inner.y.saturating_add(top_pad),
        width: inner.width,
        height: content_h,
    };
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(if use_border {
                Alignment::Center
            } else {
                Alignment::Left
            })
            .style(theme.base()),
        target,
    );
}

fn render_approval_body(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    theme: &Theme,
    too_small: bool,
) {
    let Some(slot) = state.focused_review_slot() else {
        return;
    };
    let Some(inspector) = slot.inspector.as_ref() else {
        return;
    };

    let g = theme.glyphs();
    let use_border = area.width >= 80 && area.height >= 20;
    let inner = if use_border {
        let block = theme.padded_block("").border_style(theme.hairline());
        let inner = block.inner(area);
        frame.render_widget(block, area);
        inner
    } else {
        area
    };

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let width = usize::from(inner.width);
    let height = usize::from(inner.height);
    let queue_len = state.pending_approvals.len();
    let max_total = state.session.as_ref().map(|info| info.max_total_size);
    let output_dir = state
        .session
        .as_ref()
        .map(|info| sanitize_plain(&info.output.display().to_string()));
    let total_files = inspector.total_files();
    let total_files_str = format_count(total_files);

    let mut header_lines: Vec<Line<'static>> = Vec::new();

    if height >= 7 {
        let heading_left = vec![Span::styled(
            format!("{} Incoming transfer", g.down),
            theme.warning(),
        )];
        let heading_right = if queue_len > 1 {
            vec![Span::styled(
                format!("1 of {queue_len} pending"),
                theme.warning(),
            )]
        } else {
            Vec::new()
        };
        header_lines.push(compose_split_line(
            heading_left,
            heading_right,
            width,
            theme,
        ));
    }

    let sender_line = if height < 7 && queue_len > 1 {
        format!("From {} [1/{queue_len}]", slot.request.remote.ip())
    } else if width < 36 {
        format!("From {}", slot.request.remote.ip())
    } else {
        format!("From {}", slot.request.remote)
    };
    let sender_right = if height < 7 && queue_len == 1 && width >= 26 {
        vec![theme.secondary_span(format!("{total_files_str}f"))]
    } else {
        Vec::new()
    };
    header_lines.push(compose_split_line(
        vec![theme.primary_span(truncate_cells(&sender_line, width, g.ellipsis))],
        sender_right,
        width,
        theme,
    ));

    // Explicitly label max_total_size as "per transfer" so users never confuse it with a session cap.
    let size_line = match max_total {
        Some(limit) => {
            let total_text = format_bytes(inspector.total_bytes());
            let limit_text = format_bytes(limit);
            let full = format!(
                "{total_files_str} file{} {} {total_text} / {limit_text} per transfer",
                plural_suffix(total_files),
                g.sep,
            );
            let mid = format!("{total_files_str}f {total_text} / {limit_text} per transfer");
            let tight = format!("{total_text}/{limit_text} per transfer");
            let ultra_tight = format!("{total_text} per transfer");
            if full.width() <= width {
                full
            } else if mid.width() <= width {
                mid
            } else if tight.width() <= width {
                tight
            } else {
                ultra_tight
            }
        }
        None => {
            let full = format!(
                "{total_files_str} file{} {} {} per transfer",
                plural_suffix(total_files),
                g.sep,
                format_bytes(inspector.total_bytes()),
            );
            let tight = format!("{} per transfer", format_bytes(inspector.total_bytes()));
            if full.width() <= width {
                full
            } else {
                tight
            }
        }
    };

    let mut placed_output_inline = false;
    let size_right = if let Some(out_dir) = &output_dir {
        let arrow = arrow_right(theme);
        let budget = width.saturating_sub(size_line.width().saturating_add(arrow.width() + 4));
        if budget >= 14 && height >= 7 {
            placed_output_inline = true;
            let short = truncate_path_preserve_ext(out_dir, budget, g.ellipsis);
            vec![theme.secondary_span(format!("{arrow} {short}"))]
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    header_lines.push(compose_split_line(
        vec![theme.span(
            truncate_cells(&size_line, width, g.ellipsis),
            theme.secondary(),
        )],
        size_right,
        width,
        theme,
    ));

    if !placed_output_inline && height >= 7 {
        if let Some(out_dir) = &output_dir {
            let prefix = "Save: ";
            let budget = width.saturating_sub(prefix.len());
            let truncated = truncate_path_preserve_ext(out_dir, budget, g.ellipsis);
            header_lines.push(Line::from(vec![
                theme.secondary_span(prefix),
                theme.secondary_span(truncated),
            ]));
        }
    }

    let suspicious_count = inspector.suspicious_count();
    if suspicious_count > 0 {
        let warn_text = format!(
            "{} {} suspicious filename{} marked",
            g.warn,
            format_count(suspicious_count),
            plural_suffix(suspicious_count),
        );
        header_lines.push(Line::from(theme.span(
            truncate_cells(&warn_text, width, g.ellipsis),
            theme.warning(),
        )));
    }

    if too_small {
        let resize_msg = if width >= 34 {
            "Resize >= 30x10 to review & accept"
        } else {
            "Resize >= 30x10"
        };
        header_lines.push(Line::from(theme.span(
            truncate_cells(resize_msg, width, g.ellipsis),
            theme.warning(),
        )));
    }

    if height >= 11 && width >= 44 && !inspector.top_extensions().is_empty() {
        let summary_parts: Vec<String> = inspector
            .top_extensions()
            .iter()
            .map(|ext| {
                format!(
                    "{} {} ({})",
                    ext.label,
                    format_count(ext.count),
                    format_bytes(ext.total_bytes)
                )
            })
            .collect();
        let prefix = if inspector.summary_is_sampled() {
            "Types (sample): "
        } else {
            "Types: "
        };
        let sep = format!(" {} ", g.sep);
        let line = format!("{prefix}{}", summary_parts.join(&sep));
        header_lines.push(Line::from(
            theme.secondary_span(truncate_cells(&line, width, g.ellipsis)),
        ));
    }

    let has_filter = !inspector.filter_query().is_empty();
    if height >= 8 || inspector.filter_active() || has_filter {
        let sort_label = inspector.sort_mode().label();
        let filtered_len = inspector.filtered_len();
        let status = if inspector.is_computing() {
            format!("Sort: {sort_label} {} updating{}", g.sep, g.ellipsis)
        } else if has_filter || filtered_len != total_files {
            let filter_part = if inspector.filter_active() {
                format!("Filter: {}_", inspector.filter_query())
            } else {
                format!("Filter: {}", inspector.filter_query())
            };
            format!(
                "Showing {} of {} file{} {} {filter_part} {} Sort: {sort_label}",
                format_count(filtered_len),
                total_files_str,
                plural_suffix(total_files),
                g.sep,
                g.sep,
            )
        } else if inspector.filter_active() {
            format!(
                "Filter: _ {} {} file{} {} Sort: {sort_label}",
                g.sep,
                total_files_str,
                plural_suffix(total_files),
                g.sep,
            )
        } else {
            format!(
                "{total_files_str} file{} {} Sort: {sort_label}",
                plural_suffix(total_files),
                g.sep,
            )
        };
        let style = if inspector.filter_active() {
            theme.receive()
        } else {
            theme.secondary()
        };
        header_lines.push(Line::from(
            theme.span(truncate_cells(&status, width, g.ellipsis), style),
        ));
    }

    let detail_rows = usize::from(height >= 6);
    let show_table_header =
        width >= 36 && height.saturating_sub(header_lines.len() + detail_rows) >= 4;
    if show_table_header {
        header_lines.push(Line::from(""));
        let file_head = vec![theme.secondary_span("  File")];
        let size_head = vec![theme.secondary_span("Size")];
        header_lines.push(compose_split_line(file_head, size_head, width, theme));
        header_lines.push(theme.hairline_rule(width));
    }

    let reserved = header_lines.len().saturating_add(detail_rows);
    let list_rows = height.saturating_sub(reserved);

    let mut lines = header_lines;
    if list_rows > 0 {
        let (_, visible) = inspector.visible_rows_for_viewport(list_rows);
        let mut rendered_count = 0_usize;
        for (view_pos, _manifest_idx, entry) in visible {
            let is_selected = view_pos == inspector.selected();
            lines.push(build_manifest_row(entry, is_selected, width, theme));
            rendered_count += 1;
        }
        if rendered_count == 0 {
            let msg = if inspector.is_computing() {
                "Computing filtered view..."
            } else {
                "(no matching files)"
            };
            lines.push(Line::from(
                theme.secondary_span(truncate_cells(msg, width, g.ellipsis)),
            ));
        }
    }

    if detail_rows > 0 {
        // Anchor the horizontally scrollable path inspection bar at the bottom row.
        let target_before_detail = height.saturating_sub(1);
        while lines.len() < target_before_detail {
            lines.push(Line::from(""));
        }
        if let Some(inspected) = inspector.selected_display_path() {
            let prefix = if inspected.had_suspicious {
                format!("{} ", g.warn)
            } else {
                "Path: ".to_owned()
            };
            let path_scroll = inspector.path_scroll();
            let scrolled: String = inspected.display.chars().skip(path_scroll).collect();
            let scroll_marker = if path_scroll > 0 { g.ellipsis } else { "" };
            let full = format!("{prefix}{scroll_marker}{scrolled}");
            let style = if inspected.had_suspicious {
                theme.warning()
            } else {
                theme.secondary()
            };
            lines.push(Line::from(
                theme.span(truncate_cells(&full, width, g.ellipsis), style),
            ));
        }
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
}

fn build_manifest_row(
    entry: &ManifestEntry,
    is_selected: bool,
    width: usize,
    theme: &Theme,
) -> Line<'static> {
    let g = theme.glyphs();
    let pointer = if is_selected {
        format!("{} ", g.pointer)
    } else {
        "  ".to_owned()
    };
    let size_label = format_bytes(entry.size);
    let show_size = width >= size_label.width().saturating_add(10);

    let base_reserve = 2 + if show_size {
        size_label.width().saturating_add(2)
    } else {
        0
    };
    // Probe with 2 extra cells reserved for a potential suspicious warning indicator.
    let initial_budget = width.saturating_sub(base_reserve.saturating_add(2)).max(4);
    let (mut display_path, had_suspicious) =
        ManifestInspector::format_row_path(entry, initial_budget, g.ellipsis);
    if !had_suspicious {
        let full_budget = width.saturating_sub(base_reserve).max(4);
        if full_budget > initial_budget {
            display_path = ManifestInspector::format_row_path(entry, full_budget, g.ellipsis).0;
        }
    }

    let flag_str = if had_suspicious {
        format!(" {}", g.warn)
    } else {
        String::new()
    };
    let flag_w = flag_str.width();

    if is_selected {
        let sel = theme.selected_receive();
        let raw = if show_size {
            let used = 2_usize
                .saturating_add(display_path.width())
                .saturating_add(flag_w)
                .saturating_add(size_label.width());
            let gap = width.saturating_sub(used);
            format!(
                "{pointer}{display_path}{flag_str}{}{size_label}",
                " ".repeat(gap)
            )
        } else {
            let raw = format!("{pointer}{display_path}{flag_str}");
            let clipped = truncate_cells(&raw, width, g.ellipsis);
            let pad = width.saturating_sub(clipped.width());
            format!("{clipped}{}", " ".repeat(pad))
        };
        return Line::from(Span::styled(truncate_cells(&raw, width, g.ellipsis), sel));
    }

    let (dir_part, name_part) = split_parent_and_name(&display_path);
    let mut spans = vec![Span::styled(pointer, theme.base())];
    if !dir_part.is_empty() {
        spans.push(theme.secondary_span(dir_part.to_owned()));
    }
    let name_style = if had_suspicious {
        theme.warning()
    } else {
        theme.primary()
    };
    spans.push(Span::styled(name_part.to_owned(), name_style));
    if !flag_str.is_empty() {
        spans.push(Span::styled(flag_str, theme.warning()));
    }
    if show_size {
        let used = spans_width(&spans).saturating_add(size_label.width());
        if used < width {
            let gap = width.saturating_sub(used);
            spans.push(Span::styled(" ".repeat(gap), theme.base()));
        } else {
            spans.push(Span::styled(" ", theme.base()));
        }
        spans.push(theme.secondary_span(size_label));
    }
    Line::from(spans)
}

fn render_cockpit_body(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    theme: &Theme,
    now: Instant,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    // Calm identity-led idle composition: never render empty transfer or history boxes.
    if state.active_transfers.is_empty() && state.history.is_empty() {
        if state.details_open && area.height >= 12 {
            let rows = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Min(6),
                    Constraint::Length(1),
                    Constraint::Length(4),
                ])
                .split(area);
            render_idle_hero(frame, rows[0], state, theme);
            frame.render_widget(
                Paragraph::new(theme.hairline_rule(usize::from(rows[1].width))).style(theme.base()),
                rows[1],
            );
            render_details_panel(frame, rows[2], state, theme);
        } else {
            render_idle_hero(frame, area, state, theme);
        }
        return;
    }

    let has_history = !state.history.is_empty();
    let has_active = !state.active_transfers.is_empty();

    // Wide layout with history: two borderless columns separated by a 2-col gutter (no `││`).
    if area.width >= 100 && area.height >= 14 && has_history {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(60),
                Constraint::Length(2),
                Constraint::Percentage(40),
            ])
            .split(area);
        let mut left_constraints = Vec::new();
        if has_active {
            left_constraints.push(Constraint::Min(5));
        } else {
            left_constraints.push(Constraint::Min(4));
        }
        if state.details_open {
            left_constraints.push(Constraint::Length(1));
            left_constraints.push(Constraint::Length(4));
        }
        let left = Layout::default()
            .direction(Direction::Vertical)
            .constraints(left_constraints)
            .split(cols[0]);
        if has_active {
            render_active_transfers_section(frame, left[0], state, theme, now);
        } else {
            render_idle_hero(frame, left[0], state, theme);
        }
        if state.details_open {
            frame.render_widget(
                Paragraph::new(theme.hairline_rule(usize::from(left[1].width))).style(theme.base()),
                left[1],
            );
            render_details_panel(frame, left[2], state, theme);
        }
        render_history_section(frame, cols[2], state, theme);
        return;
    }

    // Standard / medium stacked layout: hairline rules only between present sections.
    let mut constraints = Vec::new();
    let active_idx = if has_active {
        let desired = if state.active_transfers.len() == 1 && area.height >= 14 {
            6
        } else {
            (state.active_transfers.len() as u16)
                .saturating_add(2)
                .min(9)
        };
        let capped = if has_history || state.details_open {
            desired.min(area.height.saturating_sub(4).max(2))
        } else {
            area.height
        };
        let idx = constraints.len();
        constraints.push(Constraint::Length(capped));
        Some(idx)
    } else {
        let idx = constraints.len();
        constraints.push(Constraint::Min(3));
        Some(idx)
    };

    let details_rule_idx = if state.details_open && area.height >= 10 {
        let rule_i = constraints.len();
        constraints.push(Constraint::Length(1));
        constraints.push(Constraint::Length(4));
        Some(rule_i)
    } else {
        None
    };

    let history_rule_idx = if has_history && area.height >= 9 {
        let rule_i = constraints.len();
        constraints.push(Constraint::Length(1));
        constraints.push(Constraint::Min(2));
        Some(rule_i)
    } else {
        None
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    if let Some(idx) = active_idx {
        if has_active {
            render_active_transfers_section(frame, rows[idx], state, theme, now);
        } else {
            render_idle_hero(frame, rows[idx], state, theme);
        }
    }
    if let Some(rule_i) = details_rule_idx {
        frame.render_widget(
            Paragraph::new(theme.hairline_rule(usize::from(rows[rule_i].width)))
                .style(theme.base()),
            rows[rule_i],
        );
        render_details_panel(frame, rows[rule_i + 1], state, theme);
    }
    if let Some(rule_i) = history_rule_idx {
        frame.render_widget(
            Paragraph::new(theme.hairline_rule(usize::from(rows[rule_i].width)))
                .style(theme.base()),
            rows[rule_i],
        );
        render_history_section(frame, rows[rule_i + 1], state, theme);
    }
}

fn render_idle_hero(frame: &mut Frame<'_>, area: Rect, state: &ReceiveAppState, theme: &Theme) {
    let g = theme.glyphs();
    let Some(session) = &state.session else {
        let text = format!("Starting listener{}", g.ellipsis);
        let top = area.height / 3;
        let rect = Rect {
            x: area.x,
            y: area.y.saturating_add(top),
            width: area.width,
            height: 1,
        };
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span(text)))
                .alignment(Alignment::Center)
                .style(theme.base()),
            rect,
        );
        return;
    };

    let show_sigil = area.width >= 60 && area.height >= 10;
    let ip = selected_address(session);
    let addr = format!("{ip}:{}", session.port);
    let nic_hint = if session.local_addresses.len() > 1 {
        format!(
            " [{}/{}]",
            session.selected_ip_idx + 1,
            session.local_addresses.len()
        )
    } else {
        String::new()
    };
    let name_clean = sanitize_plain(&session.name);
    let cs = callsign(&session.fingerprint);
    let sid = short_id(&session.fingerprint);
    let output_str = sanitize_plain(&session.output.display().to_string());
    let policy_note = if session.accept_all {
        "Incoming transfers are accepted automatically."
    } else {
        "You'll review each incoming transfer."
    };
    let policy_style = if session.accept_all {
        theme.warning()
    } else {
        theme.secondary()
    };
    let limits_text = format!(
        "{} per file {} {} per transfer",
        format_bytes(session.max_size),
        g.sep,
        format_bytes(session.max_total_size),
    );

    if !show_sigil {
        let width = usize::from(area.width);
        let mut lines = vec![Line::from(theme.primary_span(truncate_cells(
            &name_clean,
            width,
            g.ellipsis,
        )))];
        if area.height >= 2 {
            let id_line = if width >= 30 {
                format!("{cs} {} {sid}", g.sep)
            } else {
                sid
            };
            lines.push(Line::from(theme.span(
                truncate_cells(&id_line, width, g.ellipsis),
                theme.receive(),
            )));
        }
        if area.height >= 3 {
            lines.push(Line::from(theme.primary_span(truncate_cells(
                &format!("{addr}{nic_hint}"),
                width,
                g.ellipsis,
            ))));
        }
        if area.height >= 4 {
            let save_line = format!(
                "Saving to {}",
                truncate_path_preserve_ext(&output_str, width.saturating_sub(10), g.ellipsis)
            );
            lines.push(Line::from(
                theme.secondary_span(truncate_cells(&save_line, width, g.ellipsis)),
            ));
        }
        if area.height >= 6 {
            lines.push(Line::from(""));
            lines.push(Line::from(theme.span(
                truncate_cells(policy_note, width, g.ellipsis),
                policy_style,
            )));
        }
        if area.height >= 7 {
            lines.push(Line::from(theme.secondary_span(truncate_cells(
                &limits_text,
                width,
                g.ellipsis,
            ))));
        }
        let h = (lines.len() as u16).min(area.height);
        let top = area.height.saturating_sub(h) / 3;
        let target = Rect {
            x: area.x,
            y: area.y.saturating_add(top),
            width: area.width,
            height: h,
        };
        frame.render_widget(Paragraph::new(lines).style(theme.base()), target);
        return;
    }

    // Spacious identity-led hero anchored in the upper-middle third.
    let [crest0, crest1, crest2] = sigil_rows(&session.fingerprint, theme.unicode());
    let crest_style = theme.sigil_style(&session.fingerprint);
    let crest_col_w = 10_usize; // 6 crest cells + 4-space gutter
    let max_text_w = usize::from(area.width).saturating_sub(crest_col_w + 2);
    let save_prefix = "Saving to ";
    let save_dir = truncate_path_preserve_ext(
        &output_str,
        max_text_w.saturating_sub(save_prefix.len()),
        g.ellipsis,
    );

    let line0_w = name_clean
        .width()
        .saturating_add(4)
        .saturating_add(cs.width());
    let addr_full = format!("{addr}{nic_hint}");
    let sep_wide = format!("   {}   ", g.sep);
    let line1_w = addr_full
        .width()
        .saturating_add(sep_wide.width())
        .saturating_add(sid.width());
    let line2_w = save_prefix.len().saturating_add(save_dir.width());
    let line4_w = policy_note.width();
    let line5_w = limits_text.width();
    let text_block_w = [line0_w, line1_w, line2_w, line4_w, line5_w]
        .into_iter()
        .max()
        .unwrap_or(0)
        .min(max_text_w);
    let hero_w = crest_col_w
        .saturating_add(text_block_w)
        .min(usize::from(area.width));
    let hero_h = 6_u16.min(area.height);

    let left_pad = usize::from(area.width).saturating_sub(hero_w) / 2;
    let top_pad = area.height.saturating_sub(hero_h) / 3;
    let hero_rect = Rect {
        x: area.x.saturating_add(left_pad as u16),
        y: area.y.saturating_add(top_pad),
        width: hero_w as u16,
        height: hero_h,
    };

    let mut lines = Vec::with_capacity(6);
    let name_budget = max_text_w.saturating_sub(cs.width().saturating_add(4));
    lines.push(Line::from(vec![
        Span::styled(crest0, crest_style),
        Span::styled("    ", theme.base()),
        theme.primary_span(truncate_cells(&name_clean, name_budget, g.ellipsis)),
        Span::styled("    ", theme.base()),
        Span::styled(cs, theme.receive()),
    ]));
    lines.push(Line::from(vec![
        Span::styled(crest1, crest_style),
        Span::styled("    ", theme.base()),
        theme.primary_span(addr_full),
        theme.secondary_span(sep_wide),
        theme.secondary_span(sid),
    ]));
    lines.push(Line::from(vec![
        Span::styled(crest2, crest_style),
        Span::styled("    ", theme.base()),
        theme.secondary_span(save_prefix),
        theme.secondary_span(save_dir),
    ]));
    if hero_h >= 4 {
        lines.push(Line::from(""));
    }
    let indent = " ".repeat(crest_col_w);
    if hero_h >= 5 {
        lines.push(Line::from(vec![
            Span::styled(indent.clone(), theme.base()),
            Span::styled(
                truncate_cells(policy_note, max_text_w, g.ellipsis),
                policy_style,
            ),
        ]));
    }
    if hero_h >= 6 {
        lines.push(Line::from(vec![
            Span::styled(indent, theme.base()),
            theme.secondary_span(truncate_cells(&limits_text, max_text_w, g.ellipsis)),
        ]));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), hero_rect);
}

fn render_active_transfers_section(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    theme: &Theme,
    now: Instant,
) {
    if area.width == 0 || area.height == 0 || state.active_transfers.is_empty() {
        return;
    }

    if state.active_transfers.len() == 1 && area.height >= 4 {
        render_single_active_hero(frame, area, state, &state.active_transfers[0], theme, now);
    } else {
        render_multi_active_transfers(frame, area, state, theme);
    }
}

fn render_single_active_hero(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    view: &ActiveTransferView,
    theme: &Theme,
    now: Instant,
) {
    let g = theme.glyphs();
    let width = usize::from(area.width);
    let streaming_or_fin = matches!(
        view.stage,
        TransferStage::Streaming | TransferStage::Finalizing
    );
    let rate = view.tracker.rate_bytes_per_sec();
    let hero_h = if area.height >= 6 { 5_u16 } else { area.height };
    let top_pad = area.height.saturating_sub(hero_h) / 3;
    let target = Rect {
        x: area.x,
        y: area.y.saturating_add(top_pad),
        width: area.width,
        height: hero_h,
    };

    let row_constraints: Vec<Constraint> = (0..hero_h).map(|_| Constraint::Length(1)).collect();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(row_constraints)
        .split(target);

    // Row 0: Stage heading + live rate (omitted during negotiation and zero warm-up).
    let stage_heading = match view.stage {
        TransferStage::Connecting => format!("{} Connecting to {}", g.active, view.remote.ip()),
        TransferStage::Negotiating => format!("{} Negotiating with {}", g.active, view.remote.ip()),
        TransferStage::AwaitingApproval => {
            format!("{} Awaiting approval from {}", g.warn, view.remote.ip())
        }
        TransferStage::Streaming => format!("{} Receiving from {}", g.down, view.remote.ip()),
        TransferStage::Finalizing => format!("{} Finalizing from {}", g.down, view.remote.ip()),
    };
    let rate_spans = if streaming_or_fin && rate > 0.0 {
        vec![theme.primary_span(format_rate(rate))]
    } else {
        Vec::new()
    };
    frame.render_widget(
        Paragraph::new(compose_split_line(
            vec![Span::styled(
                truncate_cells(&stage_heading, width, g.ellipsis),
                theme.receive_bold(),
            )],
            rate_spans,
            width,
            theme,
        ))
        .style(theme.base()),
        rows[0],
    );

    if hero_h < 2 {
        return;
    }

    // Row 1: Bytes progress + ETA (omitted during negotiation, finalizing, stalls, warm-up).
    if streaming_or_fin {
        let progress_text = format!(
            "{} of {}",
            format_bytes(view.bytes_snapshot),
            format_bytes(view.total_bytes),
        );
        let eta_spans = if view.stage == TransferStage::Streaming {
            view.tracker
                .eta(view.total_bytes.saturating_sub(view.bytes_snapshot), now)
                .map(|eta| {
                    vec![theme.secondary_span(format!("About {} left", format_duration(eta)))]
                })
                .unwrap_or_default()
        } else {
            vec![theme.secondary_span("Finishing")]
        };
        frame.render_widget(
            Paragraph::new(compose_split_line(
                vec![theme.primary_span(truncate_cells(&progress_text, width, g.ellipsis))],
                eta_spans,
                width,
                theme,
            ))
            .style(theme.base()),
            rows[1],
        );
    } else {
        let meta = if view.file_count > 0 {
            format!(
                "{} file{} {} {}",
                format_count(view.file_count),
                plural_suffix(view.file_count),
                g.sep,
                format_bytes(view.total_bytes),
            )
        } else {
            view.stage.label().to_owned()
        };
        frame.render_widget(
            Paragraph::new(Line::from(
                theme.secondary_span(truncate_cells(&meta, width, g.ellipsis)),
            ))
            .style(theme.base()),
            rows[1],
        );
    }

    if hero_h < 3 {
        return;
    }

    // Row 2: Full-width tracked progress bar + percentage.
    if streaming_or_fin {
        let ratio = if view.total_bytes > 0 {
            (view.bytes_snapshot as f64 / view.total_bytes as f64).clamp(0.0, 1.0)
        } else if view.stage == TransferStage::Finalizing {
            1.0
        } else {
            0.0
        };
        let pct = format!("{:>3}%", (ratio * 100.0).round().clamp(0.0, 100.0) as u8);
        let bar_w = width.saturating_sub(pct.len().saturating_add(2));
        let mut bar_spans = theme.progress_spans(ratio, bar_w, theme.receive());
        bar_spans.push(Span::styled("  ", theme.base()));
        bar_spans.push(theme.primary_span(pct));
        frame.render_widget(
            Paragraph::new(Line::from(bar_spans)).style(theme.base()),
            rows[2],
        );
    } else {
        frame.render_widget(
            Paragraph::new(theme.hairline_rule(width)).style(theme.base()),
            rows[2],
        );
    }

    if hero_h < 4 {
        return;
    }

    // Row 3: Files saved count + inline right-aligned sparkline.
    let saved_label = format!(
        "{} of {} file{} saved",
        format_count(view.files_committed as usize),
        format_count(view.file_count),
        plural_suffix(view.file_count),
    );
    let spark_data = view.tracker.sparkline_data();
    let max_spark_w = width
        .saturating_sub(saved_label.width().saturating_add(3))
        .min(24);
    if streaming_or_fin && !spark_data.is_empty() && max_spark_w >= 8 {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(1), Constraint::Length(max_spark_w as u16)])
            .split(rows[3]);
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span(truncate_cells(
                &saved_label,
                usize::from(split[0].width),
                g.ellipsis,
            ))))
            .style(theme.base()),
            split[0],
        );
        let start = spark_data.len().saturating_sub(max_spark_w);
        let spark = Sparkline::default()
            .data(spark_data[start..].to_vec())
            .bar_set(spark_bar_set(theme))
            .style(theme.receive());
        frame.render_widget(spark, split[1]);
    } else {
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span(truncate_cells(
                &saved_label,
                width,
                g.ellipsis,
            ))))
            .style(theme.base()),
            rows[3],
        );
    }

    if hero_h < 5 {
        return;
    }

    // Row 4: Destination directory.
    if let Some(session) = &state.session {
        let prefix = "Saving to ";
        let out_str = sanitize_plain(&session.output.display().to_string());
        let short =
            truncate_path_preserve_ext(&out_str, width.saturating_sub(prefix.len()), g.ellipsis);
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                theme.secondary_span(prefix),
                theme.secondary_span(short),
            ]))
            .style(theme.base()),
            rows[4],
        );
    }
}

fn render_multi_active_transfers(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    theme: &Theme,
) {
    let g = theme.glyphs();
    let width = usize::from(area.width);
    let max_lines = usize::from(area.height);
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(max_lines);

    // Reserve header + hairline only when every active transfer still fits underneath.
    let count = state.active_transfers.len();
    let show_header = max_lines >= count.saturating_add(1);
    if show_header {
        let agg_rate = state.aggregate_tracker.rate_bytes_per_sec();
        let left = vec![Span::styled(
            format!("{} {count} active transfers", g.down),
            theme.receive_bold(),
        )];
        let right = if agg_rate > 0.0 {
            vec![theme.primary_span(format_rate(agg_rate))]
        } else {
            Vec::new()
        };
        lines.push(compose_split_line(left, right, width, theme));
        if max_lines >= count.saturating_add(2) {
            lines.push(theme.hairline_rule(width));
        }
    }

    for view in &state.active_transfers {
        if lines.len() >= max_lines {
            break;
        }
        let ip = view.remote.ip().to_string();
        let streaming = matches!(
            view.stage,
            TransferStage::Streaming | TransferStage::Finalizing
        );
        if !streaming {
            let line = format!("{ip:<15}  {}", view.stage.label());
            lines.push(Line::from(
                theme.secondary_span(truncate_cells(&line, width, g.ellipsis)),
            ));
            continue;
        }

        let ratio = if view.total_bytes > 0 {
            (view.bytes_snapshot as f64 / view.total_bytes as f64).clamp(0.0, 1.0)
        } else if view.stage == TransferStage::Finalizing {
            1.0
        } else {
            0.0
        };
        let pct = format!("{:>3}%", (ratio * 100.0).round().clamp(0.0, 100.0) as u8);
        let rate = view.tracker.rate_bytes_per_sec();
        let rate_text = if rate > 0.0 {
            format_rate(rate)
        } else {
            String::new()
        };

        if width < 34 {
            let compact = if rate_text.is_empty() {
                format!("{ip} {pct}")
            } else {
                format!("{ip} {pct} {rate_text}")
            };
            lines.push(Line::from(
                theme.primary_span(truncate_cells(&compact, width, g.ellipsis)),
            ));
            continue;
        }

        let ip_col = ip.width().max(15);
        let ip_padded = format!("{ip:<ip_col$}");
        let right_tail = if rate_text.is_empty() {
            format!("  {pct}")
        } else {
            format!("  {pct}  {rate_text:>10}")
        };
        let bar_w = width
            .saturating_sub(ip_col.saturating_add(2).saturating_add(right_tail.width()))
            .min(36);

        let mut spans = vec![
            theme.primary_span(ip_padded),
            Span::styled("  ", theme.base()),
        ];
        if bar_w >= 4 {
            spans.extend(theme.progress_spans(ratio, bar_w, theme.receive()));
        }
        spans.push(theme.secondary_span(right_tail));
        lines.push(Line::from(spans));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), area);
}

fn render_details_panel(frame: &mut Frame<'_>, area: Rect, state: &ReceiveAppState, theme: &Theme) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let width = usize::from(area.width);
    let total_streams: usize = state
        .active_transfers
        .iter()
        .map(|v| v.active_streams)
        .sum();
    let rate = state.aggregate_tracker.rate_bytes_per_sec();
    let right_text = if rate > 0.0 {
        format!(
            "{total_streams} stream{} {} {}",
            plural_suffix(total_streams),
            theme.glyphs().sep,
            format_rate(rate),
        )
    } else {
        format!("{total_streams} stream{}", plural_suffix(total_streams))
    };

    let spark_area = if area.height >= 2 {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(area);
        frame.render_widget(
            Paragraph::new(compose_split_line(
                vec![theme.primary_span("Throughput")],
                vec![theme.secondary_span(right_text)],
                width,
                theme,
            ))
            .style(theme.base()),
            rows[0],
        );
        rows[1]
    } else {
        area
    };

    let data = state.aggregate_tracker.sparkline_data();
    let sparkline = Sparkline::default()
        .data(data)
        .bar_set(spark_bar_set(theme))
        .style(theme.receive());
    frame.render_widget(sparkline, spark_area);
}

fn render_history_section(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    theme: &Theme,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let g = theme.glyphs();
    let width = usize::from(area.width);
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(usize::from(area.height));

    let mut summary_parts = vec![format!("{} done", format_count(state.completed_transfers))];
    if state.failed_transfers > 0 {
        summary_parts.push(format!("{} failed", format_count(state.failed_transfers)));
    }
    if state.declined_transfers > 0 {
        summary_parts.push(format!(
            "{} declined",
            format_count(state.declined_transfers)
        ));
    }
    let sep = format!(" {} ", g.sep);
    lines.push(compose_split_line(
        vec![theme.primary_span("History")],
        vec![theme.secondary_span(summary_parts.join(&sep))],
        width,
        theme,
    ));
    if area.height >= 3 {
        lines.push(theme.hairline_rule(width));
    }

    let remaining = usize::from(area.height).saturating_sub(lines.len());
    for entry in state.history.iter().rev().take(remaining) {
        let (icon, style) = match entry.outcome {
            HistoryOutcome::Completed => (g.ok, theme.success()),
            HistoryOutcome::Declined => (g.warn, theme.warning()),
            HistoryOutcome::Cancelled => (g.idle, theme.secondary()),
            HistoryOutcome::Failed => (g.err, theme.error()),
        };
        let peer = entry
            .remote
            .map(|addr| addr.ip().to_string())
            .unwrap_or_else(|| "-".to_owned());
        let bytes_label = match entry.outcome {
            HistoryOutcome::Completed | HistoryOutcome::Declined => format_bytes(entry.total_bytes),
            HistoryOutcome::Failed | HistoryOutcome::Cancelled => {
                format_bytes(entry.bytes_committed)
            }
        };
        let mut text = format!(
            "{icon} {} {} {peer} {} {}f {bytes_label}",
            entry.outcome.label(),
            g.sep,
            g.sep,
            format_count(entry.files_committed as usize),
        );
        if let Some(note) = &entry.note {
            text.push_str(&format!(" {} {}", g.sep, sanitize_plain(note)));
        }
        lines.push(Line::from(
            theme.span(truncate_cells(&text, width, g.ellipsis), style),
        ));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), area);
}

fn render_logs_drawer(frame: &mut Frame<'_>, area: Rect, theme: &Theme, logs: Option<&LogBuffer>) {
    let block = theme.padded_block(" Logs ");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }
    let width = usize::from(inner.width);
    let max_rows = usize::from(inner.height);
    let Some(buffer) = logs else {
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span("Log buffer unavailable")))
                .style(theme.base()),
            inner,
        );
        return;
    };
    let entries = buffer.tail_snapshot(max_rows);
    if entries.is_empty() {
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span("No log entries"))).style(theme.base()),
            inner,
        );
        return;
    }
    let lines: Vec<Line<'static>> = entries
        .iter()
        .map(|entry| {
            let level = match entry.level {
                tracing::Level::ERROR => "ERR",
                tracing::Level::WARN => "WRN",
                tracing::Level::INFO => "INF",
                tracing::Level::DEBUG => "DBG",
                tracing::Level::TRACE => "TRC",
            };
            let style = match entry.level {
                tracing::Level::ERROR => theme.error(),
                tracing::Level::WARN => theme.warning(),
                _ => theme.secondary(),
            };
            let raw = format!("{level} {}", sanitize_plain(&entry.message));
            Line::from(theme.span(truncate_cells(&raw, width, theme.glyphs().ellipsis), style))
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
}

fn render_toast_bar(frame: &mut Frame<'_>, area: Rect, message: &str, theme: &Theme) {
    let safe = sanitize_plain(message);
    let clipped = truncate_cells(&safe, usize::from(area.width), theme.glyphs().ellipsis);
    let style = if safe.contains("cancelled")
        || safe.contains("Declined")
        || safe.contains("Review next")
        || safe.contains("too small")
        || safe.contains("Resize")
    {
        theme.warning()
    } else {
        theme.receive()
    };
    frame.render_widget(
        Paragraph::new(Line::from(theme.span(clipped, style))).style(theme.base()),
        area,
    );
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &ReceiveAppState, theme: &Theme) {
    let width = usize::from(area.width);
    let line = if state.focused_filter_active() {
        theme.keycaps(&[("Enter/Esc", "Done"), ("Bksp", "Delete")], width)
    } else if let ApprovalFocus::Barrier {
        remaining_queue, ..
    } = &state.approval_focus
    {
        if *remaining_queue > 0 {
            theme.keycaps(
                &[
                    ("Enter", "Review next"),
                    ("q", "Quit"),
                    ("f", "Fingerprint"),
                    ("?", "Help"),
                ],
                width,
            )
        } else {
            theme.keycaps(
                &[
                    ("Enter/Esc", "Dismiss"),
                    ("q", "Quit"),
                    ("f", "Fingerprint"),
                    ("?", "Help"),
                ],
                width,
            )
        }
    } else if let Some(inspector) = state.focused_review_inspector() {
        let total = format_count(inspector.total_files());
        let accept_label = format!("Accept all {total}");
        let compact_accept = format!("All {total}");
        let full_accept_fits = 2 + accept_label.width() + 3 + 9 <= width;
        if full_accept_fits {
            theme.keycaps(
                &[
                    ("a", accept_label.as_str()),
                    ("n", "Decline"),
                    ("/", "Filter"),
                    ("s", "Sort"),
                    ("p", "Path"),
                    ("q", "Quit"),
                ],
                width,
            )
        } else {
            theme.keycaps(&[("a", compact_accept.as_str()), ("n", "No")], width)
        }
    } else {
        let multi_nic = state
            .session
            .as_ref()
            .is_some_and(|s| s.local_addresses.len() > 1);
        let mut items: Vec<(&str, &str)> = Vec::with_capacity(7);
        if width < 48 {
            items.push(("c", "Copy"));
            items.push(("f", "FP"));
            if multi_nic {
                items.push(("i", "IP"));
            }
            items.push(("?", "Help"));
            items.push(("q", "Quit"));
        } else if multi_nic && width < 86 {
            items.push(("c", "Copy"));
            items.push(("f", "Fingerprint"));
            items.push(("i", "Switch IP"));
            items.push(("d", "Details"));
            items.push(("l", "Logs"));
            items.push(("?", "Help"));
            items.push(("q", "Quit"));
        } else {
            items.push(("c", "Copy command"));
            items.push(("f", "Fingerprint"));
            if multi_nic {
                items.push(("i", "Switch IP"));
            }
            items.push(("d", "Details"));
            items.push(("l", "Logs"));
            items.push(("?", "Help"));
            items.push(("q", "Quit"));
        }
        theme.keycaps(&items, width)
    };

    frame.render_widget(Paragraph::new(line).style(theme.base()), area);
}

fn render_fingerprint_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    theme: &Theme,
) {
    let modal = centered_rect(area, 52.min(area.width), 12.min(area.height));
    frame.render_widget(Clear, modal);
    let use_border = modal.height >= 10 && modal.width >= 22;
    let inner = if use_border {
        let block = theme.block(" Full Fingerprint ");
        let inner = block.inner(modal);
        frame.render_widget(block, modal);
        inner
    } else {
        modal
    };
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(session) = &state.session else {
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span("Fingerprint pending...")))
                .style(theme.base()),
            inner,
        );
        return;
    };

    let inner_w = usize::from(inner.width);
    let inner_h = usize::from(inner.height);
    let Some(fp_rows) = fingerprint_rows(&session.fingerprint, inner_w) else {
        frame.render_widget(
            Paragraph::new(Line::from(theme.span(
                "Resize terminal to view 64-hex fingerprint",
                theme.warning(),
            )))
            .wrap(Wrap { trim: true })
            .style(theme.base()),
            inner,
        );
        return;
    };

    if fp_rows.len() > inner_h {
        frame.render_widget(
            Paragraph::new(Line::from(theme.span(
                "Resize terminal to view 64-hex fingerprint",
                theme.warning(),
            )))
            .wrap(Wrap { trim: true })
            .style(theme.base()),
            inner,
        );
        return;
    }

    let spare = inner_h.saturating_sub(fp_rows.len());
    let include_identity = spare >= 1;
    let include_close = spare >= 2;
    let include_compare = spare >= 3;
    let include_sigil = spare >= 5;

    let mut lines: Vec<Line<'static>> = Vec::with_capacity(inner_h);
    if include_sigil {
        let crest_style = theme.sigil_style(&session.fingerprint);
        for row in sigil_rows(&session.fingerprint, theme.unicode()) {
            lines.push(Line::from(Span::styled(row, crest_style)));
        }
        lines.push(Line::from(""));
    }
    if include_identity {
        let id_line = format!(
            "{} ({})",
            callsign(&session.fingerprint),
            short_id(&session.fingerprint)
        );
        lines.push(Line::from(theme.primary_span(truncate_cells(
            &id_line,
            inner_w,
            theme.glyphs().ellipsis,
        ))));
    }
    // Always include every 64-hex group line unclipped in primary contrast without wrapping.
    for row in fp_rows {
        lines.push(Line::from(Span::styled(row, theme.primary())));
    }
    if include_compare {
        lines.push(Line::from(theme.secondary_span(truncate_cells(
            "Compare full 64-hex fingerprint out of band.",
            inner_w,
            theme.glyphs().ellipsis,
        ))));
    }
    if include_close {
        lines.push(Line::from(theme.secondary_span(truncate_cells(
            "Esc / f Close",
            inner_w,
            theme.glyphs().ellipsis,
        ))));
    }

    let content_h = (lines.len() as u16).min(inner.height);
    let top_pad = inner.height.saturating_sub(content_h) / 2;
    let target = Rect {
        x: inner.x,
        y: inner.y.saturating_add(top_pad),
        width: inner.width,
        height: content_h,
    };
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .style(theme.base()),
        target,
    );
}

struct ExpandedPathLayout {
    modal: Rect,
    use_border: bool,
    wrapped: Vec<String>,
    header_h: u16,
    footer_h: u16,
    path_h: usize,
    max_scroll: usize,
}

fn expanded_path_modal_layout(
    area: Rect,
    display: &str,
    had_suspicious: bool,
) -> ExpandedPathLayout {
    let use_border = area.width >= 26 && area.height >= 9;
    let modal_w = area.width.saturating_sub(4).clamp(20.min(area.width), 108);
    let inner_w = usize::from(modal_w)
        .saturating_sub(if use_border { 4 } else { 0 })
        .max(1);
    let wrapped = wrap_display_cells(display, inner_w);
    let extra_rows = 1 + usize::from(had_suspicious);
    let min_h = 6_usize.min(usize::from(area.height));
    let desired_h = wrapped
        .len()
        .saturating_add(extra_rows)
        .saturating_add(if use_border { 2 } else { 0 })
        .max(min_h)
        .min(usize::from(area.height)) as u16;
    let modal = centered_rect(area, modal_w, desired_h);
    let inner_h = modal.height.saturating_sub(if use_border { 2 } else { 0 });
    let header_h = u16::from(inner_h >= 3 && had_suspicious);
    let footer_h = u16::from(inner_h >= 2);
    let path_h = usize::from(inner_h.saturating_sub(header_h.saturating_add(footer_h))).max(1);
    let max_scroll = wrapped.len().saturating_sub(path_h);
    ExpandedPathLayout {
        modal,
        use_border,
        wrapped,
        header_h,
        footer_h,
        path_h,
        max_scroll,
    }
}

fn render_expanded_path_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &ReceiveAppState,
    theme: &Theme,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let Some(inspector) = state.focused_review_inspector() else {
        return;
    };
    let Some(inspected) = inspector.selected_display_path() else {
        return;
    };
    let manifest_idx = selected_manifest_index(inspector).unwrap_or(0);
    let size_label = inspector
        .selected_entry()
        .map(|entry| format_bytes(entry.size))
        .unwrap_or_default();

    let layout = expanded_path_modal_layout(area, &inspected.display, inspected.had_suspicious);
    let modal = layout.modal;
    frame.render_widget(Clear, modal);

    let inner = if layout.use_border {
        let title = format!(" File #{manifest_idx} Full Path ");
        let block = theme
            .padded_block(title)
            .border_style(if inspected.had_suspicious {
                theme.warning()
            } else {
                theme.hairline()
            });
        let inner = block.inner(modal);
        frame.render_widget(block, modal);
        inner
    } else {
        modal
    };
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let g = theme.glyphs();
    let width = usize::from(inner.width);
    let path_style = if inspected.had_suspicious {
        theme.warning()
    } else {
        theme.primary()
    };

    let mut constraints = Vec::with_capacity(3);
    if layout.header_h > 0 {
        constraints.push(Constraint::Length(layout.header_h));
    }
    constraints.push(Constraint::Length(layout.path_h as u16));
    if layout.footer_h > 0 {
        constraints.push(Constraint::Length(layout.footer_h));
    }
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    let mut idx = 0_usize;
    if layout.header_h > 0 {
        let warn = format!("{} Suspicious characters shown with exact markers", g.warn);
        frame.render_widget(
            Paragraph::new(Line::from(
                theme.span(truncate_cells(&warn, width, g.ellipsis), theme.warning()),
            ))
            .style(theme.base()),
            rows[idx],
        );
        idx += 1;
    }

    let scroll = inspector.expanded_path_scroll().min(layout.max_scroll);
    let end = scroll
        .saturating_add(layout.path_h)
        .min(layout.wrapped.len());
    let visible_lines: Vec<Line<'static>> = layout.wrapped[scroll..end]
        .iter()
        .map(|line| Line::from(Span::styled(line.clone(), path_style)))
        .collect();
    frame.render_widget(Paragraph::new(visible_lines).style(theme.base()), rows[idx]);

    if layout.footer_h > 0 {
        idx += 1;
        let close_label = "Esc Close";
        let right = vec![theme.secondary_span(close_label)];
        let left = if layout.wrapped.len() > layout.path_h {
            let first = scroll.saturating_add(1);
            let last = end;
            let total = layout.wrapped.len();
            let full = format!(
                "#{manifest_idx} {} {size_label} {} L {first}-{last}/{total}",
                g.sep, g.sep
            );
            let compact = format!("L {first}-{last}/{total}");
            if full
                .width()
                .saturating_add(1)
                .saturating_add(close_label.len())
                <= width
            {
                vec![theme.secondary_span(full)]
            } else {
                vec![theme.secondary_span(compact)]
            }
        } else {
            vec![theme.secondary_span(format!("#{manifest_idx} {} {size_label}", g.sep))]
        };
        frame.render_widget(
            Paragraph::new(compose_split_line(left, right, width, theme)).style(theme.base()),
            rows[idx],
        );
    }
}

fn render_help_modal(frame: &mut Frame<'_>, area: Rect, theme: &Theme) {
    let modal = centered_rect(area, 62.min(area.width), 17.min(area.height));
    frame.render_widget(Clear, modal);
    let block = if modal.width >= 28 {
        theme.padded_block(" Keybindings ")
    } else {
        theme.block(" Keybindings ")
    };
    let inner = block.inner(modal);
    frame.render_widget(block, modal);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let width = usize::from(inner.width);
    let scroll_key = if theme.unicode() {
        "j / k / ↑↓"
    } else {
        "j/k/Up/Down"
    };
    let pan_key = if theme.unicode() {
        "← / →"
    } else {
        "Left / Right"
    };
    let key_col_w = 14_usize;
    let bindings = [
        ("a", "Accept all files in focused transfer"),
        ("n / x / Esc", "Decline focused pending transfer"),
        ("Enter", "Advance paused review barrier"),
        ("/", "Filter manifest rows (keys captured)"),
        ("s", "Cycle sort (original / size / path)"),
        (scroll_key, "Scroll manifest entries"),
        (pan_key, "Scroll selected path horizontally"),
        ("p", "Expand full sanitized path"),
        ("d", "Toggle throughput sparkline details"),
        ("l", "Toggle sanitized log drawer"),
        ("f", "Show full 64-hex fingerprint"),
        ("i", "Cycle local IPv4 address"),
        ("c", "Copy direct-connect command (OSC 52)"),
        ("?", "Toggle this help modal"),
        ("q / Ctrl+C", "Graceful shutdown"),
    ];
    let lines: Vec<Line<'static>> = bindings
        .into_iter()
        .take(usize::from(inner.height))
        .map(|(key, desc)| {
            let key_text = format!("{key:<key_col_w$}");
            let desc_budget = width.saturating_sub(key_col_w);
            Line::from(vec![
                Span::styled(key_text, theme.receive_bold()),
                theme.secondary_span(truncate_cells(desc, desc_budget, theme.glyphs().ellipsis)),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
}

fn centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x.saturating_add(area.width.saturating_sub(w) / 2);
    let y = area.y.saturating_add(area.height.saturating_sub(h) / 2);
    Rect {
        x,
        y,
        width: w,
        height: h,
    }
}

struct ShutdownOnExit(watch::Sender<bool>);

impl Drop for ShutdownOnExit {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Runs the fullscreen `gitler receive` cockpit until shutdown completes or `events_rx` closes.
///
/// Automatically exits and restores the terminal when `events_rx` closes (for example, once a
/// `receive --once` session completes) without waiting for an extra dismissal key.
///
/// # Errors
///
/// Returns an error if entering fullscreen terminal mode, creating the Ratatui backend, reading
/// terminal input, drawing a frame, or restoring terminal state fails.
pub async fn run_receive_tui(
    mut events_rx: mpsc::UnboundedReceiver<TransferEvent>,
    mut broker_rx: mpsc::Receiver<BrokerEvent>,
    shutdown_tx: watch::Sender<bool>,
    policy: RuntimePolicy,
    logs: Option<Arc<LogBuffer>>,
) -> Result<ReceiveSessionSummary> {
    let shutdown_guard = ShutdownOnExit(shutdown_tx);
    let mut guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut term_events = EventStream::new();

    let theme = Theme::from_policy(&policy);
    let mut state = ReceiveAppState::new(Instant::now());
    let mut pending_inspector: Option<PendingInspector> = None;

    let mut active_tick = tokio::time::interval(ACTIVE_TICK);
    active_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut idle_tick = tokio::time::interval(IDLE_TICK);
    idle_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut broker_closed = false;
    let mut events_closed = false;
    let mut draining_deadline: Option<Instant> = None;
    let mut loop_error: Option<anyhow::Error> = None;

    loop {
        if state.dirty() {
            let mut drawn_viewport: Option<(u16, u16)> = None;
            if let Err(err) = terminal.draw(|frame| {
                let area = frame.area();
                drawn_viewport = Some((area.width, area.height));
                render_receive(frame, &state, &theme, logs.as_deref(), Instant::now());
            }) {
                loop_error = Some(err.into());
                let _ = shutdown_guard.0.send(true);
                break;
            }
            if let Some((w, h)) = drawn_viewport {
                state.set_viewport_size(w, h);
            }
            state.clear_dirty();
        }

        let active = state.has_active_work();
        tokio::select! {
            _ = active_tick.tick(), if active => {
                state.sample_metrics(Instant::now());
            }
            _ = idle_tick.tick(), if !active => {
                state.sample_metrics(Instant::now());
            }
            () = async {
                match draining_deadline {
                    Some(deadline) => tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await,
                    None => std::future::pending::<()>().await,
                }
            }, if draining_deadline.is_some() => {
                break;
            }
            maybe_event = events_rx.recv() => {
                match maybe_event {
                    Some(event) => {
                        let now = Instant::now();
                        state.apply_transfer_event(event, now);
                        for _ in 1..MAX_EVENT_BATCH {
                            match events_rx.try_recv() {
                                Ok(next) => state.apply_transfer_event(next, now),
                                Err(_) => break,
                            }
                        }
                    }
                    None => {
                        events_closed = true;
                        break;
                    }
                }
            }
            maybe_broker = broker_rx.recv(), if !broker_closed => {
                match maybe_broker {
                    Some(event) => {
                        state.apply_broker_event(event, Instant::now());
                        sync_pending_inspector(&mut pending_inspector, state.front_request_id());
                    }
                    None => {
                        broker_closed = true;
                    }
                }
            }
            inspected = async {
                match pending_inspector.as_mut() {
                    Some((_, rx)) => rx.await,
                    None => std::future::pending().await,
                }
            }, if pending_inspector.is_some() => {
                if let Some((req_id, _)) = pending_inspector.take() {
                    if let Ok((gen, indices)) = inspected {
                        state.apply_inspector_result(req_id, gen, indices);
                    }
                }
            }
            maybe_term = term_events.next() => {
                match maybe_term {
                    Some(Ok(Event::Key(key))) => {
                        let already_quitting = state.quit_requested();
                        let now = Instant::now();
                        let action = state.handle_key(key, policy.osc52_allowed, now);
                        match action {
                            ReceiveAction::Quit => {
                                if already_quitting {
                                    break;
                                }
                                let _ = shutdown_guard.0.send(true);
                                draining_deadline
                                    .get_or_insert_with(|| now + SHUTDOWN_DRAIN_TIMEOUT);
                            }
                            ReceiveAction::CopyOsc52(seq) => {
                                let mut stdout = io::stdout();
                                if let Err(err) = stdout
                                    .write_all(seq.as_bytes())
                                    .and_then(|()| stdout.flush())
                                {
                                    tracing::warn!(error = %err, "failed to emit OSC 52 clipboard sequence");
                                    state.set_toast("Failed to write clipboard sequence".to_owned(), now);
                                    state.mark_dirty();
                                }
                            }
                            ReceiveAction::SpawnInspectorWork(rx) => {
                                if let Some(req_id) = state.front_request_id() {
                                    pending_inspector = Some((req_id, rx));
                                }
                            }
                            ReceiveAction::Continue => {
                                sync_pending_inspector(&mut pending_inspector, state.front_request_id());
                            }
                        }
                    }
                    Some(Ok(Event::Paste(text))) => {
                        if let ReceiveAction::SpawnInspectorWork(rx) = state.handle_paste(&text) {
                            if let Some(req_id) = state.front_request_id() {
                                pending_inspector = Some((req_id, rx));
                            }
                        }
                    }
                    Some(Ok(Event::Resize(width, height))) => {
                        state.set_viewport_size(width, height);
                        state.mark_dirty();
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        loop_error = Some(err.into());
                        let _ = shutdown_guard.0.send(true);
                        break;
                    }
                    None => {
                        let _ = shutdown_guard.0.send(true);
                        break;
                    }
                }
            }
        }
    }

    drop(pending_inspector);
    drop(broker_rx);
    drop(term_events);
    drop(terminal);
    let restore_res = guard.restore();
    // Drain any remaining lifecycle events headlessly after restoring the terminal so early exits
    // (such as rapid `qq` or drain timeout) still capture final `TransferCancelled` summaries.
    if !events_closed {
        while let Some(event) = events_rx.recv().await {
            state.apply_transfer_event(event, Instant::now());
        }
    }
    if let Some(err) = loop_error {
        if let Err(restore_err) = restore_res {
            tracing::warn!(
                error = %restore_err,
                "failed to restore terminal state after receive TUI error"
            );
        }
        return Err(err);
    }
    if let Err(restore_err) = restore_res {
        tracing::warn!(error = %restore_err, "failed to restore terminal state");
        return Err(restore_err.into());
    }
    Ok(state.summary())
}

type PendingInspector = (u64, oneshot::Receiver<(u64, Option<Vec<u32>>)>);

fn sync_pending_inspector(pending: &mut Option<PendingInspector>, front_request_id: Option<u64>) {
    if let Some((req_id, _)) = pending.as_ref() {
        if front_request_id != Some(*req_id) {
            *pending = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        path::PathBuf,
        sync::Arc,
        time::{Duration, Instant},
    };

    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
    use ratatui::{backend::TestBackend, buffer::Cell, Terminal};
    use tokio::sync::oneshot;
    use tracing::Level;

    use crate::{
        protocol::ManifestEntry,
        transfer::{ApprovalRequest, TransferEvent, TransferMetrics},
        ui::{
            approval::{BrokerEvent, PendingApproval},
            identity::sigil_rows,
            policy::ColorMode,
            theme::Theme,
            tracing_sink::LogBuffer,
        },
    };

    use super::{
        render_receive, HistoryOutcome, ReceiveAction, ReceiveAppState, APPROVAL_ARM_DELAY,
        MAX_HISTORY_ENTRIES,
    };

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ready_event(accept_all: bool) -> TransferEvent {
        TransferEvent::ReceiverReady {
            name: "Studio-Box".to_owned(),
            output: PathBuf::from("/tmp/received"),
            bind: Ipv4Addr::new(192, 168, 1, 10),
            port: 4242,
            local_addresses: vec![Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(10, 0, 0, 5)],
            fingerprint: [0xAB; 32],
            once: false,
            max_size: 10 * 1024 * 1024 * 1024,
            max_total_size: 50 * 1024 * 1024 * 1024,
            accept_all,
        }
    }

    fn pending_event(
        request_id: u64,
        transfer_id: u64,
        paths: Vec<&str>,
    ) -> (BrokerEvent, oneshot::Receiver<bool>) {
        pending_event_from(request_id, transfer_id, [192, 168, 1, 44], paths)
    }

    fn pending_event_from(
        request_id: u64,
        transfer_id: u64,
        ip: [u8; 4],
        paths: Vec<&str>,
    ) -> (BrokerEvent, oneshot::Receiver<bool>) {
        let (tx, rx) = oneshot::channel();
        let files: Arc<[ManifestEntry]> = Arc::from(
            paths
                .into_iter()
                .enumerate()
                .map(|(i, p)| ManifestEntry {
                    path: p.to_owned(),
                    size: ((i + 1) * 1024) as u64,
                })
                .collect::<Vec<_>>(),
        );
        let total_bytes = files
            .iter()
            .fold(0_u64, |acc, f| acc.saturating_add(f.size));
        (
            BrokerEvent::Requested(PendingApproval {
                request_id,
                request: ApprovalRequest {
                    transfer_id,
                    remote: SocketAddr::from((ip, 5555)),
                    files,
                    total_bytes,
                },
                reply: tx,
            }),
            rx,
        )
    }

    fn render_buffer(
        state: &ReceiveAppState,
        theme: &Theme,
        logs: Option<&LogBuffer>,
        now: Instant,
        width: u16,
        height: u16,
    ) -> ratatui::buffer::Buffer {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap_or_else(|_| unreachable!());
        terminal
            .draw(|frame| render_receive(frame, state, theme, logs, now))
            .unwrap_or_else(|_| unreachable!());
        terminal.backend().buffer().clone()
    }

    fn buffer_text(buffer: &ratatui::buffer::Buffer) -> String {
        let width = usize::from(buffer.area().width);
        let mut out = String::new();
        for (idx, cell) in buffer.content().iter().enumerate() {
            out.push_str(cell.symbol());
            if width > 0 && (idx + 1) % width == 0 {
                out.push('\n');
            }
        }
        out
    }

    #[test]
    fn render_receive_should_fit_all_viewport_tiers_and_keep_accept_all_warning() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(true), now);
        let (req, _rx) = pending_event(1, 10, vec!["photos/2026/vacation/invoice.pdf"]);
        state.apply_broker_event(req, now);

        let theme = Theme::new(ColorMode::Ansi, true);
        for (w, h) in [(120, 40), (80, 24), (50, 14), (30, 10), (20, 8)] {
            let buf = render_buffer(&state, &theme, None, now, w, h);
            let text = buffer_text(&buf);
            assert!(
                text.contains("Automatic acceptance enabled") || text.contains("AUTO-ACCEPT"),
                "missing accept-all warning at {w}x{h}:\n{text}"
            );
            assert!(
                text.contains("192.168.1.44"),
                "missing sender IP at {w}x{h}:\n{text}"
            );
            if w >= 30 {
                assert!(
                    text.contains("per transfer"),
                    "missing 'per transfer' label at {w}x{h}:\n{text}"
                );
            }
        }
    }

    #[test]
    fn render_receive_should_gate_sigil_crest_to_comfortable_viewports() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);
        let theme = Theme::new(ColorMode::Ansi, true);
        let crest = sigil_rows(&[0xAB; 32], true);

        let wide = buffer_text(&render_buffer(&state, &theme, None, now, 120, 40));
        let medium = buffer_text(&render_buffer(&state, &theme, None, now, 80, 24));
        let narrow = buffer_text(&render_buffer(&state, &theme, None, now, 50, 14));
        let tiny = buffer_text(&render_buffer(&state, &theme, None, now, 30, 10));

        assert!(wide.contains(&crest[0]));
        assert!(medium.contains(&crest[0]));
        assert!(!narrow.contains(&crest[0]));
        assert!(!tiny.contains(&crest[0]));
    }

    #[test]
    fn idle_cockpit_should_omit_empty_transfer_and_history_boxes() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);
        let theme = Theme::new(ColorMode::Ansi, true);

        for (w, h) in [(80, 24), (120, 40)] {
            let text = buffer_text(&render_buffer(&state, &theme, None, now, w, h));
            assert!(
                !text.contains("No transfers yet"),
                "unexpected empty history at {w}x{h}:\n{text}"
            );
            assert!(
                !text.contains("Waiting for incoming sender"),
                "unexpected empty transfer box at {w}x{h}:\n{text}"
            );
            assert!(
                !text.contains("Active Transfers"),
                "unexpected Active Transfers box at {w}x{h}:\n{text}"
            );
            assert!(
                !text.contains("Receiver Identity"),
                "unexpected Receiver Identity box at {w}x{h}:\n{text}"
            );
            assert!(
                !text.contains("gitler send --addr"),
                "unexpected raw send command in idle hero at {w}x{h}:\n{text}"
            );
            assert!(
                text.contains("Studio-Box"),
                "missing device name at {w}x{h}"
            );
            assert!(
                text.contains("Listening"),
                "missing Listening status at {w}x{h}"
            );
            assert!(
                text.contains("You'll review each incoming transfer."),
                "missing idle review copy at {w}x{h}:\n{text}"
            );
        }
    }

    #[test]
    fn multi_transfer_view_should_render_all_three_concurrent_transfers_at_80x24() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);

        for (idx, ip) in [[192, 168, 1, 11], [192, 168, 1, 22], [192, 168, 1, 33]]
            .into_iter()
            .enumerate()
        {
            let tid = (idx + 1) as u64;
            state.apply_transfer_event(
                TransferEvent::Connected {
                    transfer_id: tid,
                    remote: SocketAddr::from((ip, 4444)),
                },
                now,
            );
            let metrics = Arc::new(TransferMetrics::new());
            metrics.add_bytes((idx as u64 + 1) * 512);
            state.apply_transfer_event(
                TransferEvent::Approved {
                    transfer_id: tid,
                    file_count: 1,
                    total_bytes: 4096,
                    outgoing: false,
                    metrics,
                    manifest: Arc::from(vec![]),
                },
                now,
            );
        }
        state.sample_metrics(now + Duration::from_millis(500));

        let theme = Theme::new(ColorMode::Ansi, true);
        let text = buffer_text(&render_buffer(
            &state,
            &theme,
            None,
            now + Duration::from_millis(500),
            80,
            24,
        ));
        assert!(text.contains("192.168.1.11"), "missing transfer 1:\n{text}");
        assert!(text.contains("192.168.1.22"), "missing transfer 2:\n{text}");
        assert!(text.contains("192.168.1.33"), "missing transfer 3:\n{text}");
    }

    #[test]
    fn plain_ascii_mode_should_emit_default_styles_and_only_ascii_symbols() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(true), now);
        let metrics = Arc::new(TransferMetrics::new());
        metrics.add_bytes(2048);
        state.apply_transfer_event(
            TransferEvent::Approved {
                transfer_id: 77,
                file_count: 1,
                total_bytes: 4096,
                outgoing: false,
                metrics,
                manifest: Arc::from(vec![]),
            },
            now,
        );
        state.sample_metrics(now + Duration::from_millis(600));
        state.handle_key(key(KeyCode::Char('d')), false, now);
        state.handle_key(key(KeyCode::Char('l')), false, now);

        let logs = LogBuffer::new();
        logs.push(Level::INFO, "listener ready");

        let theme = Theme::new(ColorMode::Plain, false);
        let default_style = Cell::default().style();
        for (w, h) in [(80, 24), (30, 10), (20, 8)] {
            let buf = render_buffer(&state, &theme, Some(&logs), now, w, h);
            for cell in buf.content() {
                assert_eq!(cell.style(), default_style, "styled cell at {w}x{h}");
                assert!(
                    cell.symbol().is_ascii(),
                    "non-ASCII symbol at {w}x{h}: {:?}",
                    cell.symbol()
                );
            }
        }

        // Fingerprint modal (with ASCII sigil) must also remain strictly ASCII and unstyled.
        state.handle_key(key(KeyCode::Char('f')), false, now);
        for (w, h) in [(80, 24), (30, 10), (20, 8)] {
            let modal_buf = render_buffer(&state, &theme, Some(&logs), now, w, h);
            for cell in modal_buf.content() {
                assert_eq!(cell.style(), default_style, "styled modal cell at {w}x{h}");
                assert!(
                    cell.symbol().is_ascii(),
                    "non-ASCII modal symbol at {w}x{h}: {:?}",
                    cell.symbol()
                );
            }
        }
    }

    #[test]
    fn queued_requests_should_build_inspector_lazily() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        let (ev1, _rx1) = pending_event(1, 101, vec!["one.txt"]);
        let (ev2, _rx2) = pending_event(2, 102, vec!["two.txt"]);
        let (ev3, _rx3) = pending_event(3, 103, vec!["three.txt"]);
        state.apply_broker_event(ev1, now);
        state.apply_broker_event(ev2, now);
        state.apply_broker_event(ev3, now);

        assert!(state.pending_approvals()[0].inspector.is_some());
        assert!(state.pending_approvals()[1].inspector.is_none());
        assert!(state.pending_approvals()[2].inspector.is_none());

        state.handle_key(key(KeyCode::Char('n')), false, now);
        assert_eq!(state.pending_approvals().len(), 2);
        assert!(state.is_approval_barrier());
        assert_eq!(state.front_request_id(), None);
        assert!(state.pending_approvals()[0].inspector.is_none());
        assert!(state.pending_approvals()[1].inspector.is_none());

        state.handle_key(key(KeyCode::Enter), false, now);
        assert!(!state.is_approval_barrier());
        assert!(state.pending_approvals()[0].inspector.is_some());
        assert!(state.pending_approvals()[1].inspector.is_none());
    }

    #[test]
    fn p0_disconnect_during_filter_should_enter_notice_and_block_next_accept() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        let (ev_a, _rx_a) = pending_event_from(1, 301, [192, 168, 1, 50], vec!["alpha.bin"]);
        let (ev_b, mut rx_b) = pending_event_from(2, 302, [192, 168, 1, 60], vec!["beta.bin"]);
        state.apply_broker_event(ev_a, now);
        state.apply_broker_event(ev_b, now);

        // Enter filter mode on request A.
        state.handle_key(key(KeyCode::Char('/')), false, now);
        // Request A disconnects while operator is typing into filter box.
        state.apply_broker_event(
            BrokerEvent::Cancelled {
                request_id: 1,
                transfer_id: 301,
            },
            now,
        );

        assert!(state.is_disconnected_notice());
        assert_eq!(state.front_request_id(), None);
        assert!(state.pending_approvals()[0].inspector.is_none());

        // Subsequent 'a', 'n', 'x', '/', and filter chars must NOT decide or filter B.
        for code in [
            KeyCode::Char('a'),
            KeyCode::Char('n'),
            KeyCode::Char('x'),
            KeyCode::Char('/'),
            KeyCode::Char('z'),
        ] {
            state.handle_key(key(code), false, now);
        }
        assert!(rx_b.try_recv().is_err());
        assert!(state.is_disconnected_notice());
        assert!(state.pending_approvals()[0].inspector.is_none());

        // Explicit Enter advances into review of B (building its inspector lazily).
        state.handle_key(key(KeyCode::Enter), false, now);
        assert!(!state.is_disconnected_notice());
        assert_eq!(state.front_request_id(), Some(2));
        assert!(state.pending_approvals()[0].inspector.is_some());

        // Immediate 'a' right after Enter is still blocked until arm delay passes.
        state.handle_key(key(KeyCode::Char('a')), false, now);
        assert!(rx_b.try_recv().is_err());
        assert_eq!(state.toast(), Some("Review next request before accepting"));

        // Once armed, 'a' accepts B cleanly.
        state.handle_key(key(KeyCode::Char('a')), false, now + APPROVAL_ARM_DELAY);
        assert_eq!(rx_b.try_recv(), Ok(true));
    }

    #[test]
    fn p0_consecutive_accept_keypresses_should_not_accept_two_requests() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        let (ev1, mut rx1) = pending_event(1, 101, vec!["one.txt"]);
        let (ev2, mut rx2) = pending_event(2, 102, vec!["two.txt", "three.txt"]);
        state.apply_broker_event(ev1, now);
        state.apply_broker_event(ev2, now);

        // Two consecutive Press('a') events (or a delayed 'a') must hit the NextQueued barrier.
        let armed_now = now + APPROVAL_ARM_DELAY;
        state.handle_key(key(KeyCode::Char('a')), false, armed_now);
        state.handle_key(key(KeyCode::Char('a')), false, armed_now);
        state.handle_key(
            key(KeyCode::Char('a')),
            false,
            armed_now + Duration::from_millis(500),
        );

        assert_eq!(rx1.try_recv(), Ok(true));
        assert!(rx2.try_recv().is_err());
        assert_eq!(state.pending_approvals().len(), 1);
        assert!(state.is_approval_barrier());
        assert!(!state.is_disconnected_notice());
        assert_eq!(state.front_request_id(), None);

        let theme = Theme::new(ColorMode::Ansi, true);
        let barrier_text = buffer_text(&render_buffer(&state, &theme, None, armed_now, 80, 24));
        assert!(barrier_text.contains("accepted"));
        assert!(barrier_text.contains("Enter"));

        // Explicit Enter advances into request 2 with a fresh arm delay.
        state.handle_key(key(KeyCode::Enter), false, armed_now);
        assert_eq!(state.front_request_id(), Some(2));
        state.handle_key(key(KeyCode::Char('a')), false, armed_now);
        assert!(rx2.try_recv().is_err());
        assert_eq!(state.toast(), Some("Review next request before accepting"));

        // Real selection change on a multi-file manifest arms acceptance immediately.
        state.handle_key(key(KeyCode::Down), false, armed_now);
        state.handle_key(key(KeyCode::Char('a')), false, armed_now);
        assert_eq!(rx2.try_recv(), Ok(true));
    }

    #[test]
    fn p0_noop_navigation_on_single_file_should_not_arm_accept() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        let (ev, mut rx) = pending_event(1, 105, vec!["solo.txt"]);
        state.apply_broker_event(ev, now);

        for code in [
            KeyCode::Char('j'),
            KeyCode::Down,
            KeyCode::Char('k'),
            KeyCode::Up,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::PageDown,
            KeyCode::PageUp,
            KeyCode::Home,
            KeyCode::End,
        ] {
            state.handle_key(key(code), false, now);
        }
        state.handle_key(key(KeyCode::Char('a')), false, now);
        assert!(rx.try_recv().is_err());
        assert_eq!(state.toast(), Some("Review next request before accepting"));

        state.handle_key(key(KeyCode::Char('a')), false, now + APPROVAL_ARM_DELAY);
        assert_eq!(rx.try_recv(), Ok(true));
    }

    #[test]
    fn p0_disconnect_during_filter_on_empty_queue_should_block_late_sender() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        let (ev_a, _rx_a) = pending_event_from(1, 410, [192, 168, 1, 50], vec!["alpha.bin"]);
        state.apply_broker_event(ev_a, now);
        state.handle_key(key(KeyCode::Char('/')), false, now);
        state.apply_broker_event(
            BrokerEvent::Cancelled {
                request_id: 1,
                transfer_id: 410,
            },
            now,
        );

        assert!(state.pending_approvals().is_empty());
        assert!(state.is_disconnected_notice());

        let (ev_b, mut rx_b) = pending_event_from(2, 411, [192, 168, 1, 60], vec!["beta.bin"]);
        state.apply_broker_event(ev_b, now + Duration::from_millis(10));
        assert!(state.is_disconnected_notice());
        assert_eq!(state.front_request_id(), None);

        // Delayed 'a' after 480ms must NOT accept B while barrier is active.
        let later = now + Duration::from_millis(480);
        state.handle_key(key(KeyCode::Char('a')), false, later);
        assert!(rx_b.try_recv().is_err());

        // Non-empty queue prevents Esc from dismissing the barrier.
        state.handle_key(key(KeyCode::Esc), false, later);
        assert!(state.is_disconnected_notice());

        // Explicit Enter advances to review of B with a fresh arm delay.
        state.handle_key(key(KeyCode::Enter), false, later);
        assert_eq!(state.front_request_id(), Some(2));
        state.handle_key(key(KeyCode::Char('a')), false, later);
        assert!(rx_b.try_recv().is_err());
        state.handle_key(key(KeyCode::Char('a')), false, later + APPROVAL_ARM_DELAY);
        assert_eq!(rx_b.try_recv(), Ok(true));
    }

    #[test]
    fn tiny_viewport_should_disable_accept_until_resized() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(true), now);
        let (ev, mut rx) = pending_event(1, 150, vec!["suspicious\u{206A}.bin"]);
        state.apply_broker_event(ev, now);
        let armed_now = now + APPROVAL_ARM_DELAY;

        state.set_viewport_size(29, 10);
        state.handle_key(key(KeyCode::Char('a')), false, armed_now);
        assert!(rx.try_recv().is_err());
        assert_eq!(state.toast(), Some("Resize >= 30x10 to review & accept"));

        state.set_viewport_size(30, 9);
        state.handle_key(key(KeyCode::Char('a')), false, armed_now);
        assert!(rx.try_recv().is_err());

        let theme = Theme::new(ColorMode::Ansi, true);
        let tiny_buf = buffer_text(&render_buffer(&state, &theme, None, armed_now, 20, 8));
        assert!(tiny_buf.contains("Resize >= 30x10"));
        let min_buf = buffer_text(&render_buffer(&state, &theme, None, armed_now, 30, 10));
        assert!(
            min_buf.contains("suspicious filename"),
            "missing warning row at 30x10 with accept_all:\n{min_buf}"
        );

        state.set_viewport_size(30, 10);
        state.handle_key(key(KeyCode::Char('a')), false, armed_now);
        assert_eq!(rx.try_recv(), Ok(true));
    }

    #[test]
    fn release_repeat_filter_paste_and_modal_should_never_decide_or_quit() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        let (ev, mut rx) = pending_event(1, 201, vec!["alpha.txt", "beta.txt"]);
        state.apply_broker_event(ev, now);

        // Release and Repeat must never accept, decline, or quit.
        let mut release_a = key(KeyCode::Char('a'));
        release_a.kind = KeyEventKind::Release;
        let mut repeat_a = key(KeyCode::Char('a'));
        repeat_a.kind = KeyEventKind::Repeat;
        let mut repeat_n = key(KeyCode::Char('n'));
        repeat_n.kind = KeyEventKind::Repeat;
        let mut repeat_q = key(KeyCode::Char('q'));
        repeat_q.kind = KeyEventKind::Repeat;

        assert!(matches!(
            state.handle_key(release_a, false, now),
            ReceiveAction::Continue
        ));
        assert!(matches!(
            state.handle_key(repeat_a, false, now),
            ReceiveAction::Continue
        ));
        assert!(matches!(
            state.handle_key(repeat_n, false, now),
            ReceiveAction::Continue
        ));
        assert!(matches!(
            state.handle_key(repeat_q, false, now),
            ReceiveAction::Continue
        ));
        assert!(rx.try_recv().is_err());
        assert!(!state.quit_requested());

        // Paste outside filter mode must be ignored completely.
        assert!(matches!(
            state.handle_paste("a\nq"),
            ReceiveAction::Continue
        ));
        assert!(rx.try_recv().is_err());
        assert!(!state.quit_requested());

        // Typing `a`, `n`, `x`, `q` while filtering must edit query only.
        state.handle_key(key(KeyCode::Char('/')), false, now);
        for ch in ['a', 'n', 'x', 'q'] {
            assert!(matches!(
                state.handle_key(key(KeyCode::Char(ch)), false, now),
                ReceiveAction::Continue
            ));
        }
        assert!(matches!(state.handle_paste("z\n"), ReceiveAction::Continue));
        assert!(rx.try_recv().is_err());
        assert!(!state.quit_requested());
        let front = state
            .pending_approvals()
            .front()
            .unwrap_or_else(|| unreachable!());
        let inspector = front.inspector.as_ref().unwrap_or_else(|| unreachable!());
        assert_eq!(inspector.filter_query(), "anxqz");

        // Exit filter and open help modal; `a`/`n` must be swallowed while modal covers screen.
        state.handle_key(key(KeyCode::Esc), false, now);
        state.handle_key(key(KeyCode::Char('?')), false, now);
        assert!(state.help_modal());
        state.handle_key(key(KeyCode::Char('a')), false, now);
        state.handle_key(key(KeyCode::Char('n')), false, now);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn sender_cancel_mid_review_should_show_toast_or_notice_without_promoting() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        let (ev_solo, _rx_solo) = pending_event(1, 300, vec!["solo.bin"]);
        state.apply_broker_event(ev_solo, now);
        state.apply_broker_event(
            BrokerEvent::Cancelled {
                request_id: 1,
                transfer_id: 300,
            },
            now,
        );
        assert!(state.pending_approvals().is_empty());
        assert!(state.is_disconnected_notice());
        let theme = Theme::new(ColorMode::Ansi, true);
        let empty_notice = buffer_text(&render_buffer(&state, &theme, None, now, 80, 24));
        assert!(empty_notice.contains("disconnected"));
        assert!(empty_notice.contains("Esc"));
        state.handle_key(key(KeyCode::Esc), false, now);
        assert!(!state.is_disconnected_notice());

        let (ev1, _rx1) = pending_event(10, 301, vec!["first.bin"]);
        let (ev2, mut rx2) = pending_event(11, 302, vec!["second.bin"]);
        state.apply_broker_event(ev1, now);
        state.apply_broker_event(ev2, now);

        state.apply_broker_event(
            BrokerEvent::Cancelled {
                request_id: 10,
                transfer_id: 301,
            },
            now,
        );

        assert_eq!(state.pending_approvals().len(), 1);
        assert!(state.is_disconnected_notice());
        assert_eq!(state.front_request_id(), None);
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn fingerprint_modal_should_show_all_64_hex_chars_without_clipping() {
        let now = Instant::now();
        let fp: [u8; 32] = std::array::from_fn(|i| i as u8);
        let expected_hex = hex::encode(fp);

        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(
            TransferEvent::ReceiverReady {
                name: "Studio-Box".to_owned(),
                output: PathBuf::from("/tmp/received"),
                bind: Ipv4Addr::new(192, 168, 1, 10),
                port: 4242,
                local_addresses: vec![Ipv4Addr::new(192, 168, 1, 10)],
                fingerprint: fp,
                once: false,
                max_size: 10 * 1024 * 1024 * 1024,
                max_total_size: 50 * 1024 * 1024 * 1024,
                accept_all: false,
            },
            now,
        );
        state.handle_key(key(KeyCode::Char('f')), false, now);
        let theme = Theme::new(ColorMode::Ansi, true);

        for (w, h) in [(20, 8), (30, 10), (80, 24), (120, 40)] {
            let text = buffer_text(&render_buffer(&state, &theme, None, now, w, h));
            let extracted_hex: String = text
                .lines()
                .filter_map(|line| {
                    let trimmed = line.trim().trim_matches('│').trim();
                    let groups: Vec<&str> = trimmed.split(' ').collect();
                    if groups.len() >= 2
                        && groups
                            .iter()
                            .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_hexdigit()))
                    {
                        Some(groups.concat())
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(
                extracted_hex, expected_hex,
                "fingerprint clipped at {w}x{h}:\n{text}"
            );
        }
    }

    #[test]
    fn filtered_approval_footer_should_name_total_manifest_scope() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);
        let mut paths = vec!["invoice-2026.pdf".to_owned()];
        for idx in 1..12 {
            paths.push(format!("notes/note-{idx}.txt"));
        }
        let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let (req, _rx) = pending_event(1, 401, path_refs);
        state.apply_broker_event(req, now);

        state.handle_key(key(KeyCode::Char('/')), false, now);
        for ch in "invoice".chars() {
            state.handle_key(key(KeyCode::Char(ch)), false, now);
        }
        state.handle_key(key(KeyCode::Enter), false, now);

        let theme = Theme::new(ColorMode::Ansi, true);
        let text = buffer_text(&render_buffer(&state, &theme, None, now, 80, 24));
        assert!(
            text.contains("Showing 1 of 12"),
            "missing filtered scope:\n{text}"
        );
        assert!(
            text.contains("Accept all 12"),
            "missing total scope in footer:\n{text}"
        );
    }

    #[test]
    fn expanded_path_modal_and_horizontal_scroll_should_expose_full_spoofed_path() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);
        let long_path = format!("{}invoice\u{202E}fdp.exe", "nested/directory/".repeat(5));
        let (req, _rx) = pending_event(1, 402, vec![long_path.as_str()]);
        state.apply_broker_event(req, now);

        state.handle_key(key(KeyCode::Right), false, now);
        let scrolled = state
            .pending_approvals()
            .front()
            .and_then(|s| s.inspector.as_ref())
            .map(|i| i.path_scroll())
            .unwrap_or(0);
        assert!(scrolled > 0);
        state.handle_key(key(KeyCode::Left), false, now);

        state.handle_key(key(KeyCode::Char('p')), false, now);
        let theme = Theme::new(ColorMode::Ansi, true);
        let text = buffer_text(&render_buffer(&state, &theme, None, now, 80, 24));
        assert!(text.contains("[U+202E]"), "missing exact marker:\n{text}");
        assert!(text.contains("fdp.exe"), "missing trailing ext:\n{text}");

        state.handle_key(key(KeyCode::Esc), false, now);
        assert!(state.front_request_id().is_some());
    }

    #[test]
    fn expanded_path_modal_should_scroll_full_4096_byte_path_and_show_position() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);
        state.set_viewport_size(80, 24);
        let prefix = "dir/".repeat(1_020);
        let long_path = format!("{prefix}payload_end.exe");
        assert!(long_path.len() >= 4_090);
        let (req, mut rx) = pending_event(1, 403, vec![long_path.as_str()]);
        state.apply_broker_event(req, now);

        state.handle_key(key(KeyCode::Char('p')), false, now);
        let theme = Theme::new(ColorMode::Ansi, true);
        let top_text = buffer_text(&render_buffer(&state, &theme, None, now, 80, 24));
        assert!(
            top_text.contains("L 1-"),
            "missing top scroll indicator:\n{top_text}"
        );
        assert!(!top_text.contains("payload_end.exe"));

        state.handle_key(key(KeyCode::PageDown), false, now);
        let mid_scroll = state
            .pending_approvals()
            .front()
            .and_then(|s| s.inspector.as_ref())
            .map(|i| i.expanded_path_scroll())
            .unwrap_or(0);
        assert_eq!(mid_scroll, 10);

        state.handle_key(key(KeyCode::End), false, now);
        let end_scroll = state
            .pending_approvals()
            .front()
            .and_then(|s| s.inspector.as_ref())
            .map(|i| i.expanded_path_scroll())
            .unwrap_or(0);
        let end_text = buffer_text(&render_buffer(&state, &theme, None, now, 80, 24));
        assert!(
            end_text.contains("payload_end.exe"),
            "trailing extension unreachable:\n{end_text}"
        );

        state.handle_key(key(KeyCode::Up), false, now);
        let stepped_scroll = state
            .pending_approvals()
            .front()
            .and_then(|s| s.inspector.as_ref())
            .map(|i| i.expanded_path_scroll())
            .unwrap_or(0);
        assert_eq!(stepped_scroll, end_scroll.saturating_sub(1));

        state.handle_key(key(KeyCode::Home), false, now);
        assert_eq!(
            state
                .pending_approvals()
                .front()
                .and_then(|s| s.inspector.as_ref())
                .map(|i| i.expanded_path_scroll()),
            Some(0)
        );
        state.handle_key(key(KeyCode::Esc), false, now);
        assert!(rx.try_recv().is_err());
        assert!(state.front_request_id().is_some());
    }

    #[test]
    fn summary_should_report_incomplete_transfers_and_ascii_help_labels() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        assert_eq!(state.summary().incomplete_transfers, 0);

        let (req, _rx) = pending_event(1, 700, vec!["await.bin"]);
        state.apply_broker_event(req, now);
        // Transfer 700 sits in both active_transfers and pending_approvals; count once.
        assert_eq!(state.summary().incomplete_transfers, 1);

        let metrics = Arc::new(TransferMetrics::new());
        state.apply_transfer_event(
            TransferEvent::Approved {
                transfer_id: 701,
                file_count: 1,
                total_bytes: 100,
                outgoing: false,
                metrics,
                manifest: Arc::from(vec![]),
            },
            now,
        );
        assert_eq!(state.summary().incomplete_transfers, 2);

        state.apply_transfer_event(
            TransferEvent::TransferCancelled {
                transfer_id: 700,
                outgoing: false,
                files_committed: 0,
            },
            now,
        );
        state.apply_transfer_event(
            TransferEvent::TransferCompleted {
                transfer_id: 701,
                outgoing: false,
                files: 1,
                total_bytes: 100,
                elapsed: Duration::from_millis(50),
            },
            now,
        );
        assert_eq!(state.summary().incomplete_transfers, 0);

        // Verify ASCII help modal labels match updated Polish #3 copy.
        state.handle_key(key(KeyCode::Char('?')), false, now);
        let ascii_theme = Theme::new(ColorMode::Plain, false);
        let help_text = buffer_text(&render_buffer(&state, &ascii_theme, None, now, 80, 24));
        assert!(help_text.contains("j/k/Up/Down"));
        assert!(help_text.contains("Left / Right"));
    }

    #[test]
    fn concurrent_transfers_should_isolate_ignore_stale_and_report_committed_bytes() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);

        for tid in 1..=3_u64 {
            let metrics = Arc::new(TransferMetrics::new());
            metrics.add_bytes(tid * 100);
            metrics.add_bytes_committed(tid * 60);
            state.apply_transfer_event(
                TransferEvent::Approved {
                    transfer_id: tid,
                    file_count: tid as usize,
                    total_bytes: tid * 1000,
                    outgoing: false,
                    metrics,
                    manifest: Arc::from(vec![]),
                },
                now,
            );
        }
        state.sample_metrics(now + Duration::from_millis(400));
        assert_eq!(state.active_transfers().len(), 3);
        assert_eq!(state.active_transfers()[0].bytes_snapshot, 100);
        assert_eq!(state.active_transfers()[0].bytes_committed, 60);
        assert_eq!(state.active_transfers()[1].bytes_snapshot, 200);
        assert_eq!(state.active_transfers()[2].bytes_snapshot, 300);

        state.apply_transfer_event(
            TransferEvent::TransferFailed {
                transfer_id: 1,
                outgoing: false,
                files_committed: 0,
                reason: "reset by peer".to_owned(),
            },
            now + Duration::from_millis(500),
        );
        assert_eq!(state.history().back().map(|h| h.bytes_committed), Some(60));
        assert_eq!(state.summary().total_bytes_committed, 60);

        state.apply_transfer_event(
            TransferEvent::TransferCompleted {
                transfer_id: 2,
                outgoing: false,
                files: 2,
                total_bytes: 2000,
                elapsed: Duration::from_secs(1),
            },
            now + Duration::from_secs(1),
        );
        // Stale event after completion must be ignored.
        state.apply_transfer_event(
            TransferEvent::Connected {
                transfer_id: 2,
                remote: SocketAddr::from(([10, 0, 0, 9], 9000)),
            },
            now + Duration::from_secs(2),
        );
        state.apply_transfer_event(
            TransferEvent::TransferFailed {
                transfer_id: 2,
                outgoing: false,
                files_committed: 0,
                reason: "late error".to_owned(),
            },
            now + Duration::from_secs(2),
        );
        assert_eq!(state.active_transfers().len(), 1);
        assert_eq!(state.summary().completed_transfers, 1);
        assert_eq!(state.summary().failed_transfers, 1);
        assert_eq!(state.summary().total_bytes_committed, 2060);

        // Push 80 total completions and verify history caps strictly at 64.
        for tid in 10..89_u64 {
            state.apply_transfer_event(
                TransferEvent::TransferCompleted {
                    transfer_id: tid,
                    outgoing: false,
                    files: 1,
                    total_bytes: 100,
                    elapsed: Duration::from_millis(50),
                },
                now + Duration::from_secs(3),
            );
        }
        assert_eq!(state.history().len(), MAX_HISTORY_ENTRIES);
        assert_eq!(state.summary().completed_transfers, 80);
        assert_eq!(
            state.history().back().map(|h| h.outcome),
            Some(HistoryOutcome::Completed)
        );
    }

    #[test]
    fn adversarial_strings_should_not_leak_escape_or_bidi_bytes_into_buffer() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(
            TransferEvent::ReceiverReady {
                name: "Host\x1b[31mEvil\x1b]0;title\x07".to_owned(),
                output: PathBuf::from("/tmp/out\x1b[2J"),
                bind: Ipv4Addr::new(192, 168, 1, 10),
                port: 4242,
                local_addresses: vec![Ipv4Addr::new(192, 168, 1, 10)],
                fingerprint: [0x11; 32],
                once: false,
                max_size: 1024,
                max_total_size: 2048,
                accept_all: false,
            },
            now,
        );
        let (req, _rx) = pending_event(
            1,
            500,
            vec![
                "invoice\u{202E}fdp.exe",
                "ansi\x1b[31mname.txt",
                "日本語テスト.txt",
                "👨‍👩‍👧‍👦photo.png",
            ],
        );
        state.apply_broker_event(req, now);
        state.apply_transfer_event(
            TransferEvent::TransferFailed {
                transfer_id: 501,
                outgoing: false,
                files_committed: 0,
                reason: "bad \x1b[31mpeer\x1b]0;pwn\x07".to_owned(),
            },
            now,
        );

        let logs = LogBuffer::new();
        logs.push(Level::WARN, "warn \x1b[33mcolor\x1b]0;x\x07");
        state.handle_key(key(KeyCode::Char('l')), false, now);

        let theme = Theme::new(ColorMode::Ansi, true);
        let rendered = buffer_text(&render_buffer(&state, &theme, Some(&logs), now, 120, 40));

        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(rendered.contains("[U+202E]"));
        assert!(rendered.contains("[ESC]"));
    }

    #[test]
    fn copy_action_and_ip_cycle_should_respect_osc52_policy() {
        let now = Instant::now();
        let mut state = ReceiveAppState::new(now);
        state.apply_transfer_event(ready_event(false), now);

        assert!(matches!(
            state.handle_key(key(KeyCode::Char('c')), false, now),
            ReceiveAction::Continue
        ));
        assert_eq!(
            state.toast(),
            Some("Clipboard copy disabled in this terminal")
        );

        state.handle_key(key(KeyCode::Char('i')), false, now);
        assert_eq!(state.session().map(|s| s.selected_ip_idx), Some(1));

        match state.handle_key(key(KeyCode::Char('c')), true, now) {
            ReceiveAction::CopyOsc52(seq) => {
                assert!(seq.starts_with("\x1b]52;c;"));
                assert!(seq.ends_with('\x07'));
            }
            other => panic!("expected CopyOsc52, got {other:?}"),
        }
    }
}
