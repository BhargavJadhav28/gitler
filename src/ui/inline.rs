//! Delayed single-line inline transfer progress rendering and permanent completion receipts.
//!
//! Progress output is strictly single-line (`\r\x1b[2K` plus cell-truncated text no wider than
//! `width.saturating_sub(1)`), never queries DSR (`\x1b[6n]`), and never rewinds multiple lines.
//! Streaming progress and transient status waits stay suppressed until [`PROGRESS_DELAY`] elapses
//! so fast LAN transfers print only their permanent receipt.

use std::{
    collections::HashMap,
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{sync::mpsc, time::MissedTickBehavior};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::transfer::{TransferEvent, TransferId, TransferMetrics};

use super::{
    identity::{callsign, short_id, TrustCopy},
    policy::{OutputContract, Presentation, RuntimePolicy},
    sanitize::sanitize_plain,
    telemetry::{format_bytes, format_duration, format_elapsed, format_rate, ThroughputTracker},
    theme::{AnsiRole, Theme},
};

/// Delay before showing streaming progress so fast LAN transfers emit no transient bar.
pub const PROGRESS_DELAY: Duration = Duration::from_millis(200);

/// Refresh interval (~15 Hz) for inline progress redraws while streaming.
pub const INLINE_TICK: Duration = Duration::from_millis(66);

/// Wraps `text` in an ANSI SGR sequence when `color` is [`ColorMode::Ansi`].
///
/// Callers must pass only trusted static SGR parameter codes (such as `"32"` or `"1;36"`) and
/// must sanitize any untrusted `text` via [`sanitize_plain`] before calling this helper.
#[cfg(test)]
pub fn paint_ansi(text: &str, code: &str, color: super::policy::ColorMode) -> String {
    if color == super::policy::ColorMode::Plain || code.is_empty() {
        return text.to_owned();
    }
    format!("\x1b[{code}m{text}\x1b[0m")
}

/// Terminal outcome recorded in permanent inline transfer receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptOutcome {
    /// Every file in the manifest completed and was acknowledged or committed.
    Completed,
    /// Transfer was declined by the receiver's approval policy.
    Declined {
        /// Human-readable decline reason (sanitized before display).
        reason: String,
    },
    /// Transfer was cancelled locally or due to peer disconnect before completion.
    Cancelled,
    /// Transfer failed before every file completed.
    Failed {
        /// Human-readable failure reason (sanitized before display).
        reason: String,
    },
}

/// Summary metadata for a completed outgoing transfer receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendReceipt<'a> {
    /// Receiver display name (sanitized before display).
    pub peer_name: &'a str,
    /// Expected or authenticated SHA-256 certificate fingerprint of the receiver.
    pub peer_fingerprint: [u8; 32],
    /// Honest trust provenance label for the connection.
    pub trust: TrustCopy,
    /// Number of files acknowledged by the receiver.
    pub files: usize,
    /// Combined payload bytes sent.
    pub total_bytes: u64,
    /// Wall-clock duration of the transfer phase.
    pub elapsed: Duration,
}

/// Summary metadata for an incoming transfer receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveOutcomeReceipt<'a> {
    /// Destination directory where committed files were saved.
    pub output: &'a Path,
    /// Number of files already committed to disk (never rolled back on cancel/failure).
    pub files_committed: u64,
    /// Payload bytes already committed to disk (never rolled back on cancel/failure).
    pub bytes_committed: u64,
    /// Total number of files declared in the manifest (`0` when unavailable).
    pub total_files: usize,
    /// Combined payload bytes transferred or declared.
    pub total_bytes: u64,
    /// Wall-clock duration of the transfer phase.
    pub elapsed: Duration,
    /// Terminal outcome of the transfer.
    pub outcome: ReceiptOutcome,
}

/// Delayed single-line inline progress writer restricted to column `0..width.saturating_sub(1)`.
///
/// Writes strictly one transient line using `\r\x1b[2K`, never emits multi-line cursor rewinds,
/// and never sends terminal query sequences such as DSR (`\x1b[6n]`).
#[derive(Debug)]
pub struct SingleLineProgress<W: Write> {
    writer: W,
    theme: Theme,
    start_at: Instant,
    shown: bool,
}

impl<W: Write> SingleLineProgress<W> {
    /// Creates a new single-line progress writer anchored at `start_at`.
    pub fn new(writer: W, theme: Theme, start_at: Instant) -> Self {
        Self {
            writer,
            theme,
            start_at,
            shown: false,
        }
    }

    /// Returns `true` if a transient line is currently visible on the terminal.
    #[cfg(test)]
    pub const fn is_shown(&self) -> bool {
        self.shown
    }

    /// Resets the delay timer anchor without clearing an already-visible status line.
    pub fn reset_start(&mut self, start_at: Instant) {
        self.start_at = start_at;
    }

    /// Returns a shared reference to the underlying writer.
    #[cfg(test)]
    pub const fn writer(&self) -> &W {
        &self.writer
    }

    /// Renders a streaming progress line once [`PROGRESS_DELAY`] has elapsed since `start_at`.
    ///
    /// If a status line is already visible, it is replaced immediately so stale wait text never
    /// lingers on screen during streaming. Returns `Ok(true)` when a line was written.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while writing or flushing the output stream.
    #[cfg(test)]
    pub fn render_transfer(&mut self, line: &str, now: Instant, width: usize) -> io::Result<bool> {
        if !self.shown && now.saturating_duration_since(self.start_at) < PROGRESS_DELAY {
            return Ok(false);
        }
        self.write_line(line, width)?;
        Ok(true)
    }

    /// Renders styled streaming progress segments once [`PROGRESS_DELAY`] has elapsed.
    ///
    /// Each segment's text is sanitized via [`sanitize_plain`] and truncated strictly by visible
    /// display cells to `width.saturating_sub(1)` before applying trusted [`Theme::paint`] ANSI
    /// codes, guaranteeing zero untrusted escape injection.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while writing or flushing the output stream.
    pub fn render_styled_transfer(
        &mut self,
        segments: &[(&str, Option<AnsiRole>)],
        now: Instant,
        width: usize,
    ) -> io::Result<bool> {
        if !self.shown && now.saturating_duration_since(self.start_at) < PROGRESS_DELAY {
            return Ok(false);
        }
        self.write_styled_segments(segments, width)?;
        Ok(true)
    }

    /// Immediately renders a blocking status line.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while writing or flushing the output stream.
    #[cfg(test)]
    pub fn render_status(&mut self, line: &str, width: usize) -> io::Result<()> {
        self.write_line(line, width)
    }

    /// Immediately renders styled status segments after sanitizing and truncating by cell width.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while writing or flushing the output stream.
    pub fn render_styled_status(
        &mut self,
        segments: &[(&str, Option<AnsiRole>)],
        width: usize,
    ) -> io::Result<()> {
        self.write_styled_segments(segments, width)
    }

    /// Erases the transient inline line if one is currently visible.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while writing or flushing the output stream.
    pub fn clear(&mut self) -> io::Result<()> {
        if !self.shown {
            return Ok(());
        }
        self.writer.write_all(b"\r\x1b[2K")?;
        self.writer.flush()?;
        self.shown = false;
        Ok(())
    }

    #[cfg(test)]
    fn write_line(&mut self, line: &str, width: usize) -> io::Result<()> {
        let max_cols = width.saturating_sub(1);
        if max_cols == 0 {
            if self.shown {
                return self.clear();
            }
            return Ok(());
        }
        let clean = sanitize_plain(line);
        let fitted =
            super::sanitize::truncate_cells(&clean, max_cols, self.theme.glyphs().ellipsis);
        write!(self.writer, "\r\x1b[2K{fitted}")?;
        self.writer.flush()?;
        self.shown = true;
        Ok(())
    }

    fn write_styled_segments(
        &mut self,
        segments: &[(&str, Option<AnsiRole>)],
        width: usize,
    ) -> io::Result<()> {
        let max_cols = width.saturating_sub(1);
        if max_cols == 0 {
            if self.shown {
                return self.clear();
            }
            return Ok(());
        }

        let sanitized: Vec<(String, Option<AnsiRole>)> = segments
            .iter()
            .map(|(text, role)| (sanitize_plain(text), *role))
            .collect();
        let total_width: usize = sanitized.iter().map(|(text, _)| text.width()).sum();
        let ellipsis = self.theme.glyphs().ellipsis;
        let mut rendered = String::new();

        if total_width <= max_cols {
            for (text, role) in &sanitized {
                if text.is_empty() {
                    continue;
                }
                match role {
                    Some(r) => rendered.push_str(&self.theme.paint(text, *r)),
                    None => rendered.push_str(text),
                }
            }
        } else {
            let ellipsis_width = ellipsis.width();
            if ellipsis_width >= max_cols {
                let (prefix, _) = take_prefix_cells(ellipsis, max_cols);
                rendered.push_str(prefix);
            } else {
                let budget = max_cols - ellipsis_width;
                let mut used = 0_usize;
                for (text, role) in &sanitized {
                    if used >= budget {
                        break;
                    }
                    let remaining = budget - used;
                    let (slice, slice_w) = take_prefix_cells(text, remaining);
                    if !slice.is_empty() {
                        match role {
                            Some(r) => rendered.push_str(&self.theme.paint(slice, *r)),
                            None => rendered.push_str(slice),
                        }
                        used = used.saturating_add(slice_w);
                    }
                    if slice.len() < text.len() {
                        break;
                    }
                }
                rendered.push_str(&self.theme.paint(ellipsis, AnsiRole::Secondary));
            }
        }

        write!(self.writer, "\r\x1b[2K{rendered}")?;
        self.writer.flush()?;
        self.shown = true;
        Ok(())
    }
}

/// Formats a single-line transfer progress readout guaranteed to fit in `width - 1` cells.
///
/// Omits the progress bar on narrow terminals (`width < 50`), omits ETA whenever `eta` is `None`
/// or `finalizing` is `true`, and sanitizes/truncates with cell-accurate Unicode widths.
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "pure formatter signature kept explicit for direct unit testing"
)]
pub fn render_transfer_line(
    direction_up: bool,
    files_committed: u64,
    total_files: usize,
    bytes_done: u64,
    total_bytes: u64,
    rate_bps: f64,
    eta: Option<Duration>,
    finalizing: bool,
    width: usize,
    theme: &Theme,
) -> String {
    let max_cols = width.saturating_sub(1);
    if max_cols == 0 {
        return String::new();
    }
    let segments = render_transfer_segments(
        direction_up,
        files_committed,
        total_files,
        bytes_done,
        total_bytes,
        rate_bps,
        eta,
        finalizing,
        width,
        theme,
    );
    let joined: String = segments.into_iter().map(|(text, _)| text).collect();
    super::sanitize::truncate_cells(&sanitize_plain(&joined), max_cols, theme.glyphs().ellipsis)
}

#[expect(
    clippy::too_many_arguments,
    reason = "mirrors render_transfer_line parameters for direct segment rendering"
)]
fn render_transfer_segments(
    direction_up: bool,
    files_committed: u64,
    total_files: usize,
    bytes_done: u64,
    total_bytes: u64,
    rate_bps: f64,
    eta: Option<Duration>,
    finalizing: bool,
    width: usize,
    theme: &Theme,
) -> Vec<(String, Option<AnsiRole>)> {
    let max_cols = width.saturating_sub(1);
    if max_cols == 0 {
        return Vec::new();
    }

    let glyphs = theme.glyphs();
    let arrow = if direction_up { glyphs.up } else { glyphs.down };
    let accent = if direction_up {
        AnsiRole::Send
    } else {
        AnsiRole::Receive
    };
    let sep = glyphs.sep;
    let ratio = if total_bytes == 0 {
        if finalizing {
            1.0
        } else {
            0.0
        }
    } else {
        (bytes_done as f64 / total_bytes as f64).clamp(0.0, 1.0)
    };
    let pct = (ratio * 100.0).round() as u32;
    let done_str = format_bytes(bytes_done);
    let total_str = format_bytes(total_bytes);

    if finalizing {
        let text = if width < 50 {
            format!(" Finalizing{} {pct}%", glyphs.ellipsis)
        } else {
            format!(
                " Finalizing{} {files_committed}/{total_files} {sep} {done_str} / {total_str} ({pct}%)",
                glyphs.ellipsis
            )
        };
        return vec![(arrow.to_owned(), Some(accent)), (text, None)];
    }

    let verb = if direction_up { "Sending" } else { "Receiving" };
    let rate_str = format_rate(rate_bps);
    if width < 50 {
        return vec![
            (arrow.to_owned(), Some(accent)),
            (format!(" {pct}% {done_str} "), None),
            (rate_str, Some(AnsiRole::Secondary)),
        ];
    }

    let prefix = format!(" {verb} {files_committed}/{total_files} {sep} {done_str} / {total_str}");
    let suffix = match eta {
        Some(duration) => format!("{rate_str} {sep} ETA {}", format_duration(duration)),
        None => rate_str,
    };
    let base_width = arrow.width() + prefix.width() + suffix.width() + 4;
    let available_bar = max_cols.saturating_sub(base_width);
    if available_bar >= 6 {
        let bar_width = available_bar.min(20);
        let (filled, track) = progress_bar_parts(ratio, bar_width, theme);
        let mut segments = Vec::with_capacity(6);
        segments.push((arrow.to_owned(), Some(accent)));
        segments.push((format!("{prefix}  "), None));
        if !filled.is_empty() {
            segments.push((filled, Some(accent)));
        }
        if !track.is_empty() {
            segments.push((track, Some(AnsiRole::Hairline)));
        }
        segments.push((format!("  {suffix}"), Some(AnsiRole::Secondary)));
        segments
    } else {
        vec![
            (arrow.to_owned(), Some(accent)),
            (prefix, None),
            (format!(" {sep} {suffix}"), Some(AnsiRole::Secondary)),
        ]
    }
}

fn progress_bar_parts(ratio: f64, width: usize, theme: &Theme) -> (String, String) {
    if width == 0 {
        return (String::new(), String::new());
    }
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let max_eighths = width.saturating_mul(8);
    let filled_eighths = ((clamped * max_eighths as f64).round() as usize).min(max_eighths);
    let full = filled_eighths / 8;
    let rem = filled_eighths % 8;
    let blocks = theme.glyphs().bar_blocks;

    let mut filled = String::with_capacity(width * 4);
    for _ in 0..full {
        filled.push(blocks[8]);
    }
    let mut filled_cells = full;
    if full < width && rem > 0 {
        filled.push(blocks[rem]);
        filled_cells += 1;
    }
    let empty_cells = width.saturating_sub(filled_cells);
    let track_glyph = if theme.unicode() { "─" } else { "-" };
    (filled, track_glyph.repeat(empty_cells))
}

fn take_prefix_cells(input: &str, max_cols: usize) -> (&str, usize) {
    let mut used = 0_usize;
    let mut end = 0_usize;
    for (idx, grapheme) in input.grapheme_indices(true) {
        let width = grapheme.width();
        if used.saturating_add(width) > max_cols {
            return (&input[..idx], used);
        }
        used = used.saturating_add(width);
        end = idx + grapheme.len();
    }
    (&input[..end], used)
}

/// Formats a crisp two-line permanent receipt for a completed outgoing transfer.
pub fn format_send_receipt(receipt: &SendReceipt<'_>, theme: &Theme) -> Vec<String> {
    let glyphs = theme.glyphs();
    let sep = glyphs.sep;
    let arrow = if theme.unicode() { "→" } else { "->" };
    let safe_peer = sanitize_plain(receipt.peer_name);
    let peer_id = short_id(&receipt.peer_fingerprint);
    let peer_callsign = callsign(&receipt.peer_fingerprint);
    let avg_bps = average_rate(receipt.total_bytes, receipt.elapsed);

    let line1 = format!(
        "{} Sent {} file{} {sep} {} {arrow} {} [{} {sep} {}]",
        theme.paint(glyphs.ok, AnsiRole::Success),
        receipt.files,
        plural_suffix_usize(receipt.files),
        format_bytes(receipt.total_bytes),
        theme.paint(&safe_peer, AnsiRole::Primary),
        peer_id,
        peer_callsign,
    );
    let meta = format!(
        "  {} {sep} {} {sep} {}",
        format_elapsed(receipt.elapsed),
        format_rate(avg_bps),
        receipt.trust.label(theme.unicode()),
    );
    vec![line1, theme.paint(&meta, AnsiRole::Secondary)]
}

/// Formats a permanent receipt for an incoming transfer, separating committed files from outcome.
///
/// Declined transfers are never presented as success, and partial cancellations or failures
/// explicitly state committed counts/bytes and that saved files remain on disk.
pub fn format_receive_receipt(receipt: &ReceiveOutcomeReceipt<'_>, theme: &Theme) -> Vec<String> {
    let glyphs = theme.glyphs();
    let sep = glyphs.sep;
    let arrow = if theme.unicode() { "→" } else { "->" };
    let safe_output = sanitize_plain(&receipt.output.display().to_string());

    match &receipt.outcome {
        ReceiptOutcome::Completed => {
            let avg_bps = average_rate(receipt.total_bytes, receipt.elapsed);
            let line1 = format!(
                "{} Saved {} file{} {sep} {} {arrow} {safe_output}",
                theme.paint(glyphs.ok, AnsiRole::Success),
                receipt.files_committed,
                plural_suffix_u64(receipt.files_committed),
                format_bytes(receipt.total_bytes),
            );
            let meta = format!(
                "  {} {sep} {}",
                format_elapsed(receipt.elapsed),
                format_rate(avg_bps),
            );
            vec![line1, theme.paint(&meta, AnsiRole::Secondary)]
        }
        ReceiptOutcome::Declined { reason } => {
            let safe_reason = sanitize_plain(reason);
            let line1 = format!(
                "{} Transfer declined ({safe_reason})",
                theme.paint(glyphs.warn, AnsiRole::Warning),
            );
            let detail = committed_receive_detail(
                receipt.files_committed,
                receipt.total_files,
                receipt.bytes_committed,
                &safe_output,
            );
            vec![line1, theme.paint(&detail, AnsiRole::Secondary)]
        }
        ReceiptOutcome::Cancelled => {
            let line1 = format!(
                "{} Transfer cancelled",
                theme.paint(glyphs.warn, AnsiRole::Warning),
            );
            let detail = committed_receive_detail(
                receipt.files_committed,
                receipt.total_files,
                receipt.bytes_committed,
                &safe_output,
            );
            vec![line1, theme.paint(&detail, AnsiRole::Secondary)]
        }
        ReceiptOutcome::Failed { reason } => {
            let safe_reason = concise_reason(reason);
            let line1 = format!(
                "{} Transfer failed: {safe_reason}",
                theme.paint(glyphs.err, AnsiRole::Error),
            );
            let detail = committed_receive_detail(
                receipt.files_committed,
                receipt.total_files,
                receipt.bytes_committed,
                &safe_output,
            );
            vec![line1, theme.paint(&detail, AnsiRole::Secondary)]
        }
    }
}

/// Formats a permanent receipt for an outgoing transfer that ended declined, cancelled, or failed.
pub fn format_partial_send_receipt(
    peer_name: &str,
    files_acknowledged: u64,
    total_files: usize,
    outcome: &ReceiptOutcome,
    theme: &Theme,
) -> Vec<String> {
    let glyphs = theme.glyphs();
    let safe_peer = sanitize_plain(peer_name);

    match outcome {
        ReceiptOutcome::Completed => {
            let line1 = format!(
                "{} Sent {files_acknowledged}/{total_files} file{} to {}",
                theme.paint(glyphs.ok, AnsiRole::Success),
                plural_suffix_usize(total_files),
                theme.paint(&safe_peer, AnsiRole::Primary),
            );
            vec![line1]
        }
        ReceiptOutcome::Declined { reason } => {
            let safe_reason = sanitize_plain(reason);
            let line1 = format!(
                "{} Transfer declined by {safe_peer}: {safe_reason}",
                theme.paint(glyphs.warn, AnsiRole::Warning),
            );
            let detail = if files_acknowledged == 0 {
                "  No files acknowledged".to_owned()
            } else {
                format!(
                    "  {files_acknowledged}/{total_files} file{} acknowledged before decline",
                    plural_suffix_u64(files_acknowledged),
                )
            };
            vec![line1, theme.paint(&detail, AnsiRole::Secondary)]
        }
        ReceiptOutcome::Cancelled => {
            let line1 = format!(
                "{} Transfer to {safe_peer} cancelled",
                theme.paint(glyphs.warn, AnsiRole::Warning),
            );
            let detail = acknowledged_send_detail(files_acknowledged, total_files);
            vec![line1, theme.paint(&detail, AnsiRole::Secondary)]
        }
        ReceiptOutcome::Failed { reason } => {
            let safe_reason = concise_reason(reason);
            let line1 = format!(
                "{} Transfer to {safe_peer} failed: {safe_reason}",
                theme.paint(glyphs.err, AnsiRole::Error),
            );
            let detail = acknowledged_send_detail(files_acknowledged, total_files);
            vec![line1, theme.paint(&detail, AnsiRole::Secondary)]
        }
    }
}

/// Writes permanent receipt lines to `writer` and flushes.
///
/// # Errors
///
/// Returns any I/O error raised while writing or flushing `writer`.
pub fn write_receipt<W: Write>(writer: &mut W, lines: &[String]) -> io::Result<()> {
    for line in lines {
        writeln!(writer, "{line}")?;
    }
    writer.flush()
}

struct InlineTransferMeta {
    outgoing: bool,
    peer_name: String,
    peer_fingerprint: [u8; 32],
    total_files: usize,
    total_bytes: u64,
    metrics: Option<Arc<TransferMetrics>>,
    tracker: Option<ThroughputTracker>,
    finalizing: bool,
}

impl Default for InlineTransferMeta {
    fn default() -> Self {
        Self {
            outgoing: true,
            peer_name: String::from("receiver"),
            peer_fingerprint: [0u8; 32],
            total_files: 0,
            total_bytes: 0,
            metrics: None,
            tracker: None,
            finalizing: false,
        }
    }
}

/// Consumes transfer events and renders delayed single-line progress plus permanent receipts.
///
/// Works for both outgoing `send` transfers and incoming `receive --once --accept-all` transfers.
/// Queries live terminal width on inline redraw ticks so window resizes adapt cleanly. In
/// [`Presentation::Static`] mode, no `\r\x1b[2K` redraws are emitted. In
/// [`OutputContract::Quiet`] or [`OutputContract::Json`] modes, nothing is written to stdout.
pub async fn render_inline_transfer(
    receiver: mpsc::UnboundedReceiver<TransferEvent>,
    policy: RuntimePolicy,
    trust: TrustCopy,
    output_hint: Option<PathBuf>,
    width: usize,
) {
    let fallback_width = if width == 0 { 80 } else { width };
    let is_inline = policy.presentation == Presentation::Inline;
    let width_fn = move || {
        if is_inline {
            crossterm::terminal::size()
                .ok()
                .map(|(cols, _)| usize::from(cols))
                .filter(|&cols| cols > 0)
                .unwrap_or(fallback_width)
        } else {
            fallback_width
        }
    };
    render_inline_transfer_to(receiver, policy, trust, output_hint, width_fn, io::stdout()).await;
}

async fn render_inline_transfer_to<W: Write, F: Fn() -> usize>(
    mut receiver: mpsc::UnboundedReceiver<TransferEvent>,
    policy: RuntimePolicy,
    trust: TrustCopy,
    output_hint: Option<PathBuf>,
    current_width: F,
    out: W,
) {
    if policy.output != OutputContract::Human {
        while receiver.recv().await.is_some() {}
        return;
    }

    let theme = Theme::from_policy(&policy);
    let is_inline = policy.presentation == Presentation::Inline;
    let mut progress = SingleLineProgress::new(out, theme, Instant::now());

    let mut output_dir = output_hint.unwrap_or_else(|| PathBuf::from("."));
    let mut transfers: HashMap<TransferId, InlineTransferMeta> = HashMap::new();
    let mut active_transfer: Option<TransferId> = None;
    let mut pending_status: Option<Vec<(String, Option<AnsiRole>)>> = None;
    let mut terminal_handled = false;

    let mut ticker = tokio::time::interval(INLINE_TICK);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            maybe_event = receiver.recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                match event {
                    TransferEvent::ReceiverReady {
                        name,
                        output,
                        bind,
                        port,
                        local_addresses,
                        fingerprint,
                        max_size,
                        max_total_size,
                        accept_all,
                        ..
                    } => {
                        output_dir = output;
                        let _ = progress.clear();
                        let lines = format_receiver_ready_lines(
                            &name,
                            &output_dir,
                            bind,
                            port,
                            &local_addresses,
                            fingerprint,
                            max_size,
                            max_total_size,
                            accept_all,
                            &theme,
                        );
                        let _ = write_receipt(&mut progress.writer, &lines);
                    }
                    TransferEvent::Prepared {
                        transfer_id,
                        file_count,
                        total_bytes,
                        peer_name,
                        peer_fingerprint,
                        ..
                    } => {
                        let meta = transfers.entry(transfer_id).or_default();
                        meta.outgoing = true;
                        meta.total_files = file_count;
                        meta.total_bytes = total_bytes;
                        meta.peer_name = peer_name;
                        meta.peer_fingerprint = peer_fingerprint;
                        active_transfer = Some(transfer_id);
                        progress.reset_start(Instant::now());
                    }
                    TransferEvent::Connecting {
                        transfer_id,
                        address,
                    } => {
                        if is_inline {
                            active_transfer = Some(transfer_id);
                            let segs = vec![
                                (theme.glyphs().up.to_owned(), Some(AnsiRole::Send)),
                                (
                                    format!(" Connecting to {address}{}", theme.glyphs().ellipsis),
                                    Some(AnsiRole::Secondary),
                                ),
                            ];
                            let refs = as_segment_refs(&segs);
                            let _ = progress.render_styled_transfer(
                                &refs,
                                Instant::now(),
                                current_width(),
                            );
                            pending_status = Some(segs);
                        }
                    }
                    TransferEvent::Connected { transfer_id, .. }
                    | TransferEvent::Negotiating { transfer_id, .. } => {
                        transfers.entry(transfer_id).or_default();
                    }
                    TransferEvent::AwaitingApproval {
                        transfer_id,
                        file_count,
                        total_bytes,
                        outgoing,
                        ..
                    } => {
                        let meta = transfers.entry(transfer_id).or_default();
                        meta.outgoing = outgoing;
                        meta.total_files = file_count;
                        meta.total_bytes = total_bytes;
                        let safe_peer = sanitize_plain(&meta.peer_name);
                        let tag = callsign(&meta.peer_fingerprint);
                        let text = if outgoing {
                            format!(
                                "Waiting for {safe_peer} [{tag}] to accept{}",
                                theme.glyphs().ellipsis
                            )
                        } else {
                            format!("Waiting for approval{}", theme.glyphs().ellipsis)
                        };
                        if is_inline {
                            if active_transfer.is_none() || active_transfer == Some(transfer_id) {
                                active_transfer = Some(transfer_id);
                                let role = if outgoing {
                                    AnsiRole::Send
                                } else {
                                    AnsiRole::Receive
                                };
                                let segs = vec![
                                    (theme.glyphs().active.to_owned(), Some(role)),
                                    (format!(" {text}"), Some(AnsiRole::Secondary)),
                                ];
                                let refs = as_segment_refs(&segs);
                                let _ = progress.render_styled_transfer(
                                    &refs,
                                    Instant::now(),
                                    current_width(),
                                );
                                pending_status = Some(segs);
                            }
                        } else {
                            let _ = writeln!(progress.writer, "{text}");
                            let _ = progress.writer.flush();
                        }
                    }
                    TransferEvent::Approved {
                        transfer_id,
                        file_count,
                        total_bytes,
                        outgoing,
                        metrics,
                        ..
                    } => {
                        let now = Instant::now();
                        let meta = transfers.entry(transfer_id).or_default();
                        meta.outgoing = outgoing;
                        meta.total_files = file_count;
                        meta.total_bytes = total_bytes;
                        meta.metrics = Some(metrics);
                        meta.tracker = Some(ThroughputTracker::new(now));
                        meta.finalizing = false;
                        if active_transfer.is_none() || active_transfer == Some(transfer_id) {
                            active_transfer = Some(transfer_id);
                            pending_status = None;
                            if !progress.shown {
                                progress.reset_start(now);
                            }
                        }
                    }
                    TransferEvent::Finalizing {
                        transfer_id,
                        outgoing,
                    } => {
                        let width = current_width();
                        let meta = transfers.entry(transfer_id).or_default();
                        meta.outgoing = outgoing;
                        meta.finalizing = true;
                        if is_inline && active_transfer == Some(transfer_id) {
                            let (files_done, bytes_done) = meta.metrics.as_ref().map_or(
                                (meta.total_files as u64, meta.total_bytes),
                                |m| {
                                    let snap = m.snapshot();
                                    (snap.files_committed, snap.bytes_transferred)
                                },
                            );
                            let segs = render_transfer_segments(
                                outgoing,
                                files_done,
                                meta.total_files,
                                bytes_done,
                                meta.total_bytes,
                                0.0,
                                None,
                                true,
                                width,
                                &theme,
                            );
                            let refs = as_segment_refs(&segs);
                            let _ = progress.render_styled_transfer(&refs, Instant::now(), width);
                            pending_status = Some(segs);
                        }
                    }
                    TransferEvent::FileSaved { .. } => {}
                    TransferEvent::TransferCompleted {
                        transfer_id,
                        outgoing,
                        files,
                        total_bytes,
                        elapsed,
                    } => {
                        let meta = transfers.remove(&transfer_id).unwrap_or_default();
                        if active_transfer == Some(transfer_id) {
                            active_transfer = None;
                            pending_status = None;
                        }
                        terminal_handled = true;
                        let _ = progress.clear();
                        let lines = if outgoing {
                            format_send_receipt(
                                &SendReceipt {
                                    peer_name: &meta.peer_name,
                                    peer_fingerprint: meta.peer_fingerprint,
                                    trust,
                                    files,
                                    total_bytes,
                                    elapsed,
                                },
                                &theme,
                            )
                        } else {
                            format_receive_receipt(
                                &ReceiveOutcomeReceipt {
                                    output: &output_dir,
                                    files_committed: files as u64,
                                    bytes_committed: total_bytes,
                                    total_files: files,
                                    total_bytes,
                                    elapsed,
                                    outcome: ReceiptOutcome::Completed,
                                },
                                &theme,
                            )
                        };
                        let _ = write_receipt(&mut progress.writer, &lines);
                    }
                    TransferEvent::TransferDeclined {
                        transfer_id,
                        outgoing,
                        reason,
                    } => {
                        let meta = transfers.remove(&transfer_id).unwrap_or_default();
                        let (committed, bytes_committed) = meta
                            .metrics
                            .as_ref()
                            .map_or((0, 0), |m| {
                                let snap = m.snapshot();
                                (snap.files_committed, snap.bytes_committed)
                            });
                        if active_transfer == Some(transfer_id) {
                            active_transfer = None;
                            pending_status = None;
                        }
                        terminal_handled = true;
                        let _ = progress.clear();
                        let outcome = ReceiptOutcome::Declined { reason };
                        let lines = if outgoing {
                            format_partial_send_receipt(
                                &meta.peer_name,
                                committed,
                                meta.total_files,
                                &outcome,
                                &theme,
                            )
                        } else {
                            format_receive_receipt(
                                &ReceiveOutcomeReceipt {
                                    output: &output_dir,
                                    files_committed: committed,
                                    bytes_committed,
                                    total_files: meta.total_files,
                                    total_bytes: meta.total_bytes,
                                    elapsed: Duration::ZERO,
                                    outcome,
                                },
                                &theme,
                            )
                        };
                        let _ = write_receipt(&mut progress.writer, &lines);
                    }
                    TransferEvent::TransferCancelled {
                        transfer_id,
                        outgoing,
                        files_committed,
                    } => {
                        let meta = transfers.remove(&transfer_id).unwrap_or_default();
                        let bytes_committed = meta
                            .metrics
                            .as_ref()
                            .map_or(0, |m| m.snapshot().bytes_committed);
                        if active_transfer == Some(transfer_id) {
                            active_transfer = None;
                            pending_status = None;
                        }
                        terminal_handled = true;
                        let _ = progress.clear();
                        let lines = if outgoing {
                            format_partial_send_receipt(
                                &meta.peer_name,
                                files_committed,
                                meta.total_files,
                                &ReceiptOutcome::Cancelled,
                                &theme,
                            )
                        } else {
                            format_receive_receipt(
                                &ReceiveOutcomeReceipt {
                                    output: &output_dir,
                                    files_committed,
                                    bytes_committed,
                                    total_files: meta.total_files,
                                    total_bytes: meta.total_bytes,
                                    elapsed: Duration::ZERO,
                                    outcome: ReceiptOutcome::Cancelled,
                                },
                                &theme,
                            )
                        };
                        let _ = write_receipt(&mut progress.writer, &lines);
                    }
                    TransferEvent::TransferFailed {
                        transfer_id,
                        outgoing,
                        files_committed,
                        reason,
                    } => {
                        let meta = transfers.remove(&transfer_id).unwrap_or_default();
                        let bytes_committed = meta
                            .metrics
                            .as_ref()
                            .map_or(0, |m| m.snapshot().bytes_committed);
                        if active_transfer == Some(transfer_id) {
                            active_transfer = None;
                            pending_status = None;
                        }
                        terminal_handled = true;
                        let _ = progress.clear();
                        let outcome = ReceiptOutcome::Failed { reason };
                        let lines = if outgoing {
                            format_partial_send_receipt(
                                &meta.peer_name,
                                files_committed,
                                meta.total_files,
                                &outcome,
                                &theme,
                            )
                        } else {
                            format_receive_receipt(
                                &ReceiveOutcomeReceipt {
                                    output: &output_dir,
                                    files_committed,
                                    bytes_committed,
                                    total_files: meta.total_files,
                                    total_bytes: meta.total_bytes,
                                    elapsed: Duration::ZERO,
                                    outcome,
                                },
                                &theme,
                            )
                        };
                        let _ = write_receipt(&mut progress.writer, &lines);
                    }
                }
            }
            _ = ticker.tick(), if is_inline && (active_transfer.is_some() || pending_status.is_some()) => {
                let now = Instant::now();
                let width = current_width();
                let mut drew_metrics = false;
                if let Some(id) = active_transfer {
                    if let Some(meta) = transfers.get_mut(&id) {
                        if let (Some(metrics), Some(tp)) = (meta.metrics.as_ref(), meta.tracker.as_mut()) {
                            if !meta.finalizing {
                                let snap = metrics.snapshot();
                                tp.record_sample(snap.bytes_transferred, now);
                                let remaining = meta.total_bytes.saturating_sub(snap.bytes_transferred);
                                let eta = tp.eta(remaining, now);
                                let segs = render_transfer_segments(
                                    meta.outgoing,
                                    snap.files_committed,
                                    meta.total_files,
                                    snap.bytes_transferred,
                                    meta.total_bytes,
                                    tp.rate_bytes_per_sec(),
                                    eta,
                                    false,
                                    width,
                                    &theme,
                                );
                                let refs = as_segment_refs(&segs);
                                let _ = progress.render_styled_transfer(&refs, now, width);
                                drew_metrics = true;
                            }
                        }
                    }
                }
                if !drew_metrics {
                    if let Some(segs) = &pending_status {
                        let refs = as_segment_refs(segs);
                        let _ = progress.render_styled_transfer(&refs, now, width);
                    }
                }
            }
        }
    }

    if !terminal_handled {
        let _ = progress.clear();
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "formats ReceiverReady fields directly without an intermediate single-use struct"
)]
fn format_receiver_ready_lines(
    name: &str,
    output: &Path,
    bind: Ipv4Addr,
    port: u16,
    local_addresses: &[Ipv4Addr],
    fingerprint: [u8; 32],
    max_size: u64,
    max_total_size: u64,
    accept_all: bool,
    theme: &Theme,
) -> Vec<String> {
    let glyphs = theme.glyphs();
    let sep = glyphs.sep;
    let safe_name = sanitize_plain(name);
    let safe_output = sanitize_plain(&output.display().to_string());
    let tag = callsign(&fingerprint);
    let fp_hex = hex::encode(fingerprint);

    let addrs = if !local_addresses.is_empty() {
        local_addresses
            .iter()
            .map(|ip| format!("{ip}:{port}"))
            .collect::<Vec<_>>()
            .join(", ")
    } else if !bind.is_unspecified() {
        format!("{bind}:{port}")
    } else {
        format!("UDP {port}")
    };

    let approval = if accept_all {
        theme.paint(
            &format!("{} AUTO-ACCEPT {sep} trusted networks only", glyphs.warn),
            AnsiRole::Warning,
        )
    } else {
        "Approval required".to_owned()
    };

    vec![
        format!(
            "{} Listening as {} {sep} {}",
            theme.paint(glyphs.ok, AnsiRole::Success),
            theme.paint(&safe_name, AnsiRole::Primary),
            theme.paint(&tag, AnsiRole::Receive),
        ),
        format!("  {} {addrs}", theme.paint("Address:", AnsiRole::Secondary)),
        format!(
            "  {} {fp_hex}",
            theme.paint("Fingerprint:", AnsiRole::Secondary)
        ),
        format!(
            "  {} {safe_output}",
            theme.paint("Saving to:", AnsiRole::Secondary)
        ),
        format!(
            "  {} {} / file {sep} {} per transfer",
            theme.paint("Limits:", AnsiRole::Secondary),
            format_bytes(max_size),
            format_bytes(max_total_size),
        ),
        format!(
            "  {} {approval}",
            theme.paint("Approval:", AnsiRole::Secondary)
        ),
    ]
}

fn as_segment_refs(segments: &[(String, Option<AnsiRole>)]) -> Vec<(&str, Option<AnsiRole>)> {
    segments
        .iter()
        .map(|(text, role)| (text.as_str(), *role))
        .collect()
}

fn concise_reason(reason: &str) -> String {
    let clean = sanitize_plain(reason);
    match clean.split_once(": ") {
        Some((head, _)) => head.trim().to_owned(),
        None => clean,
    }
}

fn committed_receive_detail(
    files_committed: u64,
    total_files: usize,
    bytes_committed: u64,
    safe_output: &str,
) -> String {
    if files_committed == 0 {
        format!("  0 files saved to {safe_output}")
    } else {
        let size_note = if bytes_committed > 0 {
            format!(" ({})", format_bytes(bytes_committed))
        } else {
            String::new()
        };
        if total_files > 0 {
            format!(
                "  {files_committed}/{total_files} file{}{size_note} saved to {safe_output}. Saved files remain on disk.",
                plural_suffix_u64(files_committed),
            )
        } else {
            format!(
                "  {files_committed} file{}{size_note} saved to {safe_output}. Saved files remain on disk.",
                plural_suffix_u64(files_committed),
            )
        }
    }
}

fn acknowledged_send_detail(files_acknowledged: u64, total_files: usize) -> String {
    if files_acknowledged == 0 {
        "  No files acknowledged".to_owned()
    } else {
        format!(
            "  {files_acknowledged}/{total_files} file{} acknowledged by receiver.",
            plural_suffix_u64(files_acknowledged),
        )
    }
}

fn average_rate(total_bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 && secs.is_finite() {
        total_bytes as f64 / secs
    } else {
        0.0
    }
}

fn plural_suffix_usize(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

fn plural_suffix_u64(count: u64) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Write},
        path::Path,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use tokio::sync::mpsc;
    use unicode_width::UnicodeWidthStr;

    use crate::{
        transfer::{TransferEvent, TransferMetrics},
        ui::{
            identity::TrustCopy,
            policy::{
                ColorDepth, ColorMode, OutputContract, Presentation, RuntimePolicy, ThemePolarity,
            },
            theme::{AnsiRole, Theme},
        },
    };

    use super::{
        format_partial_send_receipt, format_receive_receipt, format_send_receipt, paint_ansi,
        render_inline_transfer_to, render_transfer_line, ReceiptOutcome, ReceiveOutcomeReceipt,
        SendReceipt, SingleLineProgress, PROGRESS_DELAY,
    };

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn text(&self) -> String {
            let bytes = self.0.lock().unwrap_or_else(|e| e.into_inner());
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn inline_policy(color: ColorMode, unicode: bool) -> RuntimePolicy {
        let color_depth = match color {
            ColorMode::Ansi => ColorDepth::Ansi16,
            ColorMode::Plain => ColorDepth::None,
        };
        RuntimePolicy {
            output: OutputContract::Human,
            presentation: Presentation::Inline,
            interaction: crate::ui::policy::Interaction::Unavailable,
            color,
            color_depth,
            polarity: ThemePolarity::Auto,
            prompt_on_stderr: false,
            unicode,
            osc52_allowed: false,
        }
    }

    #[test]
    fn paint_ansi_should_emit_plain_text_under_plain_mode() {
        assert_eq!(paint_ansi("hello", "32", ColorMode::Plain), "hello");
        assert_eq!(
            paint_ansi("hello", "32", ColorMode::Ansi),
            "\x1b[32mhello\x1b[0m"
        );
    }

    #[test]
    fn single_line_progress_should_suppress_updates_before_progress_delay() -> io::Result<()> {
        let start = Instant::now();
        let theme = Theme::new(ColorMode::Plain, true);
        let mut progress = SingleLineProgress::new(Vec::new(), theme, start);

        let before = start + Duration::from_millis(199);
        assert!(!progress.render_transfer("↑ Sending 1/2", before, 80)?);
        assert!(!progress.is_shown());
        assert!(progress.writer().is_empty());

        let at_delay = start + PROGRESS_DELAY;
        assert!(progress.render_transfer("↑ Sending 1/2", at_delay, 80)?);
        assert!(progress.is_shown());
        let out = String::from_utf8_lossy(progress.writer());
        assert!(out.starts_with("\r\x1b[2K"));
        assert!(!out.contains("\x1b[6n"));

        progress.clear()?;
        assert!(!progress.is_shown());
        Ok(())
    }

    #[test]
    fn single_line_progress_should_preserve_trusted_ansi_and_strip_untrusted_escapes(
    ) -> io::Result<()> {
        let start = Instant::now();
        let theme = Theme::new(ColorMode::Ansi, true);
        let mut progress = SingleLineProgress::new(Vec::new(), theme, start);

        let hostile = "host\x1b[31m\u{202E}name日本語";
        progress.render_styled_status(
            &[
                ("↓", Some(AnsiRole::Receive)),
                (" ", None),
                (hostile, Some(AnsiRole::Primary)),
            ],
            40,
        )?;
        let out = String::from_utf8_lossy(progress.writer());
        assert!(out.starts_with("\r\x1b[2K"));
        assert!(out.contains("\x1b[36m↓\x1b[0m"));
        assert!(!out.contains("\x1b[31m"));
        assert!(!out.contains('\u{202E}'));
        assert!(out.contains("hostname日本語"));

        // Truncation across styled segments preserves trusted SGR and respects cell budget.
        let mut narrow = SingleLineProgress::new(Vec::new(), theme, start);
        narrow.render_styled_status(
            &[
                ("↑", Some(AnsiRole::Send)),
                (" Sending 日本語テストファイル", None),
            ],
            14,
        )?;
        let raw = String::from_utf8_lossy(narrow.writer());
        assert!(raw.contains("\x1b[35m↑\x1b[0m"));
        assert!(raw.contains('日'));
        assert!(!raw.contains('本'));
        assert!(raw.contains('…'));
        Ok(())
    }

    #[test]
    fn single_line_progress_should_show_status_immediately_and_bound_width() -> io::Result<()> {
        let start = Instant::now();
        let theme = Theme::new(ColorMode::Plain, true);
        let mut progress = SingleLineProgress::new(Vec::new(), theme, start);

        let hostile = "Waiting for 日本語👨‍👩‍👧‍👦\x1b[31m\u{202E}host to accept…";
        progress.render_status(hostile, 24)?;
        assert!(progress.is_shown());

        let raw = String::from_utf8_lossy(progress.writer());
        let visible = raw.strip_prefix("\r\x1b[2K").unwrap_or(&raw);
        assert!(
            visible.width() <= 23,
            "visible width={} text={visible:?}",
            visible.width()
        );
        assert!(!visible.contains('\x1b'));
        assert!(!visible.contains('\u{202E}'));
        Ok(())
    }

    #[test]
    fn render_transfer_line_should_omit_eta_when_none_or_finalizing_and_adapt_narrow() {
        let theme = Theme::new(ColorMode::Ansi, true);
        let wide_with_eta = render_transfer_line(
            true,
            14,
            500,
            83 * 1024 * 1024,
            256 * 1024 * 1024,
            412.0 * 1024.0 * 1024.0,
            Some(Duration::from_secs(2)),
            false,
            90,
            &theme,
        );
        assert!(wide_with_eta.contains("ETA 2s"));
        assert!(wide_with_eta.contains('█') || wide_with_eta.contains('─'));
        assert!(wide_with_eta.width() <= 89);

        let no_eta = render_transfer_line(true, 1, 5, 1024, 2048, 1024.0, None, false, 80, &theme);
        assert!(!no_eta.contains("ETA"));

        let finalizing = render_transfer_line(
            false,
            10,
            10,
            256 * 1024 * 1024,
            256 * 1024 * 1024,
            0.0,
            Some(Duration::from_secs(9)),
            true,
            80,
            &theme,
        );
        assert!(finalizing.contains("Finalizing"));
        assert!(finalizing.contains("100%"));
        assert!(!finalizing.contains("ETA"));

        for width in [1usize, 5, 20, 40, 49, 50, 80] {
            let line = render_transfer_line(
                true,
                3,
                10,
                3072,
                10240,
                512.0,
                Some(Duration::from_secs(14)),
                false,
                width,
                &theme,
            );
            assert!(
                line.width() <= width.saturating_sub(1),
                "width={width} got {} ({line:?})",
                line.width()
            );
            if width < 50 {
                assert!(!line.contains('─') && !line.contains('█'));
            }
        }
    }

    #[test]
    fn receipts_should_honor_no_color_ascii_subsecond_elapsed_and_committed_bytes() {
        let ascii_plain = Theme::new(ColorMode::Plain, false);
        let fp = [0x42u8; 32];
        let send_lines = format_send_receipt(
            &SendReceipt {
                peer_name: "Desk\x1b[31m\u{202E}Mac",
                peer_fingerprint: fp,
                trust: TrustCopy::PinnedDirect,
                files: 3,
                total_bytes: 3 * 1024 * 1024,
                elapsed: Duration::from_millis(420),
            },
            &ascii_plain,
        );
        assert_eq!(send_lines.len(), 2);
        for line in &send_lines {
            assert!(line.is_ascii(), "expected pure ASCII line, got: {line:?}");
            assert!(!line.contains('\x1b'));
            assert!(!line.contains('\u{202E}'));
        }
        assert!(send_lines[0].contains("DeskMac"));
        assert!(send_lines[1].contains("420ms"));
        assert!(send_lines[1].contains("Encrypted | Pinned fingerprint"));
        assert!(!send_lines[1].to_ascii_lowercase().contains("verified"));

        let recv_failed = format_receive_receipt(
            &ReceiveOutcomeReceipt {
                output: Path::new("/tmp/drop"),
                files_committed: 7,
                bytes_committed: 2048,
                total_files: 10,
                total_bytes: 4096,
                elapsed: Duration::from_secs(1),
                outcome: ReceiptOutcome::Failed {
                    reason: "link\x1b[31m dropped: inner detail".to_owned(),
                },
            },
            &ascii_plain,
        );
        assert!(recv_failed[0].contains("failed: link dropped"));
        assert!(!recv_failed[0].contains("inner detail"));
        assert!(recv_failed[1].contains("7/10 files (2.0 KiB) saved to /tmp/drop"));
        assert!(recv_failed[1].contains("Saved files remain on disk."));

        let recv_declined = format_receive_receipt(
            &ReceiveOutcomeReceipt {
                output: Path::new("/tmp/drop"),
                files_committed: 0,
                bytes_committed: 0,
                total_files: 2,
                total_bytes: 512,
                elapsed: Duration::ZERO,
                outcome: ReceiptOutcome::Declined {
                    reason: "operator declined".to_owned(),
                },
            },
            &ascii_plain,
        );
        assert!(recv_declined[0].contains("declined"));
        assert!(!recv_declined[0].contains("Saved"));

        let partial_send = format_partial_send_receipt(
            "Peer\x1b[32mOne",
            4,
            12,
            &ReceiptOutcome::Cancelled,
            &ascii_plain,
        );
        assert!(partial_send[0].contains("PeerOne"));
        assert!(partial_send[0].contains("cancelled"));
        assert!(partial_send[1].contains("4/12 files acknowledged"));
    }

    #[tokio::test]
    async fn render_inline_transfer_should_suppress_all_transient_lines_on_fast_transfer() {
        let buf = SharedBuf::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let policy = inline_policy(ColorMode::Plain, true);
        let metrics = Arc::new(TransferMetrics::new());
        metrics.add_bytes(4096);
        metrics.inc_files_committed(1);

        let writer = buf.clone();
        let task = tokio::spawn(async move {
            render_inline_transfer_to(rx, policy, TrustCopy::DiscoveryMatched, None, || 80, writer)
                .await;
        });

        let _ = tx.send(TransferEvent::Prepared {
            transfer_id: 1,
            file_count: 1,
            total_bytes: 4096,
            peer_name: "Laptop".to_owned(),
            peer_id: "010203040506".to_owned(),
            peer_fingerprint: [1u8; 32],
            manifest: Arc::from([]),
        });
        let _ = tx.send(TransferEvent::Connecting {
            transfer_id: 1,
            address: "192.168.1.20:4242"
                .parse()
                .unwrap_or_else(|_| unreachable!()),
        });
        let _ = tx.send(TransferEvent::AwaitingApproval {
            transfer_id: 1,
            remote: "192.168.1.20:4242"
                .parse()
                .unwrap_or_else(|_| unreachable!()),
            file_count: 1,
            total_bytes: 4096,
            outgoing: true,
        });
        let _ = tx.send(TransferEvent::Approved {
            transfer_id: 1,
            file_count: 1,
            total_bytes: 4096,
            outgoing: true,
            metrics,
            manifest: Arc::from([]),
        });
        let _ = tx.send(TransferEvent::Finalizing {
            transfer_id: 1,
            outgoing: true,
        });
        let _ = tx.send(TransferEvent::TransferCompleted {
            transfer_id: 1,
            outgoing: true,
            files: 1,
            total_bytes: 4096,
            elapsed: Duration::from_millis(40),
        });
        drop(tx);
        let _ = task.await;

        let out = buf.text();
        assert!(!out.contains("\r\x1b[2K"), "unexpected inline bar: {out:?}");
        assert!(out.contains("Sent 1 file"));
        assert!(out.contains("40ms"));
    }

    #[tokio::test]
    async fn render_inline_transfer_should_isolate_concurrent_transfer_metadata() {
        let buf = SharedBuf::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let policy = RuntimePolicy {
            presentation: Presentation::Static,
            ..inline_policy(ColorMode::Plain, false)
        };
        let m1 = Arc::new(TransferMetrics::new());
        m1.add_bytes_committed(1024);
        m1.inc_files_committed(1);
        let m2 = Arc::new(TransferMetrics::new());
        m2.add_bytes_committed(2048);
        m2.inc_files_committed(2);

        let writer = buf.clone();
        let task = tokio::spawn(async move {
            render_inline_transfer_to(
                rx,
                policy,
                TrustCopy::DiscoveryMatched,
                Some(Path::new("/tmp/out").to_path_buf()),
                || 80,
                writer,
            )
            .await;
        });

        let _ = tx.send(TransferEvent::Approved {
            transfer_id: 10,
            file_count: 5,
            total_bytes: 5000,
            outgoing: false,
            metrics: m1,
            manifest: Arc::from([]),
        });
        let _ = tx.send(TransferEvent::Approved {
            transfer_id: 20,
            file_count: 9,
            total_bytes: 9000,
            outgoing: false,
            metrics: m2,
            manifest: Arc::from([]),
        });
        let _ = tx.send(TransferEvent::TransferCancelled {
            transfer_id: 10,
            outgoing: false,
            files_committed: 1,
        });
        let _ = tx.send(TransferEvent::TransferFailed {
            transfer_id: 20,
            outgoing: false,
            files_committed: 2,
            reason: "network reset: details".to_owned(),
        });
        drop(tx);
        let _ = task.await;

        let out = buf.text();
        assert!(out.contains("1/5 file (1.0 KiB) saved to /tmp/out"));
        assert!(out.contains("2/9 files (2.0 KiB) saved to /tmp/out"));
    }

    #[tokio::test]
    async fn render_inline_transfer_should_never_emit_cr_clear_in_static_mode() {
        let buf = SharedBuf::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let policy = RuntimePolicy {
            presentation: Presentation::Static,
            ..inline_policy(ColorMode::Plain, false)
        };

        let writer = buf.clone();
        let task = tokio::spawn(async move {
            render_inline_transfer_to(
                rx,
                policy,
                TrustCopy::DiscoveryMatched,
                Some(Path::new("/tmp/out").to_path_buf()),
                || 80,
                writer,
            )
            .await;
        });

        let _ = tx.send(TransferEvent::AwaitingApproval {
            transfer_id: 2,
            remote: "192.168.1.5:4242"
                .parse()
                .unwrap_or_else(|_| unreachable!()),
            file_count: 2,
            total_bytes: 1024,
            outgoing: false,
        });
        let _ = tx.send(TransferEvent::TransferCancelled {
            transfer_id: 2,
            outgoing: false,
            files_committed: 1,
        });
        drop(tx);
        let _ = task.await;

        let out = buf.text();
        assert!(!out.contains("\r\x1b[2K"));
        assert!(out.contains("Waiting for"));
        assert!(out.contains("1/2 file saved to /tmp/out. Saved files remain on disk."));
    }

    #[tokio::test]
    async fn render_inline_transfer_should_print_full_fingerprint_and_address_on_ready() {
        let buf = SharedBuf::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let policy = inline_policy(ColorMode::Plain, false);
        let writer = buf.clone();
        let task = tokio::spawn(async move {
            render_inline_transfer_to(rx, policy, TrustCopy::DiscoveryMatched, None, || 80, writer)
                .await;
        });

        let fp = [0xAB; 32];
        let _ = tx.send(TransferEvent::ReceiverReady {
            name: "Desk\x1b[31m\u{202E}Box".to_owned(),
            output: Path::new("/tmp/drop").to_path_buf(),
            bind: std::net::Ipv4Addr::LOCALHOST,
            port: 4242,
            local_addresses: vec![std::net::Ipv4Addr::new(192, 168, 1, 24)],
            fingerprint: fp,
            once: true,
            max_size: 1024,
            max_total_size: 2048,
            accept_all: true,
        });
        drop(tx);
        let _ = task.await;

        let out = buf.text();
        assert!(!out.contains("\r\x1b[2K"));
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\u{202E}'));
        assert!(out.contains("Listening as DeskBox"));
        assert!(out.contains("192.168.1.24:4242"));
        assert!(out.contains(&hex::encode(fp)));
        assert!(out.contains("AUTO-ACCEPT"));
        assert!(out.is_ascii());
    }
}
