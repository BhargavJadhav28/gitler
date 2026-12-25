//! Tier-0 machine-readable JSON/NDJSON formatters, line peer selection, and plain fallbacks.
//!
//! Guarantees that `--json` and `--quiet` never leak decorative text, ANSI escapes, or human peer
//! tables onto `stdout`, and flushes `stdout` immediately after every NDJSON event line.

#[cfg(any(not(feature = "tui"), test))]
use std::collections::HashMap;
use std::io::{self, BufRead, IsTerminal, Write};
#[cfg(any(not(feature = "tui"), test))]
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde::Serialize;
use tokio::sync::mpsc;

#[cfg(any(not(feature = "tui"), test))]
use crate::transfer::{TransferId, TransferMetrics};
use crate::{discovery::Peer, path::SendFile, transfer::TransferEvent};

use super::sanitize::sanitize_plain;
#[cfg(any(not(feature = "tui"), test))]
use super::{
    identity::{callsign, short_id},
    telemetry::{format_bytes, format_elapsed, format_rate},
};

#[derive(Serialize)]
struct PeerJson<'a> {
    id: &'a str,
    name: &'a str,
    address: String,
    fingerprint: String,
}

#[derive(Serialize)]
struct DryRunEntryJson<'a> {
    path: &'a str,
    size: u64,
}

#[derive(Serialize)]
struct DryRunJson<'a> {
    dry_run: bool,
    files: usize,
    total_bytes: u64,
    entries: Vec<DryRunEntryJson<'a>>,
}

#[derive(Serialize)]
struct ReceiverReadyJson {
    event: &'static str,
    name: String,
    id: String,
    fingerprint: String,
    output: String,
    port: u16,
    once: bool,
    max_size: u64,
    max_total_size: u64,
    accept_all: bool,
}

#[derive(Serialize)]
struct TransferCompletedJson {
    event: &'static str,
    role: &'static str,
    files: usize,
    total_bytes: u64,
    elapsed_ms: f64,
}

/// Structured diagnostics report emitted by `gitler doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    /// Package version string.
    pub version: &'static str,
    /// Protocol label (for example `"v3 (gitler/3)"`).
    pub protocol: String,
    /// Operating system identifier.
    pub os: &'static str,
    /// CPU architecture identifier.
    pub arch: &'static str,
    /// Local machine hostname.
    pub hostname: String,
    /// Granted UDP receive buffer size (`SO_RCVBUF`), if probe succeeded.
    pub udp_recv_buffer: Option<usize>,
    /// Granted UDP send buffer size (`SO_SNDBUF`), if probe succeeded.
    pub udp_send_buffer: Option<usize>,
    /// UDP probe error message, if probe failed.
    pub udp_error: Option<String>,
    /// Whether starting and stopping the local mDNS daemon succeeded.
    pub mdns_ok: bool,
    /// mDNS daemon probe error message, if probe failed.
    pub mdns_error: Option<String>,
    /// Route-based candidate local IPv4 addresses.
    pub local_ipv4: Vec<String>,
    /// Firewall checklist items.
    pub firewall_checklist: Vec<&'static str>,
}

/// Serializes discovered peers using the exact pretty JSON array schema on `stdout`.
///
/// # Errors
///
/// Returns an error if serialization or writing to `stdout` fails.
pub fn print_peers_json(peers: &[Peer]) -> Result<()> {
    let text = format_peers_json(peers)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{text}")?;
    stdout.flush()?;
    Ok(())
}

fn format_peers_json(peers: &[Peer]) -> Result<String> {
    let items: Vec<PeerJson<'_>> = peers
        .iter()
        .map(|peer| PeerJson {
            id: &peer.id,
            name: &peer.name,
            address: peer.address.to_string(),
            fingerprint: hex::encode(peer.fingerprint),
        })
        .collect();
    Ok(serde_json::to_string_pretty(&items)?)
}

/// Serializes a dry-run manifest summary using the exact pretty JSON schema on `stdout`.
///
/// # Errors
///
/// Returns an error if serialization or writing to `stdout` fails.
pub fn print_dry_run_json(files: &[SendFile]) -> Result<()> {
    let text = format_dry_run_json(files)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{text}")?;
    stdout.flush()?;
    Ok(())
}

fn format_dry_run_json(files: &[SendFile]) -> Result<String> {
    let total_bytes: u64 = files
        .iter()
        .fold(0_u64, |acc, file| acc.saturating_add(file.size));
    let report = DryRunJson {
        dry_run: true,
        files: files.len(),
        total_bytes,
        entries: files
            .iter()
            .map(|file| DryRunEntryJson {
                path: &file.relative_path,
                size: file.size,
            })
            .collect(),
    };
    Ok(serde_json::to_string_pretty(&report)?)
}

/// Serializes a [`DoctorReport`] using the exact pretty JSON schema on `stdout`.
///
/// # Errors
///
/// Returns an error if serialization or writing to `stdout` fails.
pub fn print_doctor_json(report: &DoctorReport) -> Result<()> {
    let text = format_doctor_json(report)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{text}")?;
    stdout.flush()?;
    Ok(())
}

fn format_doctor_json(report: &DoctorReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

/// Consumes transfer events and writes NDJSON lifecycle lines to `stdout`, flushing each line.
///
/// # Errors
///
/// Returns an error if JSON serialization, writing to `stdout`, or flushing fails.
pub async fn render_machine_events(
    receiver: mpsc::UnboundedReceiver<TransferEvent>,
) -> io::Result<()> {
    render_machine_events_to(receiver, io::stdout()).await
}

async fn render_machine_events_to<W: Write>(
    mut receiver: mpsc::UnboundedReceiver<TransferEvent>,
    mut out: W,
) -> io::Result<()> {
    while let Some(event) = receiver.recv().await {
        let json_line = match event {
            TransferEvent::ReceiverReady {
                name,
                output,
                port,
                fingerprint,
                once,
                max_size,
                max_total_size,
                accept_all,
                ..
            } => {
                let fp_hex = hex::encode(fingerprint);
                let id = fp_hex[..12].to_owned();
                let payload = ReceiverReadyJson {
                    event: "ready",
                    name,
                    id,
                    fingerprint: fp_hex,
                    output: output.display().to_string(),
                    port,
                    once,
                    max_size,
                    max_total_size,
                    accept_all,
                };
                Some(serde_json::to_string(&payload).map_err(io::Error::other)?)
            }
            TransferEvent::TransferCompleted {
                outgoing,
                files,
                total_bytes,
                elapsed,
                ..
            } => {
                let payload = TransferCompletedJson {
                    event: "completed",
                    role: if outgoing { "sender" } else { "receiver" },
                    files,
                    total_bytes,
                    elapsed_ms: elapsed.as_secs_f64() * 1_000.0,
                };
                Some(serde_json::to_string(&payload).map_err(io::Error::other)?)
            }
            _ => None,
        };

        if let Some(line) = json_line {
            writeln!(out, "{line}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// Writes the non-interactive approval warning strictly to `stderr`.
pub fn print_non_interactive_warning() {
    eprintln!(
        "warning: interactive approval needs a terminal; incoming transfers will be rejected.\n         Use --accept-all only on a trusted network."
    );
}

/// Selects a single receiver matching `query` by case-insensitive name substring or ID prefix.
///
/// # Errors
///
/// Returns an error if `peers` is empty, no peer matches `query`, or multiple peers match `query`.
pub fn select_peer_by_selector(peers: Vec<Peer>, query: &str) -> Result<Peer> {
    if peers.is_empty() {
        bail!("no receivers found; run `gitler receive` on another device");
    }
    let query_lower = query.to_lowercase();
    let safe_query = sanitize_plain(query);
    let mut matches = peers.into_iter().filter(|peer| {
        peer.name.to_lowercase().contains(&query_lower)
            || peer.id.to_lowercase().starts_with(&query_lower)
    });
    let first = matches
        .next()
        .with_context(|| format!("no receiver matches `{safe_query}`"))?;
    if matches.next().is_some() {
        bail!("receiver selector `{safe_query}` is ambiguous");
    }
    Ok(first)
}

/// Selects a receiver using `--to` matching, single-peer auto-selection, or a line prompt.
///
/// When `use_stderr` is `true` (used for `--json` and `--quiet`), prompts are written strictly to
/// `stderr` and human peer tables are never printed to `stdout`.
///
/// # Errors
///
/// Returns an error if no peers exist, selector matching fails/is ambiguous, prompting is
/// disallowed with multiple peers, or reading/parsing the user's choice fails.
pub async fn select_peer_line(
    peers: Vec<Peer>,
    query: Option<&str>,
    allow_prompt: bool,
    use_stderr: bool,
) -> Result<Peer> {
    if let Some(selector) = query {
        return select_peer_by_selector(peers, selector);
    }
    if peers.is_empty() {
        bail!("no receivers found; run `gitler receive` on another device");
    }
    if peers.len() == 1 {
        return peers
            .into_iter()
            .next()
            .context("receiver list unexpectedly became empty");
    }
    if !allow_prompt {
        if !use_stderr {
            print_peers_human_table(&peers);
        }
        bail!("several receivers found; select one with `--to NAME_OR_ID`");
    }

    tokio::task::spawn_blocking(move || {
        let stdin = io::stdin();
        let can_prompt = stdin.is_terminal() && (!use_stderr || io::stderr().is_terminal());
        let mut reader = stdin.lock();
        if use_stderr {
            let stderr = io::stderr();
            let mut writer = stderr.lock();
            select_peer_with_io(peers, None, can_prompt, true, &mut reader, &mut writer)
        } else {
            let stdout = io::stdout();
            let mut writer = stdout.lock();
            select_peer_with_io(peers, None, can_prompt, false, &mut reader, &mut writer)
        }
    })
    .await
    .context("peer selection task failed")?
}

/// Pure testable peer selection helper supporting selector matching and line-oriented prompts.
///
/// When `use_stderr` is `true`, non-interactive multi-peer failures never print a human peer
/// table to `stdout`.
///
/// # Errors
///
/// Returns an error if no receivers exist, `query` matches zero or multiple receivers, multiple
/// receivers exist without interactive permission, or the entered choice is invalid.
pub fn select_peer_with_io<R: BufRead, W: Write>(
    peers: Vec<Peer>,
    query: Option<&str>,
    is_terminal: bool,
    use_stderr: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<Peer> {
    if peers.is_empty() {
        bail!("no receivers found; run `gitler receive` on another device");
    }

    if let Some(selector) = query {
        return select_peer_by_selector(peers, selector);
    }

    if peers.len() == 1 {
        return peers
            .into_iter()
            .next()
            .context("receiver list unexpectedly became empty");
    }

    if !is_terminal {
        if !use_stderr {
            print_peers_human_table(&peers);
        }
        bail!("several receivers found; select one with `--to NAME_OR_ID`");
    }

    writeln!(writer, "\nChoose a receiver:\n")?;
    for (index, peer) in peers.iter().enumerate() {
        writeln!(
            writer,
            "  {}) {:<24} [{}]  {}",
            index + 1,
            sanitize_plain(&peer.name),
            sanitize_plain(&peer.id),
            peer.address
        )?;
    }
    write!(writer, "\nReceiver number: ")?;
    writer.flush()?;

    let mut input = String::new();
    reader.read_line(&mut input)?;
    let selected: usize = input.trim().parse().context("selection must be a number")?;
    if selected == 0 || selected > peers.len() {
        bail!("selection is outside available receiver range");
    }

    peers
        .into_iter()
        .nth(selected - 1)
        .context("selected receiver disappeared")
}

fn print_peers_human_table(peers: &[Peer]) {
    let mut stdout = io::stdout().lock();
    #[cfg(feature = "tui")]
    {
        let theme = super::theme::Theme::new(super::policy::ColorMode::Plain, true);
        let _ = writeln!(
            stdout,
            "{}",
            super::static_views::format_peers_table(peers, &theme)
        );
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = writeln!(stdout, "{}", format_peers_plain(peers));
    }
}

/// Plain non-TUI formatter for `gitler doctor`.
#[cfg(any(not(feature = "tui"), test))]
pub fn format_doctor_plain(report: &DoctorReport) -> String {
    let mut lines = vec![
        "gitler doctor".to_owned(),
        format!("  Version:     {}", sanitize_plain(report.version)),
        format!("  Protocol:    {}", sanitize_plain(&report.protocol)),
        format!(
            "  Platform:    {}/{}",
            sanitize_plain(report.os),
            sanitize_plain(report.arch)
        ),
        format!("  Hostname:    {}", sanitize_plain(&report.hostname)),
    ];
    match (report.udp_recv_buffer, report.udp_send_buffer) {
        (Some(recv), Some(send)) => {
            lines.push(format!(
                "  UDP buffers: SO_RCVBUF={}, SO_SNDBUF={}",
                format_bytes(recv as u64),
                format_bytes(send as u64)
            ));
        }
        _ => {
            lines.push(format!(
                "  UDP buffers: error ({})",
                sanitize_plain(report.udp_error.as_deref().unwrap_or("unknown error"))
            ));
        }
    }
    if report.mdns_ok {
        lines.push("  mDNS daemon: start/stop ok (does not test LAN peer discovery)".to_owned());
    } else {
        lines.push(format!(
            "  mDNS daemon: error ({})",
            sanitize_plain(report.mdns_error.as_deref().unwrap_or("unknown error"))
        ));
    }
    if report.local_ipv4.is_empty() {
        lines.push("  Route IPv4:  none detected".to_owned());
    } else {
        let ips = report
            .local_ipv4
            .iter()
            .map(|ip| sanitize_plain(ip))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("  Route IPv4:  {ips}"));
    }
    lines.push(String::new());
    lines.push("Firewall checklist:".to_owned());
    for item in &report.firewall_checklist {
        lines.push(format!("  - {}", sanitize_plain(item)));
    }
    lines.join("\n")
}

/// Plain non-TUI formatter for `gitler send --dry-run`.
#[cfg(any(not(feature = "tui"), test))]
pub fn format_dry_run_plain(files: &[SendFile]) -> String {
    let total_bytes: u64 = files
        .iter()
        .fold(0_u64, |acc, file| acc.saturating_add(file.size));
    let mut lines = vec![format!(
        "Dry run: {} file{} ({})",
        files.len(),
        plural_suffix(files.len()),
        format_bytes(total_bytes)
    )];
    for file in files.iter().take(20) {
        lines.push(format!(
            "  - {} ({})",
            sanitize_plain(&file.relative_path),
            format_bytes(file.size)
        ));
    }
    if files.len() > 20 {
        lines.push(format!("  - and {} more", files.len() - 20));
    }
    lines.join("\n")
}

/// Plain non-TUI formatter for `gitler peers`.
#[cfg(any(not(feature = "tui"), test))]
pub fn format_peers_plain(peers: &[Peer]) -> String {
    if peers.is_empty() {
        return "No receivers discovered.\nStart a receiver with 'gitler receive' on the destination device, or run 'gitler doctor'.".to_owned();
    }
    let mut lines = vec![format!(
        "Discovered {} receiver{}:\n",
        peers.len(),
        plural_suffix(peers.len())
    )];
    lines.push(format!(
        "  {:<24} {:<17} {:<12} ADDRESS",
        "NAME", "CALLSIGN", "ID"
    ));
    let first_id = short_id(&peers[0].fingerprint);
    for peer in peers {
        lines.push(format!(
            "  {:<24} {:<17} {:<12} {}",
            sanitize_plain(&peer.name),
            callsign(&peer.fingerprint),
            short_id(&peer.fingerprint),
            peer.address
        ));
    }
    lines.push(String::new());
    lines.push(format!("Send with: gitler send --to {first_id} -- "));
    lines.join("\n")
}

/// Formats an `anyhow::Error` chain with sanitization while omitting redundant cause strings
/// already embedded in an outer `thiserror` `Display` message.
pub(crate) fn format_deduped_error_chain(error: &anyhow::Error) -> String {
    let mut out = String::new();
    for cause in error.chain() {
        let part = sanitize_plain(&cause.to_string());
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if out.is_empty() {
            out.push_str(trimmed);
        } else if !out.contains(trimmed) {
            out.push_str(": ");
            out.push_str(trimmed);
        }
    }
    out
}

/// Plain non-TUI sanitized error formatter.
#[cfg(any(not(feature = "tui"), test))]
pub fn format_error_plain(error: &anyhow::Error) -> String {
    format!("gitler: error: {}", format_deduped_error_chain(error))
}

#[cfg(any(not(feature = "tui"), test))]
struct PlainTransferMeta {
    peer_name: String,
    total_files: usize,
    metrics: Option<Arc<TransferMetrics>>,
}

#[cfg(any(not(feature = "tui"), test))]
impl Default for PlainTransferMeta {
    fn default() -> Self {
        Self {
            peer_name: String::from("receiver"),
            total_files: 0,
            metrics: None,
        }
    }
}

/// Minimal plain transfer event consumer compiled when `feature = "tui"` is disabled.
#[cfg(not(feature = "tui"))]
pub async fn render_plain_events(
    receiver: mpsc::UnboundedReceiver<TransferEvent>,
    output_hint: Option<std::path::PathBuf>,
) {
    render_plain_events_to(receiver, output_hint, io::stdout()).await;
}

#[cfg(any(not(feature = "tui"), test))]
async fn render_plain_events_to<W: Write>(
    mut receiver: mpsc::UnboundedReceiver<TransferEvent>,
    output_hint: Option<std::path::PathBuf>,
    mut out: W,
) {
    let mut output_dir = output_hint.unwrap_or_else(|| std::path::PathBuf::from("."));
    let mut transfers: HashMap<TransferId, PlainTransferMeta> = HashMap::new();

    while let Some(event) = receiver.recv().await {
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
                    "AUTO-ACCEPT (trusted networks only)"
                } else {
                    "approval required"
                };
                let _ = writeln!(
                    out,
                    "Listening as {} [{} | {}]\n  Address: {addrs}\n  Fingerprint: {fp_hex}\n  Saving to: {}\n  Limits: {} / file | {} per transfer\n  Approval: {approval}",
                    sanitize_plain(&name),
                    short_id(&fingerprint),
                    callsign(&fingerprint),
                    sanitize_plain(&output_dir.display().to_string()),
                    format_bytes(max_size),
                    format_bytes(max_total_size),
                );
                let _ = out.flush();
            }
            TransferEvent::Prepared {
                transfer_id,
                file_count,
                peer_name,
                ..
            } => {
                let meta = transfers.entry(transfer_id).or_default();
                meta.peer_name = peer_name;
                meta.total_files = file_count;
            }
            TransferEvent::AwaitingApproval {
                transfer_id,
                file_count,
                outgoing,
                ..
            } => {
                let meta = transfers.entry(transfer_id).or_default();
                meta.total_files = file_count;
                let msg = if outgoing {
                    format!(
                        "Waiting for {} to accept...",
                        sanitize_plain(&meta.peer_name)
                    )
                } else {
                    "Waiting for approval...".to_owned()
                };
                let _ = writeln!(out, "{msg}");
                let _ = out.flush();
            }
            TransferEvent::Approved {
                transfer_id,
                file_count,
                metrics,
                ..
            } => {
                let meta = transfers.entry(transfer_id).or_default();
                meta.total_files = file_count;
                meta.metrics = Some(metrics);
            }
            TransferEvent::TransferCompleted {
                transfer_id,
                outgoing,
                files,
                total_bytes,
                elapsed,
            } => {
                let meta = transfers.remove(&transfer_id).unwrap_or_default();
                let secs = elapsed.as_secs_f64();
                let rate = if secs > 0.0 && secs.is_finite() {
                    total_bytes as f64 / secs
                } else {
                    0.0
                };
                if outgoing {
                    let _ = writeln!(
                        out,
                        "Sent {files} file{} ({}) to {} in {} ({})",
                        plural_suffix(files),
                        format_bytes(total_bytes),
                        sanitize_plain(&meta.peer_name),
                        format_elapsed(elapsed),
                        format_rate(rate),
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "Saved {files} file{} ({}) to {} in {} ({})",
                        plural_suffix(files),
                        format_bytes(total_bytes),
                        sanitize_plain(&output_dir.display().to_string()),
                        format_elapsed(elapsed),
                        format_rate(rate),
                    );
                }
                let _ = out.flush();
            }
            TransferEvent::TransferDeclined {
                transfer_id,
                reason,
                ..
            } => {
                transfers.remove(&transfer_id);
                let _ = writeln!(out, "Transfer declined: {}", sanitize_plain(&reason));
                let _ = out.flush();
            }
            TransferEvent::TransferCancelled {
                transfer_id,
                files_committed,
                ..
            } => {
                let meta = transfers.remove(&transfer_id).unwrap_or_default();
                let bytes_note = meta
                    .metrics
                    .as_ref()
                    .map(|m| m.snapshot().bytes_committed)
                    .filter(|&b| b > 0)
                    .map(|b| format!(", {}", format_bytes(b)))
                    .unwrap_or_default();
                let total_note = if meta.total_files > 0 {
                    format!("{files_committed}/{}", meta.total_files)
                } else {
                    files_committed.to_string()
                };
                let _ = writeln!(
                    out,
                    "Transfer cancelled ({total_note} file(s){bytes_note} already committed/acknowledged)"
                );
                let _ = out.flush();
            }
            TransferEvent::TransferFailed {
                transfer_id,
                files_committed,
                reason,
                ..
            } => {
                let meta = transfers.remove(&transfer_id).unwrap_or_default();
                let bytes_note = meta
                    .metrics
                    .as_ref()
                    .map(|m| m.snapshot().bytes_committed)
                    .filter(|&b| b > 0)
                    .map(|b| format!(", {}", format_bytes(b)))
                    .unwrap_or_default();
                let total_note = if meta.total_files > 0 {
                    format!("{files_committed}/{}", meta.total_files)
                } else {
                    files_committed.to_string()
                };
                let _ = writeln!(
                    out,
                    "Transfer failed: {} ({total_note} file(s){bytes_note} already committed/acknowledged)",
                    sanitize_plain(&reason)
                );
                let _ = out.flush();
            }
            _ => {}
        }
    }
}

#[cfg(any(not(feature = "tui"), test))]
fn plural_suffix(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Cursor, Write},
        net::{Ipv4Addr, SocketAddr},
        path::PathBuf,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use tokio::sync::mpsc;

    use crate::{
        discovery::Peer,
        path::SendFile,
        transfer::{TransferEvent, TransferMetrics},
    };

    use super::{
        format_doctor_json, format_doctor_plain, format_dry_run_json, format_dry_run_plain,
        format_error_plain, format_peers_json, format_peers_plain, render_machine_events_to,
        render_plain_events_to, select_peer_with_io, DoctorReport,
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

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn make_peer(name: &str, id: &str, port: u16) -> Peer {
        Peer {
            id: id.to_owned(),
            name: name.to_owned(),
            address: format!("192.168.1.10:{port}")
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| unreachable!("valid static socket address")),
            fingerprint: [0_u8; 32],
        }
    }

    #[test]
    fn select_peer_should_fail_when_list_is_empty() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let err =
            select_peer_with_io(vec![], None, false, false, &mut input, &mut output).unwrap_err();
        assert!(err.to_string().contains("no receivers found"));
    }

    #[test]
    fn select_peer_should_auto_select_single_peer() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peer = make_peer("Laptop", "aabbcc112233", 4242);
        let selected = select_peer_with_io(
            vec![peer.clone()],
            None,
            false,
            false,
            &mut input,
            &mut output,
        )
        .unwrap();
        assert_eq!(selected, peer);
    }

    #[test]
    fn select_peer_should_match_exact_name() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("workstation", "111111111111", 4001),
            make_peer("laptop", "222222222222", 4002),
        ];
        let selected =
            select_peer_with_io(peers, Some("laptop"), false, false, &mut input, &mut output)
                .unwrap();
        assert_eq!(selected.name, "laptop");
    }

    #[test]
    fn select_peer_should_match_case_insensitively() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("Studio-Mac", "abcdef123456", 4001),
            make_peer("Linux-Box", "fedcba654321", 4002),
        ];
        let selected =
            select_peer_with_io(peers, Some("studio"), false, false, &mut input, &mut output)
                .unwrap();
        assert_eq!(selected.id, "abcdef123456");
    }

    #[test]
    fn select_peer_should_match_id_prefix() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("host-a", "aabbcc112233", 4001),
            make_peer("host-b", "ddeeff445566", 4002),
        ];
        let selected =
            select_peer_with_io(peers, Some("DDEE"), false, false, &mut input, &mut output)
                .unwrap();
        assert_eq!(selected.name, "host-b");
    }

    #[test]
    fn select_peer_should_reject_ambiguous_selector() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("lab-one", "111111111111", 4001),
            make_peer("lab-two", "222222222222", 4002),
        ];
        let err = select_peer_with_io(peers, Some("lab"), false, false, &mut input, &mut output)
            .unwrap_err();
        assert!(err.to_string().contains("ambiguous"));
    }

    #[test]
    fn select_peer_should_reject_unknown_selector() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peers = vec![make_peer("workstation", "111111111111", 4001)];
        let err = select_peer_with_io(
            peers,
            Some("missing"),
            false,
            false,
            &mut input,
            &mut output,
        )
        .unwrap_err();
        assert!(err.to_string().contains("no receiver matches"));
    }

    #[test]
    fn select_peer_should_fail_when_non_terminal_and_multiple_peers() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("alpha", "111111111111", 4001),
            make_peer("beta", "222222222222", 4002),
        ];
        let err =
            select_peer_with_io(peers, None, false, true, &mut input, &mut output).unwrap_err();
        assert!(err.to_string().contains("--to NAME_OR_ID"));
        assert!(output.is_empty());
    }

    #[test]
    fn select_peer_should_accept_valid_interactive_choice() {
        let mut input = Cursor::new(b"2\n");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("alpha", "111111111111", 4001),
            make_peer("beta", "222222222222", 4002),
        ];
        let selected =
            select_peer_with_io(peers, None, true, true, &mut input, &mut output).unwrap();
        assert_eq!(selected.name, "beta");
    }

    #[test]
    fn select_peer_should_reject_out_of_range_interactive_choice() {
        let mut input = Cursor::new(b"3\n");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("alpha", "111111111111", 4001),
            make_peer("beta", "222222222222", 4002),
        ];
        let err =
            select_peer_with_io(peers, None, true, false, &mut input, &mut output).unwrap_err();
        assert!(err.to_string().contains("outside available receiver range"));
    }

    #[test]
    fn select_peer_should_sanitize_peer_names_in_prompt() {
        let mut input = Cursor::new(b"1\n");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("bad\x1b[31m\u{202E}host", "111111111111", 4001),
            make_peer("clean", "222222222222", 4002),
        ];
        let _ = select_peer_with_io(peers, None, true, true, &mut input, &mut output).unwrap();
        let rendered = String::from_utf8_lossy(&output);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(rendered.contains("badhost"));
    }

    #[test]
    fn json_formatters_should_preserve_exact_schemas() -> anyhow::Result<()> {
        let peers = vec![make_peer("Desk", "000000000000", 4242)];
        let peers_val: serde_json::Value = serde_json::from_str(&format_peers_json(&peers)?)?;
        let arr = peers_val.as_array().unwrap_or_else(|| unreachable!());
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], "000000000000");
        assert_eq!(arr[0]["name"], "Desk");
        assert_eq!(arr[0]["address"], "192.168.1.10:4242");
        assert_eq!(arr[0]["fingerprint"], "00".repeat(32));

        let files = vec![SendFile {
            source_path: PathBuf::from("a.txt"),
            relative_path: "dir/a.txt".to_owned(),
            size: 123,
        }];
        let dry_val: serde_json::Value = serde_json::from_str(&format_dry_run_json(&files)?)?;
        assert_eq!(dry_val["dry_run"], true);
        assert_eq!(dry_val["files"], 1);
        assert_eq!(dry_val["total_bytes"], 123);
        assert_eq!(dry_val["entries"][0]["path"], "dir/a.txt");
        assert_eq!(dry_val["entries"][0]["size"], 123);

        let report = DoctorReport {
            version: "0.3.0",
            protocol: "v3 (gitler/3)".to_owned(),
            os: "linux",
            arch: "x86_64",
            hostname: "box".to_owned(),
            udp_recv_buffer: Some(1024),
            udp_send_buffer: Some(2048),
            udp_error: None,
            mdns_ok: true,
            mdns_error: None,
            local_ipv4: vec!["192.168.1.5".to_owned()],
            firewall_checklist: vec!["Allow UDP 5353"],
        };
        let doc_val: serde_json::Value = serde_json::from_str(&format_doctor_json(&report)?)?;
        assert_eq!(doc_val["version"], "0.3.0");
        assert_eq!(doc_val["protocol"], "v3 (gitler/3)");
        assert_eq!(doc_val["mdns_ok"], true);
        assert_eq!(doc_val["udp_recv_buffer"], 1024);
        assert_eq!(doc_val["udp_send_buffer"], 2048);
        assert_eq!(doc_val["local_ipv4"][0], "192.168.1.5");
        Ok(())
    }

    #[tokio::test]
    async fn render_machine_events_should_emit_exact_ndjson_lines() -> anyhow::Result<()> {
        let buf = SharedBuf::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let writer = buf.clone();
        let task = tokio::spawn(render_machine_events_to(rx, writer));

        let fp = [0xAB; 32];
        let _ = tx.send(TransferEvent::ReceiverReady {
            name: "node".to_owned(),
            output: PathBuf::from("/tmp/out"),
            bind: Ipv4Addr::LOCALHOST,
            port: 4242,
            local_addresses: vec![Ipv4Addr::LOCALHOST],
            fingerprint: fp,
            once: true,
            max_size: 100,
            max_total_size: 200,
            accept_all: true,
        });
        let _ = tx.send(TransferEvent::TransferCompleted {
            transfer_id: 1,
            outgoing: false,
            files: 2,
            total_bytes: 50,
            elapsed: Duration::from_millis(250),
        });
        drop(tx);
        task.await??;

        let text = buf.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);

        let ready: serde_json::Value = serde_json::from_str(lines[0])?;
        assert_eq!(ready["event"], "ready");
        assert_eq!(ready["id"], hex::encode(&fp[..6]));
        assert_eq!(ready["fingerprint"], hex::encode(fp));
        assert_eq!(ready["port"], 4242);
        assert_eq!(ready["accept_all"], true);

        let done: serde_json::Value = serde_json::from_str(lines[1])?;
        assert_eq!(done["event"], "completed");
        assert_eq!(done["role"], "receiver");
        assert_eq!(done["files"], 2);
        assert_eq!(done["total_bytes"], 50);
        assert!(done["elapsed_ms"].as_f64().is_some());
        Ok(())
    }

    #[tokio::test]
    async fn render_machine_events_should_propagate_writer_errors() {
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = tx.send(TransferEvent::TransferCompleted {
            transfer_id: 1,
            outgoing: true,
            files: 1,
            total_bytes: 10,
            elapsed: Duration::from_millis(10),
        });
        drop(tx);

        let err = render_machine_events_to(rx, FailingWriter)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn format_peers_plain_should_sanitize_names_and_use_real_first_id() {
        let peers = vec![make_peer("bad\x1b[31mpeer", "111111111111", 4001)];
        let text = format_peers_plain(&peers);
        assert!(!text.contains('\x1b'));
        assert!(text.contains("badpeer"));
        assert!(text.contains("Discovered 1 receiver"));
        assert!(text.contains("gitler send --to 000000000000 -- "));
        assert!(!text.contains('<'));
        assert!(!text.contains('>'));
    }

    #[tokio::test]
    async fn plain_fallbacks_should_print_full_fingerprint_and_isolate_concurrent_transfers() {
        let report = DoctorReport {
            version: "0.3.0",
            protocol: "v3 (gitler/3)".to_owned(),
            os: "linux",
            arch: "x86_64",
            hostname: "host\x1b[31mname".to_owned(),
            udp_recv_buffer: Some(1024),
            udp_send_buffer: Some(2048),
            udp_error: None,
            mdns_ok: true,
            mdns_error: None,
            local_ipv4: vec!["192.168.1.5".to_owned()],
            firewall_checklist: vec!["Allow UDP 5353"],
        };
        let doc = format_doctor_plain(&report);
        assert!(!doc.contains('\x1b'));
        assert!(doc.contains("hostname"));

        let files = vec![SendFile {
            source_path: PathBuf::from("a.txt"),
            relative_path: "dir/\x1b[31ma.txt".to_owned(),
            size: 123,
        }];
        let dry = format_dry_run_plain(&files);
        assert!(!dry.contains('\x1b'));
        assert!(dry.contains("dir/a.txt"));

        let err = format_error_plain(&anyhow::anyhow!("boom \x1b[31mmsg"));
        assert!(!err.contains('\x1b'));
        assert!(err.contains("boom msg"));

        let buf = SharedBuf::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(render_plain_events_to(rx, None, buf.clone()));
        let fp = [0xCD; 32];
        let m1 = Arc::new(TransferMetrics::new());
        m1.add_bytes_committed(512);
        let _ = tx.send(TransferEvent::ReceiverReady {
            name: "box\x1b[32m".to_owned(),
            output: PathBuf::from("/tmp/out"),
            bind: Ipv4Addr::LOCALHOST,
            port: 4242,
            local_addresses: vec![Ipv4Addr::new(192, 168, 1, 24)],
            fingerprint: fp,
            once: false,
            max_size: 100,
            max_total_size: 200,
            accept_all: true,
        });
        let _ = tx.send(TransferEvent::Prepared {
            transfer_id: 1,
            file_count: 1,
            total_bytes: 42,
            peer_name: "Alpha".to_owned(),
            peer_id: "111111111111".to_owned(),
            peer_fingerprint: [1u8; 32],
            manifest: Arc::from([]),
        });
        let _ = tx.send(TransferEvent::Approved {
            transfer_id: 2,
            file_count: 4,
            total_bytes: 1024,
            outgoing: false,
            metrics: m1,
            manifest: Arc::from([]),
        });
        let _ = tx.send(TransferEvent::TransferCompleted {
            transfer_id: 1,
            outgoing: true,
            files: 1,
            total_bytes: 42,
            elapsed: Duration::from_millis(120),
        });
        let _ = tx.send(TransferEvent::TransferFailed {
            transfer_id: 2,
            outgoing: false,
            files_committed: 2,
            reason: "connection lost".to_owned(),
        });
        drop(tx);
        let _ = task.await;
        let out = buf.text();
        assert!(!out.contains('\x1b'));
        assert!(out.contains("Listening as box"));
        assert!(out.contains("192.168.1.24:4242"));
        assert!(out.contains(&hex::encode(fp)));
        assert!(out.contains("Sent 1 file (42 B) to Alpha in 120ms"));
        assert!(out.contains("2/4 file(s), 512 B already committed/acknowledged"));
    }

    #[test]
    fn format_error_plain_should_deduplicate_embedded_thiserror_causes() {
        let embedded = crate::error::GitlerError::from(crate::path::PathError::Inspect {
            path: PathBuf::from("./missing.txt"),
            source: io::Error::new(io::ErrorKind::NotFound, "missing file"),
        });
        let formatted = format_error_plain(&anyhow::Error::new(embedded));
        assert_eq!(
            formatted,
            "gitler: error: failed to inspect ./missing.txt: missing file"
        );

        let distinct = anyhow::anyhow!("inner \x1b[31mcause\x1b[0m").context("outer context");
        assert_eq!(
            format_error_plain(&distinct),
            "gitler: error: outer context: inner cause"
        );
    }
}
