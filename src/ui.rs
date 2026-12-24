//! Terminal presentation, aggregate progress rendering, peer selection, and interactive approval.

use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::Path,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot, Mutex};

use crate::{
    discovery::Peer,
    path::SendFile,
    transfer::{ApprovalFuture, ApprovalHandler, ApprovalRequest, TransferError, TransferEvent},
};

const MIB: f64 = (1024 * 1024) as f64;
const PROGRESS_THROTTLE: Duration = Duration::from_millis(50);
const VERBOSE_SAVE_THRESHOLD: usize = 20;

/// Output presentation mode for CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputMode {
    Normal,
    Quiet,
    Json,
}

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

/// Strips ANSI CSI/OSC/escape sequences, all control characters, and Unicode bidi overrides.
pub(crate) fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI: ESC [ params/intermediates final (0x40..=0x7E)
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... (BEL or ESC \)
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Consume a single following byte for other two-byte escape sequences.
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }

        if ch.is_control() || is_bidi_control(ch) {
            continue;
        }

        out.push(ch);
    }

    out
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

static AGGREGATE_PROGRESS_STYLE: LazyLock<ProgressStyle> = LazyLock::new(|| {
    ProgressStyle::with_template(
        "{spinner:.green} {msg} [{bar:32.cyan/blue}] {bytes}/{total_bytes} {bytes_per_sec} {eta}",
    )
    .unwrap_or_else(|_| ProgressStyle::default_bar())
    .progress_chars("=>-")
});

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

pub(crate) fn print_discovery_start(duration: Duration, mode: OutputMode) {
    if mode == OutputMode::Normal {
        println!(
            "Searching local network for receivers ({}s)...",
            duration.as_secs()
        );
    }
}

pub(crate) fn print_peers(peers: &[Peer], json: bool) -> Result<()> {
    if json {
        let items: Vec<PeerJson<'_>> = peers
            .iter()
            .map(|peer| PeerJson {
                id: &peer.id,
                name: &peer.name,
                address: peer.address.to_string(),
                fingerprint: hex::encode(peer.fingerprint),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(());
    }

    if peers.is_empty() {
        println!("No receivers found.");
        println!("\nCheck that a receiver is running with `gitler receive` on this network.");
        return Ok(());
    }

    println!(
        "Found {} receiver{}:\n",
        peers.len(),
        plural_suffix(peers.len())
    );
    println!("  {:<24} {:<14} ADDRESS", "NAME", "ID");
    for peer in peers {
        println!(
            "  {:<24} {:<14} {}",
            sanitize_terminal_text(&peer.name),
            sanitize_terminal_text(&peer.id),
            peer.address
        );
    }
    Ok(())
}

pub(crate) fn print_dry_run(files: &[SendFile], mode: OutputMode) -> Result<()> {
    let total_bytes: u64 = files
        .iter()
        .fold(0_u64, |acc, file| acc.saturating_add(file.size));
    if mode == OutputMode::Json {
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
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if mode == OutputMode::Quiet {
        return Ok(());
    }

    println!(
        "Dry run: {} file{} ({})",
        files.len(),
        plural_suffix(files.len()),
        format_bytes(total_bytes)
    );
    for file in files.iter().take(20) {
        println!(
            "  • {} ({})",
            sanitize_terminal_text(&file.relative_path),
            format_bytes(file.size)
        );
    }
    if files.len() > 20 {
        println!("  • and {} more", files.len() - 20);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn print_receiver_ready(
    name: &str,
    output: &Path,
    port: u16,
    fingerprint: [u8; 32],
    once: bool,
    max_size: u64,
    max_total_size: u64,
    accept_all: bool,
) {
    let safe_name = sanitize_terminal_text(name);
    let safe_output = sanitize_terminal_text(&output.display().to_string());
    let fp_hex = hex::encode(fingerprint);
    let short_id = &fp_hex[..12];

    println!("gitler receiver ready");
    println!("  Device:      {safe_name}");
    println!("  ID:          {short_id}");
    println!("  Fingerprint: {fp_hex}");
    println!("  Save to:     {safe_output}");
    println!("  UDP port:    {port}");
    println!(
        "  Limit:       {} per file / {} total",
        format_bytes(max_size),
        format_bytes(max_total_size)
    );
    println!(
        "  Approval:    {}",
        if accept_all {
            "automatic — trusted networks only"
        } else {
            "required for every transfer"
        }
    );
    println!();
    if once {
        println!("Waiting for one transfer. Press Ctrl+C to cancel.");
    } else {
        println!("Waiting for transfers. Press Ctrl+C to stop.");
    }
}

pub(crate) fn print_non_interactive_warning() {
    eprintln!(
        "warning: interactive approval needs a terminal; incoming transfers will be rejected.\n         Use --accept-all only on a trusted network."
    );
}

pub(crate) fn plural_suffix(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

/// Interactive terminal [`ApprovalHandler`] serialized with an async mutex.
#[derive(Debug, Default)]
pub(crate) struct TerminalApproval {
    lock: Arc<Mutex<()>>,
}

impl TerminalApproval {
    pub(crate) fn new() -> Self {
        Self {
            lock: Arc::new(Mutex::new(())),
        }
    }
}

impl ApprovalHandler for TerminalApproval {
    fn approve<'a>(&'a self, request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        let lock = Arc::clone(&self.lock);
        Box::pin(async move {
            if !io::stdin().is_terminal() {
                return Err(TransferError::NonInteractiveApprovalRequired);
            }

            let remote = request.remote;
            let file_count = request.files.len();
            let total_size = request.total_bytes;
            let preview: Vec<String> = request
                .files
                .iter()
                .take(5)
                .map(|file| {
                    format!(
                        "  • {} ({})",
                        sanitize_terminal_text(&file.path),
                        format_bytes(file.size)
                    )
                })
                .collect();
            let remaining = file_count.saturating_sub(preview.len());

            let _guard = lock.lock().await;
            if !io::stdin().is_terminal() {
                return Err(TransferError::NonInteractiveApprovalRequired);
            }

            // Use a dedicated OS thread instead of tokio::task::spawn_blocking so dropping this
            // future on disconnect or Ctrl+C never blocks Tokio runtime shutdown on stdin.
            let (tx, rx) = oneshot::channel::<io::Result<bool>>();
            std::thread::Builder::new()
                .name("gitler-approval-stdin".to_owned())
                .spawn(move || {
                    let result = (|| -> io::Result<bool> {
                        println!("\nIncoming transfer request");
                        println!("  From:  {remote}");
                        println!(
                            "  Total: {} file{} ({})",
                            file_count,
                            plural_suffix(file_count),
                            format_bytes(total_size)
                        );
                        println!("  Files:");
                        for file in preview {
                            println!("{file}");
                        }
                        if remaining > 0 {
                            println!("  • and {remaining} more");
                        }
                        print!("\nAccept this transfer? [y/N] ");
                        io::stdout().flush()?;
                        let mut answer = String::new();
                        io::stdin().read_line(&mut answer)?;
                        Ok(matches!(
                            answer.trim().to_ascii_lowercase().as_str(),
                            "y" | "yes"
                        ))
                    })();
                    let _ = tx.send(result);
                })
                .map_err(|error| TransferError::ApprovalTask(error.to_string()))?;

            rx.await
                .map_err(|error| TransferError::ApprovalTask(error.to_string()))?
                .map_err(|error| TransferError::ApprovalIo(error.to_string()))
        })
    }
}

/// Consumes transfer events and renders progress according to `mode`.
pub(crate) async fn render_events(
    mut receiver: mpsc::UnboundedReceiver<TransferEvent>,
    mode: OutputMode,
) {
    let multi = MultiProgress::new();
    let mut active_bar: Option<ProgressBar> = None;
    let mut is_sender = false;
    let mut total_files: usize = 0;
    let mut completed_files: usize = 0;
    let mut pending_bytes: u64 = 0;
    let mut last_flush = Instant::now();
    let verbose_saves = tracing::enabled!(tracing::Level::INFO);

    while let Some(event) = receiver.recv().await {
        match event {
            TransferEvent::Prepared {
                file_count,
                total_bytes,
                peer_name,
                peer_id,
            } => {
                is_sender = true;
                total_files = file_count;
                if mode == OutputMode::Normal {
                    let _ = multi.println(format!(
                        "Preparing {file_count} file{} ({}) for {} [{}]",
                        plural_suffix(file_count),
                        format_bytes(total_bytes),
                        sanitize_terminal_text(&peer_name),
                        sanitize_terminal_text(&peer_id),
                    ));
                }
            }
            TransferEvent::Connecting { address } => {
                if mode == OutputMode::Normal {
                    let _ = multi.println(format!("Connecting to {address}..."));
                }
            }
            TransferEvent::Connected { .. } => {}
            TransferEvent::Approved {
                file_count,
                total_bytes,
            } => {
                total_files = file_count;
                completed_files = 0;
                pending_bytes = 0;
                last_flush = Instant::now();
                if mode == OutputMode::Normal {
                    if is_sender {
                        let _ = multi.println("Receiver accepted transfer. Sending files...");
                    }
                    let verb = if is_sender { "sending" } else { "receiving" };
                    let bar = multi.add(aggregate_progress(
                        total_bytes,
                        format!("{verb} 0/{file_count} file{}", plural_suffix(file_count)),
                    ));
                    active_bar = Some(bar);
                }
            }
            TransferEvent::ReceiverReady {
                name,
                output,
                port,
                fingerprint,
                once,
                max_size,
                max_total_size,
                accept_all,
            } => match mode {
                OutputMode::Normal => {
                    print_receiver_ready(
                        &name,
                        &output,
                        port,
                        fingerprint,
                        once,
                        max_size,
                        max_total_size,
                        accept_all,
                    );
                }
                OutputMode::Json => {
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
                    if let Ok(line) = serde_json::to_string(&payload) {
                        println!("{line}");
                    }
                }
                OutputMode::Quiet => {}
            },
            TransferEvent::FileStarted { .. } => {}
            TransferEvent::Progress { bytes, .. } => {
                if mode == OutputMode::Normal {
                    pending_bytes = pending_bytes.saturating_add(bytes);
                    if last_flush.elapsed() >= PROGRESS_THROTTLE {
                        if let Some(ref bar) = active_bar {
                            bar.inc(pending_bytes);
                        }
                        pending_bytes = 0;
                        last_flush = Instant::now();
                    }
                }
            }
            TransferEvent::FileCompleted {
                destination,
                outgoing,
                ..
            } => {
                completed_files += 1;
                if mode == OutputMode::Normal {
                    if let Some(ref bar) = active_bar {
                        if pending_bytes > 0 {
                            bar.inc(pending_bytes);
                            pending_bytes = 0;
                            last_flush = Instant::now();
                        }
                        if completed_files == total_files
                            || last_flush.elapsed() >= PROGRESS_THROTTLE
                        {
                            let verb = if outgoing { "sending" } else { "receiving" };
                            bar.set_message(format!(
                                "{verb} {completed_files}/{total_files} file{}",
                                plural_suffix(total_files)
                            ));
                        }
                    }
                    if !outgoing {
                        if let Some(dest) = destination {
                            if total_files <= VERBOSE_SAVE_THRESHOLD || verbose_saves {
                                let safe_dest = sanitize_terminal_text(&dest.display().to_string());
                                let _ = multi.println(format!("Saved: {safe_dest}"));
                            }
                        }
                    }
                }
            }
            TransferEvent::FileAborted { .. } => {}
            TransferEvent::TransferCompleted {
                files,
                total_bytes,
                elapsed,
            } => {
                if let Some(bar) = active_bar.take() {
                    if pending_bytes > 0 {
                        bar.inc(pending_bytes);
                        pending_bytes = 0;
                    }
                    let verb = if is_sender { "sent" } else { "received" };
                    bar.finish_with_message(format!("{verb} {files} file{}", plural_suffix(files)));
                }
                match mode {
                    OutputMode::Normal => {
                        let secs = elapsed.as_secs_f64();
                        let mib = total_bytes as f64 / MIB;
                        let rate = if secs > 0.0 { mib / secs } else { 0.0 };
                        if is_sender {
                            let _ = multi.println(format!(
                                "Transfer complete: {files} file{} ({mib:.2} MiB) in {secs:.2}s ({rate:.2} MiB/s).",
                                plural_suffix(files)
                            ));
                        } else if files > VERBOSE_SAVE_THRESHOLD && !verbose_saves {
                            let _ = multi.println(format!(
                                "Saved {files} files ({mib:.2} MiB) in {secs:.2}s ({rate:.2} MiB/s)."
                            ));
                        }
                    }
                    OutputMode::Json => {
                        let payload = TransferCompletedJson {
                            event: "completed",
                            role: if is_sender { "sender" } else { "receiver" },
                            files,
                            total_bytes,
                            elapsed_ms: elapsed.as_secs_f64() * 1_000.0,
                        };
                        if let Ok(line) = serde_json::to_string(&payload) {
                            println!("{line}");
                        }
                    }
                    OutputMode::Quiet => {}
                }
            }
        }
    }

    if let Some(bar) = active_bar {
        bar.finish_and_clear();
    }
}

fn aggregate_progress(length: u64, message: String) -> ProgressBar {
    ProgressBar::new(length)
        .with_style(AGGREGATE_PROGRESS_STYLE.clone())
        .with_message(message)
}

/// Selects a receiver matching `query`, auto-selects a single peer, or prompts interactively on a
/// blocking worker thread.
pub(crate) async fn select_peer(peers: Vec<Peer>, query: Option<&str>) -> Result<Peer> {
    let query = query.map(str::to_owned);
    tokio::task::spawn_blocking(move || {
        let stdin = io::stdin();
        let is_terminal = stdin.is_terminal();
        let mut reader = stdin.lock();
        let mut writer = io::stdout();
        select_peer_with_io(
            peers,
            query.as_deref(),
            is_terminal,
            &mut reader,
            &mut writer,
        )
    })
    .await
    .context("peer selection task failed")?
}

pub(crate) fn select_peer_with_io<R: BufRead, W: Write>(
    peers: Vec<Peer>,
    query: Option<&str>,
    is_terminal: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<Peer> {
    if peers.is_empty() {
        bail!("no receivers found; run `gitler receive` on another device");
    }

    if let Some(query) = query {
        let query = query.to_lowercase();
        let mut matches = peers.into_iter().filter(|peer| {
            peer.name.to_lowercase().contains(&query) || peer.id.to_lowercase().starts_with(&query)
        });
        let first = matches
            .next()
            .with_context(|| format!("no receiver matches `{query}`"))?;
        if matches.next().is_some() {
            bail!("receiver selector `{query}` is ambiguous");
        }
        return Ok(first);
    }

    if peers.len() == 1 {
        return peers
            .into_iter()
            .next()
            .context("receiver list unexpectedly became empty");
    }

    if !is_terminal {
        let _ = print_peers(&peers, false);
        bail!("several receivers found; select one with `--to NAME_OR_ID`");
    }

    writeln!(writer, "\nChoose a receiver:\n")?;
    for (index, peer) in peers.iter().enumerate() {
        writeln!(
            writer,
            "  {}) {:<24} [{}]  {}",
            index + 1,
            sanitize_terminal_text(&peer.name),
            sanitize_terminal_text(&peer.id),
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

#[cfg(test)]
mod tests {
    use std::{io::Cursor, net::SocketAddr};

    use crate::discovery::Peer;

    use super::{format_bytes, select_peer_with_io};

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
    fn format_bytes_should_use_binary_units() {
        assert_eq!(format_bytes(1_536), "1.5 KiB");
    }

    #[test]
    fn format_bytes_should_keep_small_values_in_bytes() {
        assert_eq!(format_bytes(42), "42 B");
    }

    #[test]
    fn select_peer_should_fail_when_list_is_empty() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let err = select_peer_with_io(vec![], None, false, &mut input, &mut output).unwrap_err();
        assert!(err.to_string().contains("no receivers found"));
    }

    #[test]
    fn select_peer_should_auto_select_single_peer() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peer = make_peer("Laptop", "aabbcc112233", 4242);
        let selected =
            select_peer_with_io(vec![peer.clone()], None, false, &mut input, &mut output).unwrap();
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
            select_peer_with_io(peers, Some("laptop"), false, &mut input, &mut output).unwrap();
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
            select_peer_with_io(peers, Some("studio"), false, &mut input, &mut output).unwrap();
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
            select_peer_with_io(peers, Some("DDEE"), false, &mut input, &mut output).unwrap();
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
        let err =
            select_peer_with_io(peers, Some("lab"), false, &mut input, &mut output).unwrap_err();
        assert!(err.to_string().contains("ambiguous"));
    }

    #[test]
    fn select_peer_should_reject_unknown_selector() {
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let peers = vec![make_peer("workstation", "111111111111", 4001)];
        let err = select_peer_with_io(peers, Some("missing"), false, &mut input, &mut output)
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
        let err = select_peer_with_io(peers, None, false, &mut input, &mut output).unwrap_err();
        assert!(err.to_string().contains("--to NAME_OR_ID"));
    }

    #[test]
    fn select_peer_should_accept_valid_interactive_choice() {
        let mut input = Cursor::new(b"2\n");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("alpha", "111111111111", 4001),
            make_peer("beta", "222222222222", 4002),
        ];
        let selected = select_peer_with_io(peers, None, true, &mut input, &mut output).unwrap();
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
        let err = select_peer_with_io(peers, None, true, &mut input, &mut output).unwrap_err();
        assert!(err.to_string().contains("outside available receiver range"));
    }

    #[test]
    fn sanitize_terminal_text_should_strip_ansi_controls_and_bidi() {
        let malicious = "\x1b[31mred\x1b[0m\x1b]0;title\x07\x1b]8;;url\x1b\\link\r\n\u{202E}evil\u{2066}x\u{061C}\x7fok";
        assert_eq!(super::sanitize_terminal_text(malicious), "redlinkevilxok");
    }

    #[test]
    fn select_peer_should_sanitize_peer_names_in_prompt() {
        let mut input = Cursor::new(b"1\n");
        let mut output = Vec::new();
        let peers = vec![
            make_peer("bad\x1b[31m\u{202E}host", "111111111111", 4001),
            make_peer("clean", "222222222222", 4002),
        ];
        let _ = select_peer_with_io(peers, None, true, &mut input, &mut output).unwrap();
        let rendered = String::from_utf8_lossy(&output);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(rendered.contains("badhost"));
    }
}
