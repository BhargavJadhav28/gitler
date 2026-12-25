#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Zero-configuration local mesh file transfer over mDNS and QUIC.
//!
//! The core library exposes UI-agnostic modules for discovery, path validation, protocol framing,
//! ephemeral TLS identity pinning, QUIC transport creation, and file transfer. The CLI binary
//! entry point lives in [`run`].

pub mod discovery;
pub mod error;
pub mod path;
pub mod protocol;
pub mod security;
pub mod transfer;
pub mod transport;

mod cli;
mod ui;

#[cfg(feature = "tui")]
use std::time::Instant;
use std::{
    ffi::OsStr,
    fmt,
    io::{self, IsTerminal, Write},
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use clap::Parser;
use cli::{Cli, Command};
use discovery::{
    discover_peers, discover_peers_fast, local_device_name, local_ipv4_candidates, Peer,
};
use tokio::sync::{mpsc, watch};
use transfer::{
    receive_files_with_events, send_collected_files_with_events, ApprovalHandler, AutoApprove,
    ReceiveOptions, TransferEvent, APPROVAL_TIMEOUT,
};
#[cfg(feature = "tui")]
use ui::{
    approval::approval_broker,
    identity::TrustCopy,
    inline::{self, ReceiptOutcome, ReceiveOutcomeReceipt, SingleLineProgress},
    peers_ui,
    policy::Presentation,
    receive_ui::{self, HistoryOutcome, ReceiveSessionSummary},
    send_ui,
    static_views::{self, DoctorDisplay},
    theme::{AnsiRole, Theme},
    tracing_sink::LogBuffer,
};
use ui::{
    approval::LineApprovalHandler,
    machine::{self, DoctorReport},
    policy::{
        ColorDepth, ColorMode, CommandSurface, EnvSnapshot, Interaction, OutputContract,
        RuntimePolicy, TtySnapshot,
    },
    tracing_sink::{self, LogTarget},
};

#[derive(Debug)]
struct CliParseError(String);

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliParseError {}

fn scan_plain_ascii_flags<I, S>(args: I) -> (bool, bool)
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut plain = false;
    let mut ascii = false;
    for arg in args.into_iter().skip(1) {
        let arg = arg.as_ref();
        if arg == OsStr::new("--") {
            break;
        }
        if arg == OsStr::new("--plain") {
            plain = true;
        } else if arg == OsStr::new("--ascii") {
            ascii = true;
        }
    }
    (plain, ascii)
}

fn format_cli_error_with_context(
    error: &anyhow::Error,
    plain: bool,
    ascii: bool,
    env: EnvSnapshot,
    stderr_is_tty: bool,
) -> String {
    let color = if plain
        || env.gitler_plain
        || env.no_color
        || env.clicolor_zero
        || env.term_dumb
        || (!stderr_is_tty && !env.clicolor_force)
    {
        ColorMode::Plain
    } else {
        ColorMode::Ansi
    };
    let color_depth = match color {
        ColorMode::Plain => ColorDepth::None,
        ColorMode::Ansi if env.colorterm_truecolor => ColorDepth::TrueColor,
        ColorMode::Ansi => ColorDepth::Ansi16,
    };
    let unicode = !(ascii || env.term_dumb || !env.utf8_locale);

    #[cfg(feature = "tui")]
    {
        let policy = RuntimePolicy {
            output: OutputContract::Human,
            presentation: Presentation::Static,
            interaction: Interaction::Unavailable,
            color,
            color_depth,
            polarity: env.polarity,
            prompt_on_stderr: true,
            unicode,
            osc52_allowed: false,
        };
        let theme = Theme::from_policy(&policy);
        if let Some(parse_err) = error.downcast_ref::<CliParseError>() {
            return format_cli_parse_error(&parse_err.0, &theme);
        }
        static_views::format_error_block(error, &theme)
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = (color, color_depth, unicode);
        if let Some(parse_err) = error.downcast_ref::<CliParseError>() {
            return format_cli_parse_error_plain(&parse_err.0);
        }
        machine::format_error_plain(error)
    }
}

#[cfg(feature = "tui")]
fn format_cli_parse_error(sanitized: &str, theme: &Theme) -> String {
    let mut lines = sanitized.lines().map(ui::sanitize::sanitize_plain);
    let first = lines.next().unwrap_or_default();
    let glyphs = theme.glyphs();
    let mut out = vec![format!(
        "{} {} {first}",
        theme.paint(glyphs.err, AnsiRole::Error),
        theme.paint("Error:", AnsiRole::Error),
    )];
    for line in lines {
        if line.is_empty() {
            out.push(String::new());
        } else {
            out.push(theme.paint(&line, AnsiRole::Secondary));
        }
    }
    out.join("\n")
}

#[cfg(not(feature = "tui"))]
fn format_cli_parse_error_plain(sanitized: &str) -> String {
    let mut lines = sanitized.lines().map(ui::sanitize::sanitize_plain);
    let first = lines.next().unwrap_or_default();
    let mut out = vec![format!("gitler: error: {first}")];
    out.extend(lines);
    out.join("\n")
}

/// Formats a CLI error chain safely for `stderr`, honoring `--plain`, `--ascii`, `NO_COLOR`,
/// `CLICOLOR`, `TERM`, color depth, polarity, and `stderr` TTY detection.
pub fn format_cli_error(error: &anyhow::Error) -> String {
    let (plain, ascii) = scan_plain_ascii_flags(std::env::args_os());
    let env = EnvSnapshot::from_env();
    let stderr_is_tty = io::stderr().is_terminal();
    format_cli_error_with_context(error, plain, ascii, env, stderr_is_tty)
}

/// Parses process arguments and runs the selected command.
///
/// # Errors
///
/// Returns an error when argument parsing, discovery, networking, file I/O, or transfer validation
/// fails.
pub async fn run() -> Result<()> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(clap_err) => {
            if !clap_err.use_stderr() {
                clap_err.print()?;
                return Ok(());
            }
            let sanitized = clap_err
                .to_string()
                .lines()
                .map(ui::sanitize::sanitize_plain)
                .collect::<Vec<_>>()
                .join("\n");
            let message = sanitized
                .strip_prefix("error: ")
                .unwrap_or(&sanitized)
                .to_owned();
            return Err(anyhow::Error::new(CliParseError(message)));
        }
    };
    let (surface, json, quiet) = command_surface(&cli.command);
    let env = EnvSnapshot::from_env();
    let tty = TtySnapshot::detect();
    let policy = RuntimePolicy::resolve(surface, json, quiet, cli.plain, cli.ascii, env, tty);

    #[cfg(feature = "tui")]
    let log_buf = (policy.presentation == Presentation::Fullscreen && tty.stderr)
        .then(|| Arc::new(LogBuffer::new()));
    #[cfg(feature = "tui")]
    let initial_target = match &log_buf {
        Some(buf) => LogTarget::Buffer(Arc::clone(buf)),
        None => LogTarget::Stderr,
    };
    #[cfg(not(feature = "tui"))]
    let initial_target = LogTarget::Stderr;

    let log_router = tracing_sink::init_tracing(cli.verbose, initial_target)?;

    match cli.command {
        Command::Doctor { .. } => {
            run_doctor(policy).await?;
        }
        Command::Peers { timeout, watch, .. } => {
            let duration = Duration::from_secs(timeout);
            if policy.output == OutputContract::Json {
                let peers = discover_peers(duration).await?;
                machine::print_peers_json(&peers)?;
            } else if watch {
                #[cfg(feature = "tui")]
                {
                    if policy.presentation == Presentation::Fullscreen {
                        peers_ui::run_peers_watch(&policy).await?;
                    } else {
                        bail!(
                            "`gitler peers --watch` requires an interactive terminal without `--plain`"
                        );
                    }
                }
                #[cfg(not(feature = "tui"))]
                {
                    bail!("`gitler peers --watch` requires building with the `tui` feature");
                }
            } else {
                #[cfg(feature = "tui")]
                {
                    let theme = Theme::from_policy(&policy);
                    let peers = if policy.presentation == Presentation::Inline {
                        peers_ui::run_peers_inline_scan(duration, &policy, usize::from(tty.width))
                            .await?
                    } else {
                        discover_peers(duration).await?
                    };
                    write_stdout_line(&static_views::format_peers_table(&peers, &theme))?;
                }
                #[cfg(not(feature = "tui"))]
                {
                    let peers = discover_peers(duration).await?;
                    write_stdout_line(&machine::format_peers_plain(&peers))?;
                }
            }
        }
        Command::Send {
            paths,
            to,
            timeout,
            dry_run,
            addr,
            fingerprint,
            ..
        } => {
            let files = path::collect_files(&paths).await?;
            if dry_run {
                match policy.output {
                    OutputContract::Json => machine::print_dry_run_json(&files)?,
                    OutputContract::Quiet => {}
                    OutputContract::Human => {
                        #[cfg(feature = "tui")]
                        {
                            let theme = Theme::from_policy(&policy);
                            write_stdout_line(&static_views::format_dry_run_card(&files, &theme))?;
                        }
                        #[cfg(not(feature = "tui"))]
                        {
                            write_stdout_line(&machine::format_dry_run_plain(&files))?;
                        }
                    }
                }
                return Ok(());
            }

            let duration = Duration::from_secs(timeout);
            let (peer, trust) = match (addr, fingerprint) {
                (Some(address), Some(fp)) => {
                    let fp_hex = hex::encode(fp);
                    (
                        Peer {
                            id: fp_hex[..12].to_owned(),
                            name: address.to_string(),
                            address,
                            fingerprint: fp,
                        },
                        TrustKind::PinnedDirect,
                    )
                }
                _ if to.is_some() => {
                    let selector = to.as_deref().unwrap_or_default();
                    let peers = discover_with_status(
                        duration,
                        Some(selector),
                        policy,
                        usize::from(tty.width),
                    )
                    .await?;
                    (
                        machine::select_peer_by_selector(peers, selector)?,
                        TrustKind::DiscoveryMatched,
                    )
                }
                _ => {
                    #[cfg(feature = "tui")]
                    let selected = if policy.interaction == Interaction::RawKeyboard {
                        if tty.stderr {
                            log_router.set_target(LogTarget::Buffer(Arc::new(LogBuffer::new())));
                        }
                        let summary = send_ui::TransferSummary {
                            file_count: files.len(),
                            total_bytes: files
                                .iter()
                                .fold(0_u64, |acc, file| acc.saturating_add(file.size)),
                            single_file_name: (files.len() == 1)
                                .then(|| files[0].relative_path.clone()),
                        };
                        let res = send_ui::select_peer_radar(duration, summary, &policy).await;
                        log_router.set_target(LogTarget::Stderr);
                        res?
                    } else {
                        let peers =
                            discover_with_status(duration, None, policy, usize::from(tty.width))
                                .await?;
                        machine::select_peer_line(
                            peers,
                            None,
                            policy.interaction == Interaction::LineOriented,
                            policy.prompt_on_stderr,
                        )
                        .await?
                    };
                    #[cfg(not(feature = "tui"))]
                    let selected = {
                        let _ = &log_router;
                        let peers =
                            discover_with_status(duration, None, policy, usize::from(tty.width))
                                .await?;
                        machine::select_peer_line(
                            peers,
                            None,
                            policy.interaction == Interaction::LineOriented,
                            policy.prompt_on_stderr,
                        )
                        .await?
                    };
                    (selected, TrustKind::DiscoveryMatched)
                }
            };

            let (cancel_tx, cancel_rx) = watch::channel(false);
            let signal_cancel = cancel_tx.clone();
            let signal_task = tokio::spawn(async move {
                transfer::wait_for_termination_signal().await;
                let _ = signal_cancel.send(true);
            });

            let result: Result<()> = match policy.output {
                OutputContract::Json => {
                    let (tx, rx) = mpsc::unbounded_channel::<TransferEvent>();
                    let ui_cancel = cancel_tx.clone();
                    let ui_task = tokio::spawn(async move {
                        let res = machine::render_machine_events(rx).await;
                        if res.is_err() {
                            let _ = ui_cancel.send(true);
                        }
                        res
                    });
                    let res =
                        send_collected_files_with_events(files, &peer, Some(&tx), Some(cancel_rx))
                            .await;
                    drop(tx);
                    let ui_res = ui_task
                        .await
                        .context("JSON output task failed")?
                        .context("failed to write JSON output");
                    match (ui_res, res) {
                        (Err(ui_err), _) => Err(ui_err),
                        (Ok(()), Ok(_)) => Ok(()),
                        (Ok(()), Err(err)) => Err(err.into()),
                    }
                }
                OutputContract::Quiet => {
                    send_collected_files_with_events(files, &peer, None, Some(cancel_rx))
                        .await
                        .map(|_| ())
                        .map_err(anyhow::Error::from)
                }
                OutputContract::Human => {
                    let (tx, rx) = mpsc::unbounded_channel::<TransferEvent>();
                    let ui_task = spawn_human_transfer_ui(rx, policy, trust, None, tty.width);
                    let res =
                        send_collected_files_with_events(files, &peer, Some(&tx), Some(cancel_rx))
                            .await;
                    drop(tx);
                    let _ = ui_task.await;
                    res.map(|_| ()).map_err(anyhow::Error::from)
                }
            };
            signal_task.abort();
            result?;
        }
        Command::Receive {
            output,
            name,
            once,
            max_size,
            max_total_size,
            accept_all,
            bind,
            port,
            ..
        } => {
            let options = ReceiveOptions {
                output,
                name: name.unwrap_or_else(local_device_name),
                once,
                max_size,
                max_total_size,
                accept_all,
                bind,
                port,
                approval_timeout: Some(APPROVAL_TIMEOUT),
            };
            match policy.output {
                OutputContract::Json => {
                    if !accept_all && policy.interaction == Interaction::Unavailable {
                        machine::print_non_interactive_warning();
                    }
                    let approval: Arc<dyn ApprovalHandler> = if accept_all {
                        Arc::new(AutoApprove)
                    } else {
                        Arc::new(LineApprovalHandler::new(policy.prompt_on_stderr))
                    };
                    let (shutdown_tx, shutdown_rx) = watch::channel(false);
                    let (tx, rx) = mpsc::unbounded_channel::<TransferEvent>();
                    let ui_task = tokio::spawn(async move {
                        let res = machine::render_machine_events(rx).await;
                        if res.is_err() {
                            let _ = shutdown_tx.send(true);
                        }
                        res
                    });
                    let result =
                        receive_files_with_events(options, approval, Some(&tx), Some(shutdown_rx))
                            .await;
                    drop(tx);
                    ui_task
                        .await
                        .context("JSON output task failed")?
                        .context("failed to write JSON output")?;
                    result?;
                }
                OutputContract::Quiet => {
                    if !accept_all && policy.interaction == Interaction::Unavailable {
                        machine::print_non_interactive_warning();
                    }
                    let approval: Arc<dyn ApprovalHandler> = if accept_all {
                        Arc::new(AutoApprove)
                    } else {
                        Arc::new(LineApprovalHandler::new(policy.prompt_on_stderr))
                    };
                    receive_files_with_events(options, approval, None, None).await?;
                }
                OutputContract::Human => {
                    #[cfg(feature = "tui")]
                    if policy.presentation == Presentation::Fullscreen {
                        let (approval, broker_rx): (
                            Arc<dyn ApprovalHandler>,
                            mpsc::Receiver<ui::approval::BrokerEvent>,
                        ) = if accept_all {
                            let (_unused_broker, rx) = approval_broker();
                            (Arc::new(AutoApprove), rx)
                        } else {
                            let (broker, rx) = approval_broker();
                            (broker, rx)
                        };
                        let (shutdown_tx, shutdown_rx) = watch::channel(false);
                        let (tx, rx) = mpsc::unbounded_channel::<TransferEvent>();
                        let ui_task = tokio::spawn(receive_ui::run_receive_tui(
                            rx,
                            broker_rx,
                            shutdown_tx,
                            policy,
                            log_buf,
                        ));
                        let result = receive_files_with_events(
                            options,
                            approval,
                            Some(&tx),
                            Some(shutdown_rx),
                        )
                        .await;
                        drop(tx);
                        let tui_summary = ui_task.await.context("receiver TUI task failed")??;
                        let theme = Theme::from_policy(&policy);
                        print_receive_session_receipt(&tui_summary, &theme, result.is_ok())?;
                        result?;
                        return Ok(());
                    }

                    if !accept_all && policy.interaction == Interaction::Unavailable {
                        machine::print_non_interactive_warning();
                    }
                    let approval: Arc<dyn ApprovalHandler> = if accept_all {
                        Arc::new(AutoApprove)
                    } else {
                        Arc::new(LineApprovalHandler::new(policy.prompt_on_stderr))
                    };
                    let output_hint = Some(options.output.clone());
                    let (tx, rx) = mpsc::unbounded_channel::<TransferEvent>();
                    let ui_task = spawn_human_transfer_ui(
                        rx,
                        policy,
                        TrustKind::DiscoveryMatched,
                        output_hint,
                        tty.width,
                    );
                    let result =
                        receive_files_with_events(options, approval, Some(&tx), None).await;
                    drop(tx);
                    let _ = ui_task.await;
                    result?;
                }
            }
        }
    }

    Ok(())
}

fn write_stdout_line(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{text}")?;
    stdout.flush()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustKind {
    PinnedDirect,
    DiscoveryMatched,
}

fn command_surface(command: &Command) -> (CommandSurface, bool, bool) {
    match command {
        Command::Doctor { json } => (CommandSurface::Doctor, *json, false),
        Command::Peers { watch, json, .. } => {
            (CommandSurface::Peers { watch: *watch }, *json, false)
        }
        Command::Send {
            dry_run,
            addr,
            fingerprint,
            json,
            quiet,
            ..
        } => (
            CommandSurface::Send {
                dry_run: *dry_run,
                direct_target: addr.is_some() && fingerprint.is_some(),
            },
            *json,
            *quiet,
        ),
        Command::Receive {
            once,
            accept_all,
            json,
            quiet,
            ..
        } => (
            CommandSurface::Receive {
                once: *once,
                accept_all: *accept_all,
            },
            *json,
            *quiet,
        ),
    }
}

async fn discover_with_status(
    duration: Duration,
    selector: Option<&str>,
    policy: RuntimePolicy,
    width: usize,
) -> Result<Vec<Peer>> {
    if policy.output != OutputContract::Human {
        return Ok(discover_peers_fast(duration, selector).await?);
    }

    #[cfg(feature = "tui")]
    if policy.presentation == Presentation::Inline {
        let theme = Theme::from_policy(&policy);
        let effective_width = if width == 0 { 80 } else { width };
        let mut progress = SingleLineProgress::new(io::stdout(), theme, Instant::now());
        let label = format!(
            " Searching local network for receivers{} ",
            theme.glyphs().ellipsis
        );
        let meta = format!("{}s max", duration.as_secs());
        let _ = progress.render_styled_status(
            &[
                (theme.glyphs().active, Some(AnsiRole::Send)),
                (&label, Some(AnsiRole::Primary)),
                (&meta, Some(AnsiRole::Secondary)),
            ],
            effective_width,
        );
        let result = discover_peers_fast(duration, selector).await;
        let _ = progress.clear();
        return Ok(result?);
    }

    let _ = width;
    write_stdout_line(&format!(
        "Searching local network for receivers ({}s)...",
        duration.as_secs()
    ))?;
    Ok(discover_peers_fast(duration, selector).await?)
}

fn spawn_human_transfer_ui(
    rx: mpsc::UnboundedReceiver<TransferEvent>,
    policy: RuntimePolicy,
    trust: TrustKind,
    output_hint: Option<std::path::PathBuf>,
    width: u16,
) -> tokio::task::JoinHandle<()> {
    #[cfg(feature = "tui")]
    {
        let copy = match trust {
            TrustKind::PinnedDirect => TrustCopy::PinnedDirect,
            TrustKind::DiscoveryMatched => TrustCopy::DiscoveryMatched,
        };
        tokio::spawn(inline::render_inline_transfer(
            rx,
            policy,
            copy,
            output_hint,
            usize::from(width),
        ))
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = (policy, trust, width);
        tokio::spawn(machine::render_plain_events(rx, output_hint))
    }
}

#[cfg(feature = "tui")]
fn print_receive_session_receipt(
    summary: &ReceiveSessionSummary,
    theme: &Theme,
    ok: bool,
) -> io::Result<()> {
    let total_events = summary
        .completed_transfers
        .saturating_add(summary.declined_transfers)
        .saturating_add(summary.failed_transfers)
        .saturating_add(summary.cancelled_transfers);

    if total_events == 1 {
        if let Some(entry) = &summary.last_outcome {
            let outcome = match entry.outcome {
                HistoryOutcome::Completed => ReceiptOutcome::Completed,
                HistoryOutcome::Declined => ReceiptOutcome::Declined {
                    reason: entry
                        .note
                        .clone()
                        .unwrap_or_else(|| "declined by operator".to_owned()),
                },
                HistoryOutcome::Cancelled => ReceiptOutcome::Cancelled,
                HistoryOutcome::Failed => ReceiptOutcome::Failed {
                    reason: entry
                        .note
                        .clone()
                        .unwrap_or_else(|| "transfer failed".to_owned()),
                },
            };
            let lines = inline::format_receive_receipt(
                &ReceiveOutcomeReceipt {
                    output: &summary.output,
                    files_committed: entry.files_committed,
                    bytes_committed: entry.bytes_committed,
                    total_files: entry.total_files,
                    total_bytes: entry.total_bytes,
                    elapsed: entry.elapsed,
                    outcome,
                },
                theme,
            );
            return inline::write_receipt(&mut io::stdout(), &lines);
        }
    }

    if total_events > 1 {
        let mut extras = Vec::new();
        if summary.declined_transfers > 0 {
            extras.push(format!("{} declined", summary.declined_transfers));
        }
        if summary.failed_transfers > 0 {
            extras.push(format!("{} failed", summary.failed_transfers));
        }
        if summary.cancelled_transfers > 0 {
            extras.push(format!("{} cancelled", summary.cancelled_transfers));
        }
        let suffix = if extras.is_empty() {
            String::new()
        } else {
            format!(" ({})", extras.join(", "))
        };
        let safe_output = ui::sanitize::sanitize_plain(&summary.output.display().to_string());
        let file_plural = if summary.total_files_committed == 1 {
            ""
        } else {
            "s"
        };
        write_stdout_line(&format!(
            "Session complete: {} completed, {} file{file_plural} ({}) saved to {safe_output}{suffix}.",
            summary.completed_transfers,
            summary.total_files_committed,
            ui::telemetry::format_bytes(summary.total_bytes_committed),
        ))
    } else if total_events == 0 && summary.incomplete_transfers > 0 {
        write_stdout_line("Receiver stopped while transfers were shutting down.")
    } else if total_events == 0 && ok {
        write_stdout_line("Receiver stopped (no transfers).")
    } else {
        Ok(())
    }
}

async fn run_doctor(policy: RuntimePolicy) -> Result<()> {
    let udp_probe = transport::probe_udp_buffers();
    let (udp_recv_buffer, udp_send_buffer, udp_error) = match udp_probe {
        Ok((recv, send)) => (Some(recv), Some(send), None),
        Err(error) => (None, None, Some(error.to_string())),
    };

    let mdns_result = tokio::task::spawn_blocking(|| {
        let daemon = mdns_sd::ServiceDaemon::new().map_err(|error| error.to_string())?;
        let status = daemon
            .shutdown()
            .map_err(|error| format!("failed to shut down mDNS daemon: {error}"))?;
        match status.recv_timeout(Duration::from_millis(500)) {
            Ok(mdns_sd::DaemonStatus::Shutdown) => Ok::<(), String>(()),
            Ok(other) => Err(format!("unexpected mDNS shutdown status: {other:?}")),
            Err(error) => Err(format!("timed out waiting for mDNS shutdown: {error}")),
        }
    })
    .await
    .map_err(|error| error.to_string())
    .and_then(|res| res);
    let (mdns_ok, mdns_error) = match mdns_result {
        Ok(()) => (true, None),
        Err(error) => (false, Some(error)),
    };

    let local_ipv4 = probe_local_ipv4();
    let report = DoctorReport {
        version: env!("CARGO_PKG_VERSION"),
        protocol: format!(
            "v{} ({})",
            protocol::VERSION,
            String::from_utf8_lossy(protocol::ALPN)
        ),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        hostname: local_device_name(),
        udp_recv_buffer,
        udp_send_buffer,
        udp_error,
        mdns_ok,
        mdns_error,
        local_ipv4,
        firewall_checklist: vec![
            "Allow inbound/outbound UDP 5353 (mDNS discovery)",
            "Allow inbound UDP on the receiver QUIC port (printed by `gitler receive`)",
        ],
    };

    if policy.output == OutputContract::Json {
        machine::print_doctor_json(&report)?;
        return Ok(());
    }

    #[cfg(feature = "tui")]
    {
        let theme = Theme::from_policy(&policy);
        let display = DoctorDisplay {
            version: report.version,
            protocol: &report.protocol,
            os: report.os,
            arch: report.arch,
            hostname: &report.hostname,
            udp_recv_buffer: report.udp_recv_buffer,
            udp_send_buffer: report.udp_send_buffer,
            udp_error: report.udp_error.as_deref(),
            mdns_ok: report.mdns_ok,
            mdns_error: report.mdns_error.as_deref(),
            local_ipv4: &report.local_ipv4,
            firewall_checklist: &report.firewall_checklist,
        };
        write_stdout_line(&static_views::format_doctor_card(&display, &theme))?;
    }
    #[cfg(not(feature = "tui"))]
    {
        write_stdout_line(&machine::format_doctor_plain(&report))?;
    }
    Ok(())
}

fn probe_local_ipv4() -> Vec<String> {
    local_ipv4_candidates()
        .into_iter()
        .map(|ip| ip.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{format_cli_error_with_context, scan_plain_ascii_flags, CliParseError};
    use crate::ui::policy::{EnvSnapshot, ThemePolarity};

    fn rich_env() -> EnvSnapshot {
        EnvSnapshot {
            no_color: false,
            clicolor_zero: false,
            clicolor_force: true,
            term_dumb: false,
            gitler_plain: false,
            utf8_locale: true,
            in_tmux_or_screen: false,
            colorterm_truecolor: true,
            polarity: ThemePolarity::Dark,
        }
    }

    #[test]
    fn scan_plain_ascii_flags_should_stop_at_double_dash() {
        assert_eq!(
            scan_plain_ascii_flags(["gitler", "send", "--", "--plain", "--ascii"]),
            (false, false)
        );
        assert_eq!(
            scan_plain_ascii_flags(["gitler", "--plain", "send", "a.txt", "--ascii", "--"]),
            (true, true)
        );
        assert_eq!(scan_plain_ascii_flags(["--plain", "peers"]), (false, false));
    }

    #[test]
    fn format_cli_error_with_context_should_honor_plain_and_ascii_over_force_color() {
        let err = anyhow::anyhow!("connection timed out");
        let rendered = format_cli_error_with_context(&err, true, true, rich_env(), true);
        assert!(!rendered.contains('\x1b'));
        assert!(rendered.is_ascii());
    }

    #[test]
    fn format_cli_error_with_context_should_strip_adversarial_sequences() {
        let err = anyhow::anyhow!("bad peer \x1b[31mred\x1b[0m \u{202E}txt\x07!");
        let rendered = format_cli_error_with_context(&err, true, true, rich_env(), true);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\x07'));
        assert!(rendered.contains("bad peer red txt!"));
    }

    #[test]
    fn format_cli_error_with_context_should_preserve_multiline_clap_errors() {
        let err = anyhow::Error::new(CliParseError(
            "invalid value \x1b[31m'99999'\x1b[0m\u{202E}\n\nFor more information, try '--help'."
                .to_owned(),
        ));
        let rendered = format_cli_error_with_context(&err, true, true, rich_env(), true);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(rendered.is_ascii());
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("invalid value '99999'"));
        assert!(!lines[0].to_ascii_lowercase().contains("error: error:"));
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "For more information, try '--help'.");
    }
}
