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

use std::{
    collections::BTreeSet,
    io::{self, IsTerminal},
    net::{IpAddr, Ipv4Addr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser;
use cli::{Cli, Command};
use discovery::{discover_peers, discover_peers_fast, local_device_name, Peer};
use serde::Serialize;
use tokio::sync::{mpsc, watch};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use transfer::{
    receive_files_with_events, send_collected_files_with_events, ApprovalHandler, AutoApprove,
    ReceiveOptions, TransferEvent,
};
use ui::{OutputMode, TerminalApproval};

/// Parses process arguments and runs the selected command.
///
/// # Errors
///
/// Returns an error when discovery, networking, file I/O, or transfer validation fails.
pub async fn run() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.verbose)?;

    match cli.command {
        Command::Peers { timeout, json } => {
            let duration = Duration::from_secs(timeout);
            let mode = if json {
                OutputMode::Json
            } else {
                OutputMode::Normal
            };
            ui::print_discovery_start(duration, mode);
            let peers = discover_peers(duration).await?;
            ui::print_peers(&peers, json)?;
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
            json,
            quiet,
        } => {
            let mode = output_mode(json, quiet);
            if !accept_all && !io::stdin().is_terminal() {
                ui::print_non_interactive_warning();
            }
            let approval: Arc<dyn ApprovalHandler> = if accept_all {
                Arc::new(AutoApprove)
            } else {
                Arc::new(TerminalApproval::new())
            };
            let options = ReceiveOptions {
                output,
                name: name.unwrap_or_else(local_device_name),
                once,
                max_size,
                max_total_size,
                accept_all,
                bind,
                port,
            };
            let (tx, rx) = mpsc::unbounded_channel::<TransferEvent>();
            let ui_task = tokio::spawn(ui::render_events(rx, mode));
            let result = receive_files_with_events(options, approval, Some(&tx), None).await;
            drop(tx);
            let _ = ui_task.await;
            result?;
        }
        Command::Send {
            paths,
            to,
            timeout,
            dry_run,
            addr,
            fingerprint,
            json,
            quiet,
        } => {
            let mode = output_mode(json, quiet);
            let files = path::collect_files(&paths).await?;
            if dry_run {
                ui::print_dry_run(&files, mode)?;
                return Ok(());
            }

            let peer = match (addr, fingerprint) {
                (Some(address), Some(fp)) => {
                    let fp_hex = hex::encode(fp);
                    Peer {
                        id: fp_hex[..12].to_owned(),
                        name: address.to_string(),
                        address,
                        fingerprint: fp,
                    }
                }
                _ => {
                    let duration = Duration::from_secs(timeout);
                    ui::print_discovery_start(duration, mode);
                    let peers = discover_peers_fast(duration, to.as_deref()).await?;
                    ui::select_peer(peers, to.as_deref()).await?
                }
            };

            let (cancel_tx, cancel_rx) = watch::channel(false);
            let signal_task = tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    let _ = cancel_tx.send(true);
                }
            });

            let (tx, rx) = mpsc::unbounded_channel::<TransferEvent>();
            let ui_task = tokio::spawn(ui::render_events(rx, mode));
            let result =
                send_collected_files_with_events(files, &peer, Some(&tx), Some(cancel_rx)).await;
            signal_task.abort();
            drop(tx);
            let _ = ui_task.await;
            result?;
        }
        Command::Doctor { json } => {
            run_doctor(json).await?;
        }
    }

    Ok(())
}

fn output_mode(json: bool, quiet: bool) -> OutputMode {
    if json {
        OutputMode::Json
    } else if quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Normal
    }
}

#[derive(Serialize)]
struct DoctorReport {
    version: &'static str,
    protocol: String,
    os: &'static str,
    arch: &'static str,
    hostname: String,
    udp_recv_buffer: Option<usize>,
    udp_send_buffer: Option<usize>,
    udp_error: Option<String>,
    mdns_ok: bool,
    mdns_error: Option<String>,
    local_ipv4: Vec<String>,
    firewall_checklist: Vec<&'static str>,
}

async fn run_doctor(json: bool) -> Result<()> {
    let udp_probe = transport::probe_udp_buffers();
    let (udp_recv_buffer, udp_send_buffer, udp_error) = match udp_probe {
        Ok((recv, send)) => (Some(recv), Some(send), None),
        Err(error) => (None, None, Some(error.to_string())),
    };

    let mdns_result = tokio::task::spawn_blocking(|| {
        let daemon = mdns_sd::ServiceDaemon::new().map_err(|error| error.to_string())?;
        if let Ok(status) = daemon.shutdown() {
            let _ = status.recv_timeout(Duration::from_millis(500));
        }
        Ok::<(), String>(())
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

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("gitler doctor");
    println!("  Version:  {}", report.version);
    println!("  Protocol: {}", report.protocol);
    println!("  Platform: {}/{}", report.os, report.arch);
    println!(
        "  Hostname: {}",
        ui::sanitize_terminal_text(&report.hostname)
    );
    match (report.udp_recv_buffer, report.udp_send_buffer) {
        (Some(recv), Some(send)) => {
            println!(
                "  UDP buf:  SO_RCVBUF={}, SO_SNDBUF={}",
                ui::format_bytes(recv as u64),
                ui::format_bytes(send as u64)
            );
        }
        _ => {
            println!(
                "  UDP buf:  ERROR ({})",
                report.udp_error.as_deref().unwrap_or("unknown error")
            );
        }
    }
    if report.mdns_ok {
        println!("  mDNS:     ok (daemon started and stopped cleanly)");
    } else {
        println!(
            "  mDNS:     ERROR ({})",
            report.mdns_error.as_deref().unwrap_or("unknown error")
        );
    }
    if report.local_ipv4.is_empty() {
        println!("  IPv4:     none detected");
    } else {
        println!("  IPv4:     {}", report.local_ipv4.join(", "));
    }
    println!("\nFirewall checklist:");
    for item in &report.firewall_checklist {
        println!("  • {item}");
    }
    Ok(())
}

fn probe_local_ipv4() -> Vec<String> {
    let mut found = BTreeSet::<Ipv4Addr>::new();
    for target in ["192.0.2.1:80", "10.0.0.1:80", "192.168.1.1:80"] {
        if let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            if socket.connect(target).is_ok() {
                if let Ok(addr) = socket.local_addr() {
                    if let IpAddr::V4(ip) = addr.ip() {
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            found.insert(ip);
                        }
                    }
                }
            }
        }
    }
    found.into_iter().map(|ip| ip.to_string()).collect()
}

fn init_tracing(verbosity: u8) -> Result<()> {
    let default_filter = match verbosity {
        0 => "gitler=warn",
        1 => "gitler=info",
        _ => "gitler=debug",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_writer(io::stderr),
        )
        .try_init()
        .context("failed to initialize logging")?;
    Ok(())
}
