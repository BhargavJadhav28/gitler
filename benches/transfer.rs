//! Empirical loopback transfer benchmark harness for `gitler`.
//!
//! Uses only workspace dependencies (`tokio`, `tempfile`, and `gitler`) to measure baseline
//! throughput, small-file latency, directory-walk overhead, 20 Hz live telemetry overhead, and
//! concurrent multi-transfer isolation on `/dev/shm` when writable.

use std::{
    collections::{HashMap, HashSet},
    fs,
    hint::black_box,
    io::Write,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use gitler::{
    discovery::Peer,
    error::GitlerError,
    path::collect_files,
    security::Identity,
    transfer::{
        handle_connection, send_files, send_files_with_events, AutoApprove, ConnectionConfig,
        EventSink, TransferError, TransferEvent, TransferId, TransferMetrics,
    },
    transport::create_server_endpoint,
};
use tokio::{sync::mpsc, task::JoinSet, time::MissedTickBehavior};

const MIB: usize = 1024 * 1024;
const SINGLE_256M_BYTES: u64 = 256 * MIB as u64;
const SMALL_FILE_COUNT: usize = 200;
const SMALL_1000_COUNT: usize = 1_000;
const SMALL_FILE_BYTES: usize = 4 * 1024;
const SMALL_10000_COUNT: usize = 10_000;
const SMALL_10000_BYTES: usize = 1024;
const DIR_WALK_FILE_COUNT: usize = 2_000;
const CONCURRENT_SENDERS: usize = 4;
const CONCURRENT_FILE_BYTES: u64 = 64 * MIB as u64;
const MIN_SHM_FREE_BYTES: u64 = 768 * MIB as u64;
const METRICS_SAMPLE_INTERVAL: Duration = Duration::from_millis(50);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let base_dir = choose_temp_base();
    let workspace = tempfile::Builder::new()
        .prefix("gitler-bench-")
        .tempdir_in(&base_dir)?;

    println!("gitler empirical benchmark harness");
    println!("  scratch base: {}", base_dir.display());
    println!(
        "  protocol:     v{} ({})",
        gitler::protocol::VERSION,
        String::from_utf8_lossy(gitler::protocol::ALPN)
    );
    println!();
    println!(
        "{:<20} {:>12} {:>19}  NOTES",
        "BENCHMARK", "ELAPSED (ms)", "THROUGHPUT"
    );
    println!("{}", "-".repeat(92));

    let single_result = runtime.block_on(bench_single_256m(workspace.path(), false))?;
    println!(
        "{:<20} {:>12.2} {:>13.2} MiB/s  {}",
        "single_256m", single_result.elapsed_ms, single_result.mib_per_sec, single_result.notes
    );

    let single_metrics_result = runtime.block_on(bench_single_256m(workspace.path(), true))?;
    println!(
        "{:<20} {:>12.2} {:>13.2} MiB/s  {}",
        "single_256m_metrics",
        single_metrics_result.elapsed_ms,
        single_metrics_result.mib_per_sec,
        single_metrics_result.notes
    );

    let small_result = runtime.block_on(bench_small_files(
        workspace.path(),
        "small_200",
        SMALL_FILE_COUNT,
        SMALL_FILE_BYTES,
        false,
    ))?;
    println!(
        "{:<20} {:>12.2} {:>11.1} files/s  {}",
        "small_200", small_result.elapsed_ms, small_result.files_per_sec, small_result.notes
    );

    let small_1000_result = runtime.block_on(bench_small_files(
        workspace.path(),
        "small_1000",
        SMALL_1000_COUNT,
        SMALL_FILE_BYTES,
        false,
    ))?;
    println!(
        "{:<20} {:>12.2} {:>11.1} files/s  {}",
        "small_1000",
        small_1000_result.elapsed_ms,
        small_1000_result.files_per_sec,
        small_1000_result.notes
    );

    let small_1000_metrics_result = runtime.block_on(bench_small_files(
        workspace.path(),
        "small_1000_metrics",
        SMALL_1000_COUNT,
        SMALL_FILE_BYTES,
        true,
    ))?;
    println!(
        "{:<20} {:>12.2} {:>11.1} files/s  {}",
        "small_1000_metrics",
        small_1000_metrics_result.elapsed_ms,
        small_1000_metrics_result.files_per_sec,
        small_1000_metrics_result.notes
    );

    let small_10000_metrics_result = runtime.block_on(bench_small_files(
        workspace.path(),
        "small_10000_metrics",
        SMALL_10000_COUNT,
        SMALL_10000_BYTES,
        true,
    ))?;
    println!(
        "{:<20} {:>12.2} {:>11.1} files/s  {}",
        "small_10000_metrics",
        small_10000_metrics_result.elapsed_ms,
        small_10000_metrics_result.files_per_sec,
        small_10000_metrics_result.notes
    );

    let tiny_ms = runtime.block_on(bench_tiny_4k(workspace.path()))?;
    println!(
        "{:<20} {:>12.2} {:>19}  1 x 4 KiB e2e",
        "tiny_4k", tiny_ms, "-"
    );

    let walk_result = runtime.block_on(bench_dir_walk_2000(workspace.path()))?;
    println!(
        "{:<20} {:>12.2} {:>11.1} files/s  {}",
        "dir_walk_2000", walk_result.elapsed_ms, walk_result.files_per_sec, walk_result.notes
    );

    let concurrent_result = runtime.block_on(bench_concurrent_4_recv(workspace.path()))?;
    println!(
        "{:<20} {:>12.2} {:>13.2} MiB/s  {}",
        "concurrent_4_recv",
        concurrent_result.elapsed_ms,
        concurrent_result.mib_per_sec,
        concurrent_result.notes
    );

    Ok(())
}

struct ThroughputBenchResult {
    elapsed_ms: f64,
    mib_per_sec: f64,
    notes: String,
}

struct FilesBenchResult {
    elapsed_ms: f64,
    files_per_sec: f64,
    notes: String,
}

#[derive(Default)]
struct ObserverSummary {
    events_seen: u64,
    samples_taken: u64,
    distinct_transfer_ids: usize,
    incoming_approved_ids: usize,
    outgoing_approved_ids: usize,
    incoming_completed_ids: usize,
    outgoing_completed_ids: usize,
    file_saved_events: u64,
    peak_active_streams: usize,
}

fn spawn_metrics_observer(
    mut rx: mpsc::UnboundedReceiver<TransferEvent>,
) -> tokio::task::JoinHandle<ObserverSummary> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(METRICS_SAMPLE_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut active: HashMap<TransferId, Arc<TransferMetrics>> = HashMap::new();
        let mut seen_ids: HashSet<TransferId> = HashSet::new();
        let mut incoming_approved_ids: HashSet<TransferId> = HashSet::new();
        let mut outgoing_approved_ids: HashSet<TransferId> = HashSet::new();
        let mut incoming_completed_ids: HashSet<TransferId> = HashSet::new();
        let mut outgoing_completed_ids: HashSet<TransferId> = HashSet::new();
        let mut summary = ObserverSummary::default();

        loop {
            tokio::select! {
                maybe_event = rx.recv() => {
                    let Some(event) = maybe_event else {
                        break;
                    };
                    summary.events_seen = summary.events_seen.saturating_add(1);
                    match event {
                        TransferEvent::Approved {
                            transfer_id,
                            outgoing,
                            metrics,
                            ..
                        } => {
                            seen_ids.insert(transfer_id);
                            if outgoing {
                                outgoing_approved_ids.insert(transfer_id);
                            } else {
                                incoming_approved_ids.insert(transfer_id);
                            }
                            active.insert(transfer_id, metrics);
                        }
                        TransferEvent::TransferCompleted {
                            transfer_id,
                            outgoing,
                            ..
                        } => {
                            seen_ids.insert(transfer_id);
                            if outgoing {
                                outgoing_completed_ids.insert(transfer_id);
                            } else {
                                incoming_completed_ids.insert(transfer_id);
                            }
                            if let Some(metrics) = active.remove(&transfer_id) {
                                let snap = black_box(metrics.snapshot());
                                summary.peak_active_streams =
                                    summary.peak_active_streams.max(snap.active_streams);
                            }
                        }
                        TransferEvent::TransferDeclined { transfer_id, .. }
                        | TransferEvent::TransferCancelled { transfer_id, .. }
                        | TransferEvent::TransferFailed { transfer_id, .. } => {
                            seen_ids.insert(transfer_id);
                            active.remove(&transfer_id);
                        }
                        TransferEvent::FileSaved { transfer_id, .. } => {
                            seen_ids.insert(transfer_id);
                            summary.file_saved_events = summary.file_saved_events.saturating_add(1);
                        }
                        TransferEvent::Prepared { transfer_id, .. }
                        | TransferEvent::Connecting { transfer_id, .. }
                        | TransferEvent::Connected { transfer_id, .. }
                        | TransferEvent::Negotiating { transfer_id, .. }
                        | TransferEvent::AwaitingApproval { transfer_id, .. }
                        | TransferEvent::Finalizing { transfer_id, .. } => {
                            seen_ids.insert(transfer_id);
                        }
                        _ => {}
                    }
                }
                _ = tick.tick(), if !active.is_empty() => {
                    summary.samples_taken = summary.samples_taken.saturating_add(1);
                    let mut total_streams = 0_usize;
                    for metrics in active.values() {
                        let snap = black_box(metrics.snapshot());
                        total_streams = total_streams.saturating_add(snap.active_streams);
                    }
                    summary.peak_active_streams = summary.peak_active_streams.max(total_streams);
                }
            }
        }

        summary.distinct_transfer_ids = seen_ids.len();
        summary.incoming_approved_ids = incoming_approved_ids.len();
        summary.outgoing_approved_ids = outgoing_approved_ids.len();
        summary.incoming_completed_ids = incoming_completed_ids.len();
        summary.outgoing_completed_ids = outgoing_completed_ids.len();
        summary
    })
}

fn shm_available_bytes(path: &Path) -> Option<u64> {
    let output = std::process::Command::new("df")
        .args(["-B1", "--output=avail"])
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    text.lines().nth(1)?.trim().parse::<u64>().ok()
}

fn choose_temp_base() -> PathBuf {
    let shm = Path::new("/dev/shm");
    if shm.is_dir() && shm_available_bytes(shm).is_some_and(|avail| avail >= MIN_SHM_FREE_BYTES) {
        if let Ok(probe) = tempfile::Builder::new()
            .prefix("gitler-probe-")
            .tempdir_in(shm)
        {
            drop(probe);
            return shm.to_path_buf();
        }
    }
    std::env::temp_dir()
}

fn write_pattern_file(path: &Path, total_bytes: u64) -> std::io::Result<()> {
    let chunk: Vec<u8> = (0..MIB).map(|i| (i % 251) as u8).collect();
    let mut file = fs::File::create(path)?;
    let mut remaining = total_bytes;
    while remaining > 0 {
        let to_write = remaining.min(chunk.len() as u64) as usize;
        file.write_all(&chunk[..to_write])?;
        remaining -= to_write as u64;
    }
    file.flush()
}

fn populate_nested_files(root: &Path, count: usize, file_size: usize) -> std::io::Result<()> {
    let payload = vec![0xA5_u8; file_size];
    for index in 0..count {
        let dir = root
            .join(format!("group-{:02}", index / 50))
            .join(format!("sub-{:02}", (index / 10) % 5));
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(format!("file-{index:04}.bin")), &payload)?;
    }
    Ok(())
}

fn bench_connection_config(output: PathBuf) -> ConnectionConfig {
    ConnectionConfig {
        output,
        max_size: u64::MAX,
        max_total_size: u64::MAX,
        approval_timeout: Some(gitler::transfer::APPROVAL_TIMEOUT),
        shutdown: None,
    }
}

async fn run_loopback_transfer(
    paths: &[PathBuf],
    output_dir: &Path,
    with_metrics: bool,
) -> Result<(f64, u64, Option<ObserverSummary>), GitlerError> {
    let identity = Identity::generate()?;
    let fingerprint = identity.fingerprint;
    let endpoint = create_server_endpoint(
        identity.server_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let peer = Peer {
        id: "bench".to_owned(),
        name: "bench".to_owned(),
        address: endpoint.local_addr()?,
        fingerprint,
    };

    let (tx, observer): (
        Option<EventSink>,
        Option<tokio::task::JoinHandle<ObserverSummary>>,
    ) = if with_metrics {
        let (sink, rx) = mpsc::unbounded_channel();
        (Some(sink), Some(spawn_metrics_observer(rx)))
    } else {
        (None, None)
    };

    let output = output_dir.to_path_buf();
    let server_tx = tx.clone();
    let server = tokio::spawn(async move {
        let incoming = endpoint
            .accept()
            .await
            .ok_or(TransferError::EndpointClosed)?;
        let config = bench_connection_config(output);
        handle_connection(incoming, &config, Arc::new(AutoApprove), server_tx.as_ref()).await
    });

    let started = Instant::now();
    let stats = if with_metrics {
        send_files_with_events(paths, &peer, tx.as_ref()).await?
    } else {
        send_files(paths, &peer).await?
    };
    server
        .await
        .map_err(|error| TransferError::ApprovalTask(error.to_string()))??;

    drop(tx);
    let summary = match observer {
        Some(handle) => Some(
            handle
                .await
                .map_err(|error| TransferError::TaskJoin(error.to_string()))?,
        ),
        None => None,
    };
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;

    Ok((elapsed_ms, stats.total_bytes, summary))
}

async fn bench_single_256m(
    root: &Path,
    with_metrics: bool,
) -> Result<ThroughputBenchResult, Box<dyn std::error::Error>> {
    let tag = if with_metrics {
        "single_256m_metrics"
    } else {
        "single_256m"
    };
    let src_dir = root.join(format!("{tag}_src"));
    let out_dir = root.join(format!("{tag}_out"));
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;
    let src_file = src_dir.join("payload.bin");
    write_pattern_file(&src_file, SINGLE_256M_BYTES)?;

    let before = read_udp_rcvbuf_errors();
    let (elapsed_ms, total_bytes, observer) =
        run_loopback_transfer(&[src_file], &out_dir, with_metrics).await?;
    let after = read_udp_rcvbuf_errors();

    let mib_per_sec = (total_bytes as f64 / MIB as f64) / (elapsed_ms / 1_000.0);
    let rcvbuf_note = match (before, after) {
        (Some(b), Some(a)) => format!("RcvbufErr +{}", a.saturating_sub(b)),
        _ => "RcvbufErr n/a".to_owned(),
    };
    let notes = match observer {
        Some(summary) => format!(
            "{rcvbuf_note}, ev={}, samp={}, pk={}",
            summary.events_seen, summary.samples_taken, summary.peak_active_streams
        ),
        None => rcvbuf_note,
    };

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&out_dir);

    Ok(ThroughputBenchResult {
        elapsed_ms,
        mib_per_sec,
        notes,
    })
}

async fn bench_small_files(
    root: &Path,
    label: &str,
    count: usize,
    file_size: usize,
    with_metrics: bool,
) -> Result<FilesBenchResult, Box<dyn std::error::Error>> {
    let src_dir = root.join(format!("{label}_src"));
    let out_dir = root.join(format!("{label}_out"));
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;
    populate_nested_files(&src_dir, count, file_size)?;

    let (elapsed_ms, _, observer) =
        run_loopback_transfer(std::slice::from_ref(&src_dir), &out_dir, with_metrics).await?;
    let files_per_sec = count as f64 / (elapsed_ms / 1_000.0);
    let size_label = format!("{count} x {} KiB", file_size / 1024);
    let notes = match observer {
        Some(summary) => format!(
            "{size_label}, ev={}, saved={}, samp={}",
            summary.events_seen, summary.file_saved_events, summary.samples_taken
        ),
        None => size_label,
    };

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&out_dir);

    Ok(FilesBenchResult {
        elapsed_ms,
        files_per_sec,
        notes,
    })
}

async fn bench_tiny_4k(root: &Path) -> Result<f64, Box<dyn std::error::Error>> {
    let src_dir = root.join("tiny_4k_src");
    let out_dir = root.join("tiny_4k_out");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;
    let src_file = src_dir.join("tiny.bin");
    fs::write(&src_file, vec![0x5A_u8; SMALL_FILE_BYTES])?;

    let (elapsed_ms, _, _) = run_loopback_transfer(&[src_file], &out_dir, false).await?;

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&out_dir);

    Ok(elapsed_ms)
}

async fn bench_dir_walk_2000(root: &Path) -> Result<FilesBenchResult, Box<dyn std::error::Error>> {
    let src_dir = root.join("dir_walk_2000_src");
    fs::create_dir_all(&src_dir)?;
    populate_nested_files(&src_dir, DIR_WALK_FILE_COUNT, 64)?;

    let started = Instant::now();
    let files = collect_files(std::slice::from_ref(&src_dir)).await?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    if files.len() != DIR_WALK_FILE_COUNT {
        return Err(std::io::Error::other(format!(
            "dir_walk_2000 collected {} files, expected {DIR_WALK_FILE_COUNT}",
            files.len()
        ))
        .into());
    }

    let _ = fs::remove_dir_all(&src_dir);

    Ok(FilesBenchResult {
        elapsed_ms,
        files_per_sec: files.len() as f64 / (elapsed_ms / 1_000.0),
        notes: "2000 nested files".to_owned(),
    })
}

async fn bench_concurrent_4_recv(
    root: &Path,
) -> Result<ThroughputBenchResult, Box<dyn std::error::Error>> {
    let src_dir = root.join("concurrent_4_recv_src");
    let out_dir = root.join("concurrent_4_recv_out");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;

    let mut sender_paths = Vec::with_capacity(CONCURRENT_SENDERS);
    for idx in 0..CONCURRENT_SENDERS {
        let path = src_dir.join(format!("sender-{idx}.bin"));
        write_pattern_file(&path, CONCURRENT_FILE_BYTES)?;
        sender_paths.push(path);
    }

    let identity = Identity::generate()?;
    let fingerprint = identity.fingerprint;
    let endpoint = create_server_endpoint(
        identity.server_config,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
    )?;
    let peer = Peer {
        id: "bench-concurrent".to_owned(),
        name: "bench-concurrent".to_owned(),
        address: endpoint.local_addr()?,
        fingerprint,
    };

    let (tx, rx) = mpsc::unbounded_channel();
    let observer = spawn_metrics_observer(rx);

    let output = out_dir.clone();
    let server_tx = tx.clone();
    let server = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        for _ in 0..CONCURRENT_SENDERS {
            let incoming = endpoint
                .accept()
                .await
                .ok_or(TransferError::EndpointClosed)?;
            let config = bench_connection_config(output.clone());
            let task_tx = server_tx.clone();
            tasks.spawn(async move {
                handle_connection(incoming, &config, Arc::new(AutoApprove), Some(&task_tx)).await
            });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.map_err(|error| TransferError::TaskJoin(error.to_string()))??;
        }
        Ok::<(), GitlerError>(())
    });

    let before = read_udp_rcvbuf_errors();
    let started = Instant::now();
    let mut senders = JoinSet::new();
    for path in sender_paths {
        let target = peer.clone();
        let sender_tx = tx.clone();
        senders
            .spawn(async move { send_files_with_events(&[path], &target, Some(&sender_tx)).await });
    }

    let mut total_bytes = 0_u64;
    while let Some(joined) = senders.join_next().await {
        let stats = joined.map_err(|error| TransferError::TaskJoin(error.to_string()))??;
        total_bytes = total_bytes.saturating_add(stats.total_bytes);
    }
    server
        .await
        .map_err(|error| TransferError::ApprovalTask(error.to_string()))??;

    drop(tx);
    let summary = observer
        .await
        .map_err(|error| TransferError::TaskJoin(error.to_string()))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    let after = read_udp_rcvbuf_errors();

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&out_dir);

    let expected_total_ids = CONCURRENT_SENDERS * 2;
    if summary.distinct_transfer_ids != expected_total_ids
        || summary.incoming_approved_ids != CONCURRENT_SENDERS
        || summary.outgoing_approved_ids != CONCURRENT_SENDERS
        || summary.incoming_completed_ids != CONCURRENT_SENDERS
        || summary.outgoing_completed_ids != CONCURRENT_SENDERS
    {
        return Err(std::io::Error::other(format!(
            "concurrent_4_recv transfer_id isolation mismatch: distinct={}/{expected_total_ids}, rx_approved={}, tx_approved={}, rx_completed={}, tx_completed={}, expected_per_side={CONCURRENT_SENDERS}",
            summary.distinct_transfer_ids,
            summary.incoming_approved_ids,
            summary.outgoing_approved_ids,
            summary.incoming_completed_ids,
            summary.outgoing_completed_ids,
        ))
        .into());
    }

    let mib_per_sec = (total_bytes as f64 / MIB as f64) / (elapsed_ms / 1_000.0);
    let rcvbuf_note = match (before, after) {
        (Some(b), Some(a)) => format!("RcvbufErr +{}", a.saturating_sub(b)),
        _ => "RcvbufErr n/a".to_owned(),
    };
    let notes = format!(
        "{CONCURRENT_SENDERS}x{} MiB, ids={}/{expected_total_ids} (rx={},tx={}), ev={}, samp={}, pk={}, {rcvbuf_note}",
        CONCURRENT_FILE_BYTES / MIB as u64,
        summary.distinct_transfer_ids,
        summary.incoming_completed_ids,
        summary.outgoing_completed_ids,
        summary.events_seen,
        summary.samples_taken,
        summary.peak_active_streams
    );

    Ok(ThroughputBenchResult {
        elapsed_ms,
        mib_per_sec,
        notes,
    })
}

#[cfg(target_os = "linux")]
fn read_udp_rcvbuf_errors() -> Option<u64> {
    let content = fs::read_to_string("/proc/net/snmp").ok()?;
    let mut header_index: Option<usize> = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Udp:") {
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if let Some(index) = header_index {
                return fields.get(index)?.parse::<u64>().ok();
            }
            header_index = fields.iter().position(|name| *name == "RcvbufErrors");
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn read_udp_rcvbuf_errors() -> Option<u64> {
    None
}
