//! Empirical loopback transfer benchmark harness for `gitler`.
//!
//! Uses only workspace dependencies (`tokio`, `tempfile`, and `gitler`) to measure baseline
//! throughput, small-file latency, and directory-walk overhead on `/dev/shm` when writable.

use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use gitler::{
    discovery::Peer,
    error::GitlerError,
    path::collect_files,
    security::Identity,
    transfer::{handle_connection, send_files, AutoApprove, ConnectionConfig},
    transport::create_server_endpoint,
};

const MIB: usize = 1024 * 1024;
const SINGLE_256M_BYTES: u64 = 256 * MIB as u64;
const SMALL_FILE_COUNT: usize = 200;
const SMALL_1000_COUNT: usize = 1_000;
const SMALL_FILE_BYTES: usize = 4 * 1024;
const DIR_WALK_FILE_COUNT: usize = 2_000;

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
        "{:<18} {:>12} {:>18} {:>18}",
        "BENCHMARK", "ELAPSED (ms)", "THROUGHPUT", "NOTES"
    );
    println!("{}", "-".repeat(70));

    let single_result = runtime.block_on(bench_single_256m(workspace.path()))?;
    println!(
        "{:<18} {:>12.2} {:>14.2} MiB/s {:>18}",
        "single_256m",
        single_result.elapsed_ms,
        single_result.mib_per_sec,
        single_result.rcvbuf_note
    );

    let small_result = runtime.block_on(bench_small_files(
        workspace.path(),
        "small_200",
        SMALL_FILE_COUNT,
    ))?;
    println!(
        "{:<18} {:>12.2} {:>12.1} files/s {:>18}",
        "small_200", small_result.elapsed_ms, small_result.files_per_sec, "200 x 4 KiB"
    );

    let small_1000_result = runtime.block_on(bench_small_files(
        workspace.path(),
        "small_1000",
        SMALL_1000_COUNT,
    ))?;
    println!(
        "{:<18} {:>12.2} {:>12.1} files/s {:>18}",
        "small_1000", small_1000_result.elapsed_ms, small_1000_result.files_per_sec, "1000 x 4 KiB"
    );

    let tiny_ms = runtime.block_on(bench_tiny_4k(workspace.path()))?;
    println!(
        "{:<18} {:>12.2} {:>18} {:>18}",
        "tiny_4k", tiny_ms, "-", "1 x 4 KiB e2e"
    );

    let walk_result = runtime.block_on(bench_dir_walk_2000(workspace.path()))?;
    println!(
        "{:<18} {:>12.2} {:>12.1} files/s {:>18}",
        "dir_walk_2000", walk_result.elapsed_ms, walk_result.files_per_sec, "2000 nested files"
    );

    Ok(())
}

struct SingleBenchResult {
    elapsed_ms: f64,
    mib_per_sec: f64,
    rcvbuf_note: String,
}

struct FilesBenchResult {
    elapsed_ms: f64,
    files_per_sec: f64,
}

fn choose_temp_base() -> PathBuf {
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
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

async fn run_loopback_transfer(
    paths: &[PathBuf],
    output_dir: &Path,
) -> Result<(f64, u64), GitlerError> {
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

    let output = output_dir.to_path_buf();
    let server = tokio::spawn(async move {
        let incoming = endpoint
            .accept()
            .await
            .ok_or(gitler::transfer::TransferError::EndpointClosed)?;
        let config = ConnectionConfig {
            output,
            max_size: u64::MAX,
            max_total_size: u64::MAX,
            shutdown: None,
        };
        handle_connection(incoming, &config, Arc::new(AutoApprove), None).await
    });

    let started = Instant::now();
    let stats = send_files(paths, &peer).await?;
    server
        .await
        .map_err(|error| gitler::transfer::TransferError::ApprovalTask(error.to_string()))??;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1_000.0;
    Ok((elapsed_ms, stats.total_bytes))
}

async fn bench_single_256m(root: &Path) -> Result<SingleBenchResult, Box<dyn std::error::Error>> {
    let src_dir = root.join("single_256m_src");
    let out_dir = root.join("single_256m_out");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;
    let src_file = src_dir.join("payload.bin");
    write_pattern_file(&src_file, SINGLE_256M_BYTES)?;

    let before = read_udp_rcvbuf_errors();
    let (elapsed_ms, total_bytes) = run_loopback_transfer(&[src_file], &out_dir).await?;
    let after = read_udp_rcvbuf_errors();

    let mib_per_sec = (total_bytes as f64 / MIB as f64) / (elapsed_ms / 1_000.0);
    let rcvbuf_note = match (before, after) {
        (Some(b), Some(a)) => format!("RcvbufErr +{}", a.saturating_sub(b)),
        _ => "RcvbufErr n/a".to_owned(),
    };

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&out_dir);

    Ok(SingleBenchResult {
        elapsed_ms,
        mib_per_sec,
        rcvbuf_note,
    })
}

async fn bench_small_files(
    root: &Path,
    label: &str,
    count: usize,
) -> Result<FilesBenchResult, Box<dyn std::error::Error>> {
    let src_dir = root.join(format!("{label}_src"));
    let out_dir = root.join(format!("{label}_out"));
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;
    populate_nested_files(&src_dir, count, SMALL_FILE_BYTES)?;

    let (elapsed_ms, _) = run_loopback_transfer(std::slice::from_ref(&src_dir), &out_dir).await?;
    let files_per_sec = count as f64 / (elapsed_ms / 1_000.0);

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&out_dir);

    Ok(FilesBenchResult {
        elapsed_ms,
        files_per_sec,
    })
}

async fn bench_tiny_4k(root: &Path) -> Result<f64, Box<dyn std::error::Error>> {
    let src_dir = root.join("tiny_4k_src");
    let out_dir = root.join("tiny_4k_out");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;
    let src_file = src_dir.join("tiny.bin");
    fs::write(&src_file, vec![0x5A_u8; SMALL_FILE_BYTES])?;

    let (elapsed_ms, _) = run_loopback_transfer(&[src_file], &out_dir).await?;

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
    assert_eq!(files.len(), DIR_WALK_FILE_COUNT);

    let _ = fs::remove_dir_all(&src_dir);

    Ok(FilesBenchResult {
        elapsed_ms,
        files_per_sec: files.len() as f64 / (elapsed_ms / 1_000.0),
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
