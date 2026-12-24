//! Pure async QUIC receiver implementation without terminal or progress UI coupling.

use std::{
    collections::HashSet,
    net::SocketAddrV4,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use quinn::Incoming;
use tokio::{
    fs,
    sync::{watch, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tracing::{info, warn};

use crate::{
    discovery::Advertisement,
    error::GitlerError,
    path::{validate_manifest_path, validate_no_prefix_collisions},
    protocol::{
        read_manifest_chunks, read_message, read_stream_kind, write_message, write_status_error,
        ManifestEntry, TransferHeader, TransferResponse, HASH_ALGORITHM, MAX_MANIFEST_FILES,
        STREAM_KIND_BATCH_FILES, STREAM_KIND_SINGLE_FILE, VERSION,
    },
    security::Identity,
    transport::create_server_endpoint,
};

use super::{
    emit, is_shutdown_requested,
    pipeline::{
        receive_large_file, receive_small_file_batch, CompletionTracker, VerifiedDirs,
        BATCH_WORKER_COUNT, MAX_CONCURRENT_LARGE_STREAMS,
    },
    wait_for_shutdown, ApprovalHandler, ApprovalRequest, ConnectionConfig, EventSink,
    ReceiveOptions, TransferError, TransferEvent, TransferStats, CONTROL_TIMEOUT, MANIFEST_TIMEOUT,
    MAX_ACTIVE_TRANSFERS, REJECTION_FLUSH_TIMEOUT,
};

const MAX_CONCURRENT_DATA_STREAMS: usize = MAX_CONCURRENT_LARGE_STREAMS + BATCH_WORKER_COUNT;
const CLOSE_IDLE_TIMEOUT: Duration = Duration::from_millis(10);
const CONNECTION_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Starts a QUIC receiver, advertises it via mDNS, and handles incoming transfers.
///
/// Active connection handlers are tracked in a [`JoinSet`] and receive a shutdown watch signal on
/// Ctrl+C (or when `shutdown` fires `true`), allowing clean `.part` cleanup before exit.
///
/// # Errors
///
/// Returns [`GitlerError`] if creating the output directory, generating the TLS identity, binding
/// the QUIC endpoint, publishing mDNS, listening for Ctrl+C, or (when `options.once` is `true`)
/// handling the single transfer fails.
pub async fn receive_files_with_events(
    options: ReceiveOptions,
    approval: Arc<dyn ApprovalHandler>,
    events: Option<&EventSink>,
    mut external_shutdown: Option<watch::Receiver<bool>>,
) -> Result<(), GitlerError> {
    fs::create_dir_all(&options.output).await?;
    let identity = Identity::generate()?;
    let endpoint = create_server_endpoint(
        identity.server_config,
        SocketAddrV4::new(options.bind, options.port).into(),
    )?;
    let local_address = endpoint.local_addr()?;
    let mut advertisement = Advertisement::publish(
        &options.name,
        local_address.port(),
        identity.fingerprint,
        options.bind,
    )?;

    emit(
        events,
        TransferEvent::ReceiverReady {
            name: options.name,
            output: options.output.clone(),
            port: local_address.port(),
            fingerprint: identity.fingerprint,
            once: options.once,
            max_size: options.max_size,
            max_total_size: options.max_total_size,
            accept_all: options.accept_all,
        },
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if options.once {
        let result = tokio::select! {
            incoming = endpoint.accept() => {
                match incoming {
                    Some(incoming) => {
                        let config = ConnectionConfig {
                            output: options.output.clone(),
                            max_size: options.max_size,
                            max_total_size: options.max_total_size,
                            shutdown: Some(shutdown_rx.clone()),
                        };
                        tokio::select! {
                            res = handle_connection(incoming, &config, approval, events) => res.map(|_| ()),
                            signal = tokio::signal::ctrl_c() => {
                                let _ = shutdown_tx.send(true);
                                signal.map_err(TransferError::Signal)?;
                                Ok(())
                            }
                            () = wait_for_shutdown(&mut external_shutdown) => {
                                let _ = shutdown_tx.send(true);
                                Ok(())
                            }
                        }
                    }
                    None => Err(TransferError::EndpointClosed.into()),
                }
            }
            signal = tokio::signal::ctrl_c() => {
                let _ = shutdown_tx.send(true);
                signal.map_err(TransferError::Signal)?;
                Ok(())
            }
            () = wait_for_shutdown(&mut external_shutdown) => {
                let _ = shutdown_tx.send(true);
                Ok(())
            }
        };
        let _ = shutdown_tx.send(true);
        advertisement.shutdown_async().await;
        endpoint.close(0_u32.into(), b"receiver stopped");
        let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
        return result;
    }

    let permits = Arc::new(Semaphore::new(MAX_ACTIVE_TRANSFERS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let permit = match Arc::clone(&permits).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        incoming.refuse();
                        warn!("refused transfer because receiver is busy");
                        continue;
                    }
                };
                let config = ConnectionConfig {
                    output: options.output.clone(),
                    max_size: options.max_size,
                    max_total_size: options.max_total_size,
                    shutdown: Some(shutdown_rx.clone()),
                };
                let approval = Arc::clone(&approval);
                let events = events.cloned();
                connections.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = handle_connection(
                        incoming,
                        &config,
                        approval,
                        events.as_ref(),
                    )
                    .await
                    {
                        warn!(%error, "incoming transfer failed");
                    }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            signal = tokio::signal::ctrl_c() => {
                signal.map_err(TransferError::Signal)?;
                break;
            }
            () = wait_for_shutdown(&mut external_shutdown) => {
                break;
            }
        }
    }

    let _ = shutdown_tx.send(true);
    endpoint.close(0_u32.into(), b"receiver stopped");
    let drain = timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drain.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    advertisement.shutdown_async().await;
    let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
    Ok(())
}

/// Handles a single incoming QUIC connection from manifest validation through completion.
///
/// # Errors
///
/// Returns [`GitlerError`] if connection setup, manifest validation, approval, destination
/// creation, streaming, shutdown cancellation, or BLAKE3 verification fails.
pub async fn handle_connection(
    incoming: Incoming,
    config: &ConnectionConfig,
    approval: Arc<dyn ApprovalHandler>,
    events: Option<&EventSink>,
) -> Result<TransferStats, GitlerError> {
    let mut shutdown = config.shutdown.clone();
    if is_shutdown_requested(shutdown.as_ref()) {
        incoming.refuse();
        return Err(TransferError::Cancelled.into());
    }

    let connection = tokio::select! {
        result = incoming => result.map_err(TransferError::Connection)?,
        () = wait_for_shutdown(&mut shutdown) => {
            return Err(TransferError::Cancelled.into());
        }
    };
    let remote = connection.remote_address();
    info!(%remote, "QUIC connection established");
    emit(events, TransferEvent::Connected { remote });

    let (mut control_send, mut control_receive) = timeout(CONTROL_TIMEOUT, connection.accept_bi())
        .await
        .map_err(|_| TransferError::Timeout("sender did not open a transfer stream in time"))?
        .map_err(TransferError::Connection)?;
    let header: TransferHeader = timeout(CONTROL_TIMEOUT, read_message(&mut control_receive))
        .await
        .map_err(|_| TransferError::Timeout("sender did not provide transfer header in time"))??;

    if let Err(error) = validate_header(&header, config.max_total_size) {
        reject_control_stream(&mut control_send, &error.to_string()).await;
        return Err(error);
    }

    let expected_files = usize::try_from(header.total_files).ok();
    let manifest = timeout(
        MANIFEST_TIMEOUT,
        read_manifest_chunks(&mut control_receive, expected_files),
    )
    .await
    .map_err(|_| TransferError::Timeout("sender did not finish sending manifest in time"))??;

    if let Err(error) =
        validate_manifest(&header, &manifest, config.max_size, config.max_total_size)
    {
        reject_control_stream(&mut control_send, &error.to_string()).await;
        return Err(error);
    }

    let approval_request = ApprovalRequest {
        remote,
        files: manifest.clone(),
        total_bytes: header.total_bytes,
    };
    let approved = tokio::select! {
        result = approval.approve(&approval_request) => match result {
            Ok(approved) => approved,
            Err(error @ TransferError::NonInteractiveApprovalRequired) => {
                reject_control_stream(&mut control_send, &error.to_string()).await;
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        },
        _ = connection.closed() => {
            return Err(TransferError::Cancelled.into());
        }
        () = wait_for_shutdown(&mut shutdown) => {
            reject_control_stream(&mut control_send, "receiver shutting down").await;
            return Err(TransferError::Cancelled.into());
        }
    };
    if !approved {
        let error = TransferError::Declined;
        reject_control_stream(&mut control_send, &error.to_string()).await;
        return Err(error.into());
    }

    let file_count = manifest.len();
    let total_bytes = header.total_bytes;
    timeout(
        CONTROL_TIMEOUT,
        write_message(
            &mut control_send,
            &TransferResponse::accepted(format!("receiving {file_count} files")),
        ),
    )
    .await
    .map_err(|_| TransferError::Timeout("sender stalled before receiving approval response"))??;
    control_send.finish().map_err(TransferError::ClosedStream)?;
    emit(
        events,
        TransferEvent::Approved {
            file_count,
            total_bytes,
        },
    );

    let started = Instant::now();
    let manifest: Arc<[ManifestEntry]> = Arc::from(manifest);
    let tracker = Arc::new(CompletionTracker::new(file_count));
    let verified_dirs: VerifiedDirs = Arc::new(Mutex::new(HashSet::new()));
    let mut tasks = JoinSet::new();

    let mut accept_open = true;
    loop {
        if tracker.is_complete() && tasks.is_empty() {
            break;
        }
        if !accept_open && tasks.is_empty() {
            return Err(TransferError::EarlyEof.into());
        }

        if tasks.is_empty() {
            let (mut send, mut receive) = tokio::select! {
                accepted = timeout(CONTROL_TIMEOUT, connection.accept_bi()) => {
                    accepted
                        .map_err(|_| TransferError::Timeout("sender did not open a data stream in time"))?
                        .map_err(TransferError::Connection)?
                }
                () = wait_for_shutdown(&mut shutdown) => {
                    return Err(TransferError::Cancelled.into());
                }
            };
            let kind = match timeout(CONTROL_TIMEOUT, read_stream_kind(&mut receive)).await {
                Ok(Ok(kind)) => kind,
                Ok(Err(error)) => {
                    reject_data_stream(&mut send, &error.to_string()).await;
                    return Err(error.into());
                }
                Err(_) => {
                    let error =
                        TransferError::Timeout("sender did not identify data stream kind in time");
                    reject_data_stream(&mut send, &error.to_string()).await;
                    return Err(error.into());
                }
            };
            spawn_stream_handler(
                kind,
                send,
                receive,
                config.output.clone(),
                Arc::clone(&manifest),
                Arc::clone(&tracker),
                Arc::clone(&verified_dirs),
                events.cloned(),
                &mut tasks,
            )
            .await?;
            continue;
        }

        tokio::select! {
            accepted = connection.accept_bi(), if accept_open && tasks.len() < MAX_CONCURRENT_DATA_STREAMS && !tracker.is_complete() => {
                let (mut send, mut receive) = match accepted {
                    Ok(pair) => pair,
                    Err(quinn::ConnectionError::ApplicationClosed(close)) if close.error_code == 0_u32.into() => {
                        accept_open = false;
                        continue;
                    }
                    Err(error) => {
                        tasks.abort_all();
                        return Err(TransferError::Connection(error).into());
                    }
                };
                let kind = match timeout(CONTROL_TIMEOUT, read_stream_kind(&mut receive)).await {
                    Ok(Ok(kind)) => kind,
                    Ok(Err(error)) => {
                        tasks.abort_all();
                        reject_data_stream(&mut send, &error.to_string()).await;
                        return Err(error.into());
                    }
                    Err(_) => {
                        tasks.abort_all();
                        let error = TransferError::Timeout("sender did not identify data stream kind in time");
                        reject_data_stream(&mut send, &error.to_string()).await;
                        return Err(error.into());
                    }
                };
                if let Err(error) = spawn_stream_handler(
                    kind,
                    send,
                    receive,
                    config.output.clone(),
                    Arc::clone(&manifest),
                    Arc::clone(&tracker),
                    Arc::clone(&verified_dirs),
                    events.cloned(),
                    &mut tasks,
                ).await {
                    tasks.abort_all();
                    return Err(error);
                }
            }
            finished = tasks.join_next() => {
                if let Some(result) = finished {
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            tasks.abort_all();
                            return Err(error);
                        }
                        Err(join_error) => {
                            tasks.abort_all();
                            return Err(TransferError::TaskJoin(join_error.to_string()).into());
                        }
                    }
                }
            }
            () = wait_for_shutdown(&mut shutdown) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                connection.close(0_u32.into(), b"receiver shutting down");
                return Err(TransferError::Cancelled.into());
            }
        }
    }

    let stats = TransferStats {
        files: file_count,
        total_bytes,
        elapsed: started.elapsed(),
    };
    let _ = timeout(CONNECTION_CLOSE_TIMEOUT, connection.closed()).await;
    emit(
        events,
        TransferEvent::TransferCompleted {
            files: stats.files,
            total_bytes: stats.total_bytes,
            elapsed: stats.elapsed,
        },
    );
    Ok(stats)
}

async fn reject_control_stream(send: &mut quinn::SendStream, reason: &str) {
    let _ = timeout(
        CONTROL_TIMEOUT,
        write_message(send, &TransferResponse::rejected(reason)),
    )
    .await;
    let _ = send.finish();
    // Wait briefly for the peer to receive the rejection before dropping the Connection.
    let _ = timeout(REJECTION_FLUSH_TIMEOUT, send.stopped()).await;
}

async fn reject_data_stream(send: &mut quinn::SendStream, reason: &str) {
    let _ = timeout(CONTROL_TIMEOUT, write_status_error(send, reason)).await;
    let _ = send.finish();
    // Wait briefly for the peer to receive STATUS_ERROR before dropping the Connection.
    let _ = timeout(REJECTION_FLUSH_TIMEOUT, send.stopped()).await;
}

#[allow(clippy::too_many_arguments)]
async fn spawn_stream_handler(
    kind: u8,
    mut send: quinn::SendStream,
    receive: quinn::RecvStream,
    output: std::path::PathBuf,
    manifest: Arc<[ManifestEntry]>,
    tracker: Arc<CompletionTracker>,
    verified_dirs: VerifiedDirs,
    events: Option<EventSink>,
    tasks: &mut JoinSet<Result<(), GitlerError>>,
) -> Result<(), GitlerError> {
    match kind {
        STREAM_KIND_SINGLE_FILE => {
            tasks.spawn(receive_large_file(
                send,
                receive,
                output,
                manifest,
                tracker,
                verified_dirs,
                events,
            ));
            Ok(())
        }
        STREAM_KIND_BATCH_FILES => {
            tasks.spawn(receive_small_file_batch(
                send,
                receive,
                output,
                manifest,
                tracker,
                verified_dirs,
                events,
            ));
            Ok(())
        }
        other => {
            let error = TransferError::InvalidStreamKind(other);
            reject_data_stream(&mut send, &error.to_string()).await;
            Err(error.into())
        }
    }
}

pub(crate) fn validate_header(
    header: &TransferHeader,
    max_total_size: u64,
) -> Result<(), GitlerError> {
    if header.version != VERSION {
        return Err(TransferError::UnsupportedVersion {
            actual: header.version,
            expected: VERSION,
        }
        .into());
    }
    if header.hash_algorithm != HASH_ALGORITHM {
        return Err(TransferError::UnsupportedHashAlgorithm {
            actual: header.hash_algorithm.clone(),
            expected: HASH_ALGORITHM.to_owned(),
        }
        .into());
    }
    if header.total_files == 0 {
        return Err(TransferError::EmptyManifest.into());
    }
    if header.total_files > MAX_MANIFEST_FILES as u64 {
        return Err(crate::protocol::ProtocolError::TooManyFiles {
            maximum: MAX_MANIFEST_FILES,
        }
        .into());
    }
    if header.total_bytes > max_total_size {
        return Err(TransferError::TotalSizeExceeded {
            actual: header.total_bytes,
            maximum: max_total_size,
        }
        .into());
    }
    Ok(())
}

pub(crate) fn validate_manifest(
    header: &TransferHeader,
    manifest: &[ManifestEntry],
    max_size: u64,
    max_total_size: u64,
) -> Result<(), GitlerError> {
    if manifest.is_empty() {
        return Err(TransferError::EmptyManifest.into());
    }
    if manifest.len() as u64 != header.total_files {
        return Err(TransferError::ManifestCountMismatch {
            header: header.total_files,
            received: manifest.len(),
        }
        .into());
    }

    let mut paths = HashSet::with_capacity(manifest.len());
    let mut sum_bytes: u64 = 0;
    for file in manifest {
        validate_manifest_path(&file.path)?;
        if file.size > max_size {
            return Err(TransferError::FileTooLarge {
                path: file.path.clone(),
            }
            .into());
        }
        if !paths.insert(file.path.as_str()) {
            return Err(TransferError::DuplicateManifestPath {
                path: file.path.clone(),
            }
            .into());
        }
        sum_bytes = sum_bytes
            .checked_add(file.size)
            .ok_or(TransferError::TotalSizeOverflow)?;
        if sum_bytes > max_total_size {
            return Err(TransferError::TotalSizeExceeded {
                actual: sum_bytes,
                maximum: max_total_size,
            }
            .into());
        }
    }

    validate_no_prefix_collisions(&paths)?;

    if sum_bytes != header.total_bytes {
        return Err(TransferError::ManifestSizeMismatch {
            header: header.total_bytes,
            received: sum_bytes,
        }
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddrV4},
        sync::Arc,
        time::Duration,
    };

    use tokio::time::timeout;

    use crate::{
        discovery::Peer,
        protocol::{ManifestEntry, TransferHeader, HASH_ALGORITHM, VERSION},
        security::Identity,
        transfer::{
            pipeline::{PIPELINE_CHUNK_SIZE, SMALL_FILE_THRESHOLD},
            sender::send_files,
            AutoApprove, ConnectionConfig,
        },
        transport::create_server_endpoint,
    };

    use super::{handle_connection, validate_header, validate_manifest};

    fn test_config(output: std::path::PathBuf) -> ConnectionConfig {
        ConnectionConfig {
            output,
            max_size: u64::MAX,
            max_total_size: u64::MAX,
            shutdown: None,
        }
    }

    #[test]
    fn validate_header_should_reject_wrong_hash_algorithm() {
        let header = TransferHeader {
            version: VERSION,
            total_files: 1,
            total_bytes: 10,
            hash_algorithm: "sha256".to_owned(),
        };

        assert!(validate_header(&header, u64::MAX).is_err());
    }

    #[test]
    fn validate_header_should_reject_total_size_over_limit() {
        let header = TransferHeader {
            version: VERSION,
            total_files: 1,
            total_bytes: 101,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };

        assert!(validate_header(&header, 100).is_err());
    }

    #[test]
    fn validate_manifest_should_accept_size_at_limit() {
        let header = TransferHeader {
            version: VERSION,
            total_files: 1,
            total_bytes: 42,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let manifest = vec![ManifestEntry {
            path: "notes.txt".to_owned(),
            size: 42,
        }];

        assert!(validate_manifest(&header, &manifest, 42, 42).is_ok());
    }

    #[test]
    fn validate_manifest_should_reject_size_over_limit() {
        let header = TransferHeader {
            version: VERSION,
            total_files: 1,
            total_bytes: 43,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let manifest = vec![ManifestEntry {
            path: "notes.txt".to_owned(),
            size: 43,
        }];

        assert!(validate_manifest(&header, &manifest, 42, u64::MAX).is_err());
    }

    #[test]
    fn validate_manifest_should_reject_total_over_limit() {
        let header = TransferHeader {
            version: VERSION,
            total_files: 2,
            total_bytes: 100,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let manifest = vec![
            ManifestEntry {
                path: "a.txt".to_owned(),
                size: 60,
            },
            ManifestEntry {
                path: "b.txt".to_owned(),
                size: 40,
            },
        ];

        assert!(validate_manifest(&header, &manifest, 100, 99).is_err());
    }

    #[test]
    fn validate_manifest_should_reject_prefix_collision() {
        let header = TransferHeader {
            version: VERSION,
            total_files: 2,
            total_bytes: 10,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let manifest = vec![
            ManifestEntry {
                path: "foo".to_owned(),
                size: 5,
            },
            ManifestEntry {
                path: "foo/bar".to_owned(),
                size: 5,
            },
        ];

        assert!(validate_manifest(&header, &manifest, 100, 100).is_err());
    }

    #[test]
    fn validate_manifest_should_reject_total_bytes_mismatch() {
        let header = TransferHeader {
            version: VERSION,
            total_files: 1,
            total_bytes: 100,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let manifest = vec![ManifestEntry {
            path: "notes.txt".to_owned(),
            size: 42,
        }];

        assert!(validate_manifest(&header, &manifest, 100, u64::MAX).is_err());
    }

    #[tokio::test]
    async fn quic_transfer_should_preserve_large_multi_chunk_file(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let source_directory = tempfile::tempdir()?;
        let output_directory = tempfile::tempdir()?;
        let source = source_directory.path().join("payload.bin");
        let payload: Vec<u8> = (0..(PIPELINE_CHUNK_SIZE * 2 + 123))
            .map(|index| (index % 251) as u8)
            .collect();
        tokio::fs::write(&source, &payload).await?;

        let identity = Identity::generate()?;
        let fingerprint = identity.fingerprint;
        let endpoint = create_server_endpoint(
            identity.server_config,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let peer = Peer {
            id: "loopback".to_owned(),
            name: "loopback".to_owned(),
            address: endpoint.local_addr()?,
            fingerprint,
        };
        let output = output_directory.path().to_path_buf();
        let server = tokio::spawn(async move {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow::anyhow!("receiver endpoint closed"))?;
            handle_connection(incoming, &test_config(output), Arc::new(AutoApprove), None)
                .await
                .map_err(anyhow::Error::from)
        });

        timeout(Duration::from_secs(10), send_files(&[source], &peer)).await??;
        timeout(Duration::from_secs(10), server).await???;

        assert_eq!(
            tokio::fs::read(output_directory.path().join("payload.bin")).await?,
            payload
        );
        Ok(())
    }

    #[tokio::test]
    async fn quic_transfer_should_batch_small_and_empty_files(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let source_directory = tempfile::tempdir()?;
        let output_directory = tempfile::tempdir()?;
        let batch_dir = source_directory.path().join("batch");
        tokio::fs::create_dir_all(batch_dir.join("sub")).await?;
        tokio::fs::write(batch_dir.join("empty.bin"), b"").await?;
        let small_payload: Vec<u8> = (0..(SMALL_FILE_THRESHOLD as usize - 1))
            .map(|i| (i % 199) as u8)
            .collect();
        tokio::fs::write(batch_dir.join("sub").join("edge.bin"), &small_payload).await?;
        for i in 0..25 {
            tokio::fs::write(batch_dir.join(format!("f-{i:02}.txt")), format!("item-{i}")).await?;
        }

        let identity = Identity::generate()?;
        let fingerprint = identity.fingerprint;
        let endpoint = create_server_endpoint(
            identity.server_config,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let peer = Peer {
            id: "loopback".to_owned(),
            name: "loopback".to_owned(),
            address: endpoint.local_addr()?,
            fingerprint,
        };
        let output = output_directory.path().to_path_buf();
        let server = tokio::spawn(async move {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow::anyhow!("receiver endpoint closed"))?;
            handle_connection(incoming, &test_config(output), Arc::new(AutoApprove), None)
                .await
                .map_err(anyhow::Error::from)
        });

        let stats = timeout(Duration::from_secs(10), send_files(&[batch_dir], &peer)).await??;
        timeout(Duration::from_secs(10), server).await???;

        assert_eq!(stats.files, 27);
        assert_eq!(
            tokio::fs::read(output_directory.path().join("batch/empty.bin")).await?,
            Vec::<u8>::new()
        );
        assert_eq!(
            tokio::fs::read(output_directory.path().join("batch/sub/edge.bin")).await?,
            small_payload
        );
        assert_eq!(
            tokio::fs::read_to_string(output_directory.path().join("batch/f-24.txt")).await?,
            "item-24"
        );
        Ok(())
    }

    #[tokio::test]
    async fn quic_transfer_should_handle_mixed_large_and_small_files(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let source_directory = tempfile::tempdir()?;
        let output_directory = tempfile::tempdir()?;
        let root = source_directory.path().join("mixed");
        tokio::fs::create_dir_all(&root).await?;
        let large_payload = vec![0x42_u8; SMALL_FILE_THRESHOLD as usize + 512];
        tokio::fs::write(root.join("big.bin"), &large_payload).await?;
        tokio::fs::write(root.join("tiny.txt"), b"hello").await?;

        let identity = Identity::generate()?;
        let fingerprint = identity.fingerprint;
        let endpoint = create_server_endpoint(
            identity.server_config,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let peer = Peer {
            id: "loopback".to_owned(),
            name: "loopback".to_owned(),
            address: endpoint.local_addr()?,
            fingerprint,
        };
        let output = output_directory.path().to_path_buf();
        let server = tokio::spawn(async move {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow::anyhow!("receiver endpoint closed"))?;
            handle_connection(incoming, &test_config(output), Arc::new(AutoApprove), None)
                .await
                .map_err(anyhow::Error::from)
        });

        let stats = timeout(Duration::from_secs(10), send_files(&[root], &peer)).await??;
        timeout(Duration::from_secs(10), server).await???;

        assert_eq!(stats.files, 2);
        assert_eq!(
            tokio::fs::read(output_directory.path().join("mixed/big.bin")).await?,
            large_payload
        );
        assert_eq!(
            tokio::fs::read(output_directory.path().join("mixed/tiny.txt")).await?,
            b"hello"
        );
        Ok(())
    }
}
