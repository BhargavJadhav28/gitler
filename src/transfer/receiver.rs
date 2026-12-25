//! Pure async QUIC receiver implementation without terminal or progress UI coupling.

use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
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
    emit_terminal_error, emit_with, is_shutdown_requested, next_transfer_id,
    pipeline::{
        receive_large_file, receive_small_file_batch, ActiveWriterTracker, CompletionTracker,
        VerifiedDirs, BATCH_WORKER_COUNT, MAX_CONCURRENT_LARGE_STREAMS,
    },
    run_cancellable_timeout, wait_for_shutdown, wait_for_termination_signal, ApprovalHandler,
    ApprovalRequest, ConnectionConfig, EventSink, ReceiveOptions, TransferError, TransferEvent,
    TransferId, TransferMetrics, TransferStats, CONTROL_TIMEOUT, MANIFEST_TIMEOUT,
    MAX_ACTIVE_TRANSFERS, REJECTION_FLUSH_TIMEOUT,
};

const MAX_CONCURRENT_DATA_STREAMS: usize = MAX_CONCURRENT_LARGE_STREAMS + BATCH_WORKER_COUNT;
const CLOSE_IDLE_TIMEOUT: Duration = Duration::from_millis(10);
const CONNECTION_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const STREAM_DRAIN_TIMEOUT: Duration = Duration::from_millis(1500);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Starts a QUIC receiver, advertises it via mDNS, and handles incoming transfers.
///
/// Active connection handlers are tracked in a [`JoinSet`] and receive a shutdown watch signal on
/// `SIGINT`/`SIGTERM` (or when `external_shutdown` fires `true`), allowing clean commit settlement
/// and `.part` cleanup before exit.
///
/// # Errors
///
/// Returns [`GitlerError`] if creating the output directory, generating the TLS identity, binding
/// the QUIC endpoint, publishing mDNS, waiting for active connections to settle during shutdown,
/// or (when `options.once` is `true`) handling the single transfer fails.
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

    emit_with(events, || TransferEvent::ReceiverReady {
        name: options.name,
        output: options.output.clone(),
        bind: options.bind,
        port: local_address.port(),
        local_addresses: local_addresses_for_bind(options.bind),
        fingerprint: identity.fingerprint,
        once: options.once,
        max_size: options.max_size,
        max_total_size: options.max_total_size,
        accept_all: options.accept_all,
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut term_signal = std::pin::pin!(wait_for_termination_signal());

    if options.once {
        let result = tokio::select! {
            biased;
            () = &mut term_signal => {
                let _ = shutdown_tx.send(true);
                Ok(())
            }
            () = wait_for_shutdown(&mut external_shutdown) => {
                let _ = shutdown_tx.send(true);
                Ok(())
            }
            incoming = endpoint.accept() => {
                match incoming {
                    Some(incoming) => {
                        let config = ConnectionConfig {
                            output: options.output.clone(),
                            max_size: options.max_size,
                            max_total_size: options.max_total_size,
                            approval_timeout: options.approval_timeout,
                            shutdown: Some(shutdown_rx.clone()),
                        };
                        let mut conn_fut = std::pin::pin!(handle_connection(
                            incoming,
                            &config,
                            approval,
                            events,
                        ));
                        enum OnceStop {
                            Finished(Result<(), GitlerError>),
                            Cancelled,
                        }
                        let stop = tokio::select! {
                            biased;
                            () = &mut term_signal => {
                                let _ = shutdown_tx.send(true);
                                OnceStop::Cancelled
                            }
                            () = wait_for_shutdown(&mut external_shutdown) => {
                                let _ = shutdown_tx.send(true);
                                OnceStop::Cancelled
                            }
                            res = &mut conn_fut => OnceStop::Finished(res.map(|_| ())),
                        };
                        match stop {
                            OnceStop::Finished(res) => res,
                            OnceStop::Cancelled => {
                                match timeout(SHUTDOWN_DRAIN_TIMEOUT, &mut conn_fut).await {
                                    Ok(Ok(_))
                                    | Ok(Err(GitlerError::Transfer(TransferError::Cancelled))) => {
                                        Ok(())
                                    }
                                    Ok(Err(error)) => Err(error),
                                    Err(_) => Err(TransferError::Cancelled.into()),
                                }
                            }
                        }
                    }
                    None => Err(TransferError::EndpointClosed.into()),
                }
            }
        };
        let _ = shutdown_tx.send(true);
        endpoint.close(0_u32.into(), b"receiver stopped");
        advertisement.shutdown_async().await;
        let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
        return result;
    }

    let permits = Arc::new(Semaphore::new(MAX_ACTIVE_TRANSFERS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = &mut term_signal => {
                break;
            }
            () = wait_for_shutdown(&mut external_shutdown) => {
                break;
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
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
                    approval_timeout: options.approval_timeout,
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
        }
    }

    let _ = shutdown_tx.send(true);
    endpoint.close(0_u32.into(), b"receiver stopped");
    let drain = timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    let drain_timed_out = drain.is_err();
    if drain_timed_out {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    advertisement.shutdown_async().await;
    let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
    if drain_timed_out {
        return Err(TransferError::Cancelled.into());
    }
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
    let transfer_id = next_transfer_id();
    let metrics = Arc::new(TransferMetrics::new());
    let result = handle_connection_inner(
        transfer_id,
        incoming,
        config,
        approval,
        events,
        Arc::clone(&metrics),
    )
    .await;
    match &result {
        Ok(stats) => {
            emit_with(events, || TransferEvent::TransferCompleted {
                transfer_id,
                outgoing: false,
                files: stats.files,
                total_bytes: stats.total_bytes,
                elapsed: stats.elapsed,
            });
        }
        Err(error) => {
            let files_committed = metrics.snapshot().files_committed;
            emit_terminal_error(events, transfer_id, false, files_committed, error);
        }
    }
    result
}

async fn handle_connection_inner(
    transfer_id: TransferId,
    incoming: Incoming,
    config: &ConnectionConfig,
    approval: Arc<dyn ApprovalHandler>,
    events: Option<&EventSink>,
    metrics: Arc<TransferMetrics>,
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
    info!(%remote, transfer_id, "QUIC connection established");
    emit_with(events, || TransferEvent::Connected {
        transfer_id,
        remote,
    });
    emit_with(events, || TransferEvent::Negotiating {
        transfer_id,
        remote,
    });

    let (mut control_send, mut control_receive) = match run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "sender did not open a transfer stream in time",
        &mut shutdown,
        connection.accept_bi(),
    )
    .await
    {
        Ok(pair) => pair,
        Err(TransferError::Cancelled) => {
            connection.close(0_u32.into(), b"receiver shutting down");
            return Err(TransferError::Cancelled.into());
        }
        Err(error) => return Err(error.into()),
    };
    let header: TransferHeader = match run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "sender did not provide transfer header in time",
        &mut shutdown,
        read_message(&mut control_receive),
    )
    .await
    {
        Ok(header) => header,
        Err(TransferError::Cancelled) => {
            connection.close(0_u32.into(), b"receiver shutting down");
            return Err(TransferError::Cancelled.into());
        }
        Err(error) => return Err(error.into()),
    };

    if let Err(error) = validate_header(&header, config.max_total_size) {
        reject_control_stream(&mut control_send, &error.to_string()).await;
        return Err(error);
    }

    let expected_files = usize::try_from(header.total_files).ok();
    let manifest = match run_cancellable_timeout(
        MANIFEST_TIMEOUT,
        "sender did not finish sending manifest in time",
        &mut shutdown,
        read_manifest_chunks(&mut control_receive, expected_files),
    )
    .await
    {
        Ok(manifest) => manifest,
        Err(TransferError::Cancelled) => {
            connection.close(0_u32.into(), b"receiver shutting down");
            return Err(TransferError::Cancelled.into());
        }
        Err(error) => return Err(error.into()),
    };

    if let Err(error) =
        validate_manifest(&header, &manifest, config.max_size, config.max_total_size)
    {
        reject_control_stream(&mut control_send, &error.to_string()).await;
        return Err(error);
    }

    let file_count = manifest.len();
    let total_bytes = header.total_bytes;
    let manifest: Arc<[ManifestEntry]> = Arc::from(manifest);
    let approval_request = ApprovalRequest {
        transfer_id,
        remote,
        files: Arc::clone(&manifest),
        total_bytes,
    };
    emit_with(events, || TransferEvent::AwaitingApproval {
        transfer_id,
        remote,
        file_count,
        total_bytes,
        outgoing: false,
    });
    let approved = tokio::select! {
        result = approval.approve(&approval_request) => match result {
            Ok(approved) => approved,
            Err(error @ TransferError::NonInteractiveApprovalRequired) => {
                reject_control_stream(&mut control_send, &error.to_string()).await;
                return Err(error.into());
            }
            Err(error) => return Err(error.into()),
        },
        () = async {
            match config.approval_timeout {
                Some(limit) => tokio::time::sleep(limit).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            let error = TransferError::Timeout("receiver approval timed out");
            reject_control_stream(&mut control_send, &error.to_string()).await;
            return Err(error.into());
        }
        _ = connection.closed() => {
            return Err(TransferError::Cancelled.into());
        }
        () = wait_for_shutdown(&mut shutdown) => {
            reject_control_stream_shutdown(&mut control_send, "receiver shutting down").await;
            connection.close(0_u32.into(), b"receiver shutting down");
            return Err(TransferError::Cancelled.into());
        }
    };
    if !approved {
        let error = TransferError::Declined;
        reject_control_stream(&mut control_send, &error.to_string()).await;
        return Err(error.into());
    }

    match run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "sender stalled before receiving approval response",
        &mut shutdown,
        write_message(
            &mut control_send,
            &TransferResponse::accepted(format!("receiving {file_count} files")),
        ),
    )
    .await
    {
        Ok(()) => {}
        Err(TransferError::Cancelled) => {
            connection.close(0_u32.into(), b"receiver shutting down");
            return Err(TransferError::Cancelled.into());
        }
        Err(error) => return Err(error.into()),
    }
    control_send.finish().map_err(TransferError::ClosedStream)?;
    emit_with(events, || TransferEvent::Approved {
        transfer_id,
        file_count,
        total_bytes,
        outgoing: false,
        metrics: Arc::clone(&metrics),
        manifest: Arc::clone(&manifest),
    });

    let started = Instant::now();
    let observe_metrics = events.is_some();
    let tracker = Arc::new(CompletionTracker::new(file_count));
    let verified_dirs: VerifiedDirs = Arc::new(Mutex::new(HashSet::new()));
    let writers = ActiveWriterTracker::new();
    let stream_cancel = Arc::new(AtomicBool::new(false));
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
            let (mut send, mut receive) = match run_cancellable_timeout(
                CONTROL_TIMEOUT,
                "sender did not open a data stream in time",
                &mut shutdown,
                connection.accept_bi(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(TransferError::Cancelled) => {
                    stream_cancel.store(true, Ordering::Release);
                    connection.close(0_u32.into(), b"receiver shutting down");
                    return Err(TransferError::Cancelled.into());
                }
                Err(error) => return Err(error.into()),
            };
            let kind = match run_cancellable_timeout(
                CONTROL_TIMEOUT,
                "sender did not identify data stream kind in time",
                &mut shutdown,
                read_stream_kind(&mut receive),
            )
            .await
            {
                Ok(kind) => kind,
                Err(TransferError::Cancelled) => {
                    stream_cancel.store(true, Ordering::Release);
                    connection.close(0_u32.into(), b"receiver shutting down");
                    return Err(TransferError::Cancelled.into());
                }
                Err(error) => {
                    reject_data_stream(&mut send, &error.to_string()).await;
                    return Err(error.into());
                }
            };
            spawn_stream_handler(
                transfer_id,
                kind,
                send,
                receive,
                config.output.clone(),
                Arc::clone(&manifest),
                Arc::clone(&tracker),
                Arc::clone(&verified_dirs),
                observe_metrics.then(|| Arc::clone(&metrics)),
                events.cloned(),
                Arc::clone(&writers),
                Arc::clone(&stream_cancel),
                shutdown.clone(),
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
                        cancel_and_drain_streams(
                            &stream_cancel,
                            &connection,
                            &writers,
                            &mut tasks,
                            1,
                            b"transfer failed",
                        )
                        .await;
                        return Err(TransferError::Connection(error).into());
                    }
                };
                let kind = match run_cancellable_timeout(
                    CONTROL_TIMEOUT,
                    "sender did not identify data stream kind in time",
                    &mut shutdown,
                    read_stream_kind(&mut receive),
                )
                .await
                {
                    Ok(kind) => kind,
                    Err(TransferError::Cancelled) => {
                        cancel_and_drain_streams(
                            &stream_cancel,
                            &connection,
                            &writers,
                            &mut tasks,
                            0,
                            b"receiver shutting down",
                        )
                        .await;
                        return Err(TransferError::Cancelled.into());
                    }
                    Err(error) => {
                        stream_cancel.store(true, Ordering::Release);
                        reject_data_stream(&mut send, &error.to_string()).await;
                        cancel_and_drain_streams(
                            &stream_cancel,
                            &connection,
                            &writers,
                            &mut tasks,
                            1,
                            b"transfer failed",
                        )
                        .await;
                        return Err(error.into());
                    }
                };
                if let Err(error) = spawn_stream_handler(
                    transfer_id,
                    kind,
                    send,
                    receive,
                    config.output.clone(),
                    Arc::clone(&manifest),
                    Arc::clone(&tracker),
                    Arc::clone(&verified_dirs),
                    observe_metrics.then(|| Arc::clone(&metrics)),
                    events.cloned(),
                    Arc::clone(&writers),
                    Arc::clone(&stream_cancel),
                    shutdown.clone(),
                    &mut tasks,
                ).await {
                    cancel_and_drain_streams(
                        &stream_cancel,
                        &connection,
                        &writers,
                        &mut tasks,
                        1,
                        b"transfer failed",
                    )
                    .await;
                    return Err(error);
                }
            }
            finished = tasks.join_next() => {
                if let Some(result) = finished {
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            let (code, reason): (u32, &[u8]) =
                                if matches!(error, GitlerError::Transfer(TransferError::Cancelled))
                                {
                                    (0, b"receiver shutting down")
                                } else {
                                    (1, b"transfer failed")
                                };
                            cancel_and_drain_streams(
                                &stream_cancel,
                                &connection,
                                &writers,
                                &mut tasks,
                                code,
                                reason,
                            )
                            .await;
                            return Err(error);
                        }
                        Err(join_error) => {
                            cancel_and_drain_streams(
                                &stream_cancel,
                                &connection,
                                &writers,
                                &mut tasks,
                                1,
                                b"transfer failed",
                            )
                            .await;
                            return Err(TransferError::TaskJoin(join_error.to_string()).into());
                        }
                    }
                }
            }
            () = wait_for_shutdown(&mut shutdown) => {
                cancel_and_drain_streams(
                    &stream_cancel,
                    &connection,
                    &writers,
                    &mut tasks,
                    0,
                    b"receiver shutting down",
                )
                .await;
                return Err(TransferError::Cancelled.into());
            }
        }
    }

    emit_with(events, || TransferEvent::Finalizing {
        transfer_id,
        outgoing: false,
    });
    let stats = TransferStats {
        files: file_count,
        total_bytes,
        elapsed: started.elapsed(),
    };
    let _ = timeout(CONNECTION_CLOSE_TIMEOUT, connection.closed()).await;
    Ok(stats)
}

async fn cancel_and_drain_streams(
    stream_cancel: &AtomicBool,
    connection: &quinn::Connection,
    writers: &ActiveWriterTracker,
    tasks: &mut JoinSet<Result<(), GitlerError>>,
    error_code: u32,
    reason: &[u8],
) {
    stream_cancel.store(true, Ordering::Release);
    connection.close(error_code.into(), reason);
    let drained = timeout(STREAM_DRAIN_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        abort_and_drain(tasks).await;
    }
    // Wait for every in-flight blocking disk commit or `.part` unlink before terminal accounting.
    writers.wait_all_settled().await;
}

async fn abort_and_drain(tasks: &mut JoinSet<Result<(), GitlerError>>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

pub(crate) fn local_addresses_for_bind(bind: Ipv4Addr) -> Vec<Ipv4Addr> {
    if !bind.is_unspecified() {
        return vec![bind];
    }
    crate::discovery::local_ipv4_candidates()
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

async fn reject_control_stream_shutdown(send: &mut quinn::SendStream, reason: &str) {
    // Bound both the write and flush so shutdown drain completes promptly even if the peer stalls.
    let _ = timeout(
        REJECTION_FLUSH_TIMEOUT,
        write_message(send, &TransferResponse::rejected(reason)),
    )
    .await;
    let _ = send.finish();
    let _ = timeout(REJECTION_FLUSH_TIMEOUT, send.stopped()).await;
}

async fn reject_data_stream(send: &mut quinn::SendStream, reason: &str) {
    let _ = timeout(CONTROL_TIMEOUT, write_status_error(send, reason)).await;
    let _ = send.finish();
    // Wait briefly for the peer to receive STATUS_ERROR before dropping the Connection.
    let _ = timeout(REJECTION_FLUSH_TIMEOUT, send.stopped()).await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper forwards per-connection context into spawned stream tasks"
)]
async fn spawn_stream_handler(
    transfer_id: TransferId,
    kind: u8,
    mut send: quinn::SendStream,
    receive: quinn::RecvStream,
    output: std::path::PathBuf,
    manifest: Arc<[ManifestEntry]>,
    tracker: Arc<CompletionTracker>,
    verified_dirs: VerifiedDirs,
    metrics: Option<Arc<TransferMetrics>>,
    events: Option<EventSink>,
    writers: Arc<ActiveWriterTracker>,
    cancel_flag: Arc<AtomicBool>,
    shutdown: Option<watch::Receiver<bool>>,
    tasks: &mut JoinSet<Result<(), GitlerError>>,
) -> Result<(), GitlerError> {
    match kind {
        STREAM_KIND_SINGLE_FILE => {
            tasks.spawn(receive_large_file(
                transfer_id,
                send,
                receive,
                output,
                manifest,
                tracker,
                verified_dirs,
                metrics,
                events,
                writers,
                cancel_flag,
                shutdown,
            ));
            Ok(())
        }
        STREAM_KIND_BATCH_FILES => {
            tasks.spawn(receive_small_file_batch(
                transfer_id,
                send,
                receive,
                output,
                manifest,
                tracker,
                verified_dirs,
                metrics,
                events,
                writers,
                cancel_flag,
                shutdown,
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
        collections::HashSet,
        net::{Ipv4Addr, SocketAddrV4},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        time::Duration,
    };

    use bytes::Bytes;
    use tokio::{
        sync::{mpsc, watch, Notify},
        time::timeout,
    };

    use crate::{
        discovery::Peer,
        protocol::{ManifestEntry, TransferHeader, HASH_ALGORITHM, VERSION},
        security::Identity,
        transfer::{
            pipeline::{
                write_verified_batch, CompletionTracker, VerifiedDirs, VerifiedFile,
                PIPELINE_CHUNK_SIZE, SMALL_FILE_THRESHOLD,
            },
            sender::send_files,
            ApprovalFuture, ApprovalHandler, ApprovalRequest, AutoApprove, ConnectionConfig,
            ReceiveOptions, TransferError, TransferEvent, TransferMetrics,
        },
        transport::create_server_endpoint,
    };

    use super::{
        handle_connection, local_addresses_for_bind, receive_files_with_events, validate_header,
        validate_manifest,
    };

    #[test]
    fn local_addresses_for_bind_should_return_explicit_or_ranked_candidates() {
        assert_eq!(
            local_addresses_for_bind(Ipv4Addr::LOCALHOST),
            vec![Ipv4Addr::LOCALHOST]
        );
        let addrs = local_addresses_for_bind(Ipv4Addr::UNSPECIFIED);
        assert_eq!(addrs, crate::discovery::local_ipv4_candidates());
        for ip in &addrs {
            assert!(!ip.is_loopback());
            assert!(!ip.is_unspecified());
            assert!(!ip.is_multicast());
        }
    }

    fn test_config(output: std::path::PathBuf) -> ConnectionConfig {
        ConnectionConfig {
            output,
            max_size: u64::MAX,
            max_total_size: u64::MAX,
            approval_timeout: Some(crate::transfer::APPROVAL_TIMEOUT),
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

    #[tokio::test]
    async fn receive_once_should_emit_transfer_cancelled_during_pending_approval(
    ) -> Result<(), Box<dyn std::error::Error>> {
        struct PendingApproval {
            entered: Arc<Notify>,
        }

        impl ApprovalHandler for PendingApproval {
            fn approve<'a>(&'a self, _request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
                let entered = Arc::clone(&self.entered);
                Box::pin(async move {
                    entered.notify_one();
                    std::future::pending::<Result<bool, TransferError>>().await
                })
            }
        }

        let source_directory = tempfile::tempdir()?;
        let output_directory = tempfile::tempdir()?;
        let source = source_directory.path().join("hello.txt");
        tokio::fs::write(&source, b"pending-approval").await?;

        let entered = Arc::new(Notify::new());
        let approval = Arc::new(PendingApproval {
            entered: Arc::clone(&entered),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let options = ReceiveOptions {
            output: output_directory.path().to_path_buf(),
            name: "once-cancel-test".to_owned(),
            once: true,
            max_size: u64::MAX,
            max_total_size: u64::MAX,
            accept_all: false,
            bind: Ipv4Addr::LOCALHOST,
            port: 0,
            approval_timeout: Some(Duration::from_secs(30)),
        };

        let receiver_task = tokio::spawn(async move {
            receive_files_with_events(options, approval, Some(&event_tx), Some(shutdown_rx)).await
        });

        let (port, fingerprint) = timeout(Duration::from_secs(10), async {
            loop {
                match event_rx.recv().await {
                    Some(TransferEvent::ReceiverReady {
                        port, fingerprint, ..
                    }) => {
                        break Ok::<_, Box<dyn std::error::Error + Send + Sync>>((
                            port,
                            fingerprint,
                        ))
                    }
                    Some(_) => continue,
                    None => break Err("event channel closed before ReceiverReady".into()),
                }
            }
        })
        .await?
        .map_err(|error| std::io::Error::other(error.to_string()))?;

        let peer = Peer {
            id: hex::encode(&fingerprint[..6]),
            name: "once-cancel-test".to_owned(),
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into(),
            fingerprint,
        };
        let sender_task = tokio::spawn(async move { send_files(&[source], &peer).await });

        timeout(Duration::from_secs(10), entered.notified()).await?;
        let _ = shutdown_tx.send(true);

        let receiver_result = timeout(Duration::from_secs(10), receiver_task).await??;
        assert!(receiver_result.is_ok());
        let _ = timeout(Duration::from_secs(10), sender_task).await;

        let mut saw_cancelled = false;
        while let Ok(event) = event_rx.try_recv() {
            if matches!(
                event,
                TransferEvent::TransferCancelled {
                    outgoing: false,
                    files_committed: 0,
                    ..
                }
            ) {
                saw_cancelled = true;
            }
        }
        assert!(saw_cancelled, "expected TransferCancelled event");
        Ok(())
    }

    #[test]
    fn write_verified_batch_should_stop_queued_commits_when_cancelled(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let output_directory = tempfile::tempdir()?;
        let manifest: Arc<[ManifestEntry]> = Arc::from(vec![
            ManifestEntry {
                path: "a.txt".to_owned(),
                size: 3,
            },
            ManifestEntry {
                path: "b.txt".to_owned(),
                size: 3,
            },
        ]);
        let tracker = Arc::new(CompletionTracker::new(manifest.len()));
        let verified_dirs: VerifiedDirs = Arc::new(Mutex::new(HashSet::new()));
        let metrics = Arc::new(TransferMetrics::new());
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (write_tx, write_rx) = mpsc::channel::<VerifiedFile>(4);

        write_tx.try_send(VerifiedFile {
            index: 0,
            payload: Bytes::from_static(b"aaa"),
        })?;
        write_tx.try_send(VerifiedFile {
            index: 1,
            payload: Bytes::from_static(b"bbb"),
        })?;
        drop(write_tx);

        // Set cancellation after items are already queued in the writer channel.
        cancel_flag.store(true, Ordering::Release);

        write_verified_batch(
            1,
            write_rx,
            output_directory.path().to_path_buf(),
            manifest,
            Arc::clone(&tracker),
            verified_dirs,
            Some(Arc::clone(&metrics)),
            None,
            cancel_flag,
        )?;

        let snap = metrics.snapshot();
        assert_eq!(snap.files_committed, 0);
        assert_eq!(snap.bytes_committed, 0);
        assert!(!tracker.is_complete());
        assert!(std::fs::read_dir(output_directory.path())?.next().is_none());
        Ok(())
    }
}
