//! Pure async QUIC sender implementation without terminal or progress UI coupling.

use std::{
    cmp,
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{sync::watch, task::JoinSet, time::timeout};

use crate::{
    discovery::Peer,
    error::GitlerError,
    path::{collect_files, SendFile},
    protocol::{
        read_message, write_manifest_chunks, write_message, ManifestEntry, TransferHeader,
        TransferResponse, HASH_ALGORITHM, VERSION,
    },
    security::pinned_client_config,
    transport::create_client_endpoint,
};

use super::{
    emit_terminal_error, emit_with, is_shutdown_requested, next_transfer_id,
    pipeline::{
        send_large_file, send_small_file_batch, BATCH_WORKER_COUNT, MAX_CONCURRENT_LARGE_STREAMS,
        SMALL_FILE_THRESHOLD,
    },
    run_cancellable_timeout, wait_for_shutdown, EventSink, TransferError, TransferEvent,
    TransferId, TransferMetrics, TransferStats, APPROVAL_TIMEOUT, CONTROL_TIMEOUT,
    MANIFEST_TIMEOUT,
};

const CLOSE_IDLE_TIMEOUT: Duration = Duration::from_millis(10);

/// Sends `paths` to `peer` over a pinned QUIC connection without emitting UI events.
///
/// # Errors
///
/// Returns [`GitlerError`] if file collection, TLS pinning, QUIC connection, negotiation,
/// streaming, or receiver verification fails.
pub async fn send_files(paths: &[PathBuf], peer: &Peer) -> Result<TransferStats, GitlerError> {
    send_files_with_events(paths, peer, None).await
}

/// Sends `paths` to `peer` over a pinned QUIC connection, emitting [`TransferEvent`] updates.
///
/// # Errors
///
/// Returns [`GitlerError`] if file collection, TLS pinning, QUIC connection, negotiation,
/// streaming, or receiver verification fails.
pub async fn send_files_with_events(
    paths: &[PathBuf],
    peer: &Peer,
    events: Option<&EventSink>,
) -> Result<TransferStats, GitlerError> {
    let files = collect_files(paths).await?;
    send_collected_files_with_events(files, peer, events, None).await
}

/// Sends already-collected `files` to `peer`, avoiding a second directory walk.
///
/// When `cancel` fires `true`, the sender closes the QUIC connection with application error code
/// `2` (`"sender cancelled"`), waits briefly for the close frame to flush, and returns
/// [`TransferError::Cancelled`].
///
/// # Errors
///
/// Returns [`GitlerError`] if TLS pinning, QUIC connection, negotiation, streaming, cancellation,
/// or receiver verification fails.
pub async fn send_collected_files_with_events(
    files: Vec<SendFile>,
    peer: &Peer,
    events: Option<&EventSink>,
    cancel: Option<watch::Receiver<bool>>,
) -> Result<TransferStats, GitlerError> {
    let transfer_id = next_transfer_id();
    let metrics = Arc::new(TransferMetrics::new());
    let result = send_collected_inner(
        transfer_id,
        files,
        peer,
        events,
        cancel,
        Arc::clone(&metrics),
    )
    .await;
    match &result {
        Ok(stats) => {
            emit_with(events, || TransferEvent::TransferCompleted {
                transfer_id,
                outgoing: true,
                files: stats.files,
                total_bytes: stats.total_bytes,
                elapsed: stats.elapsed,
            });
        }
        Err(error) => {
            let files_committed = metrics.snapshot().files_committed;
            emit_terminal_error(events, transfer_id, true, files_committed, error);
        }
    }
    result
}

async fn send_collected_inner(
    transfer_id: TransferId,
    files: Vec<SendFile>,
    peer: &Peer,
    events: Option<&EventSink>,
    mut cancel: Option<watch::Receiver<bool>>,
    metrics: Arc<TransferMetrics>,
) -> Result<TransferStats, GitlerError> {
    if is_shutdown_requested(cancel.as_ref()) {
        return Err(TransferError::Cancelled.into());
    }
    let total_bytes = files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.size)
            .ok_or(TransferError::TotalSizeOverflow)
    })?;
    let file_count = files.len();
    let header = TransferHeader {
        version: VERSION,
        total_files: file_count as u64,
        total_bytes,
        hash_algorithm: HASH_ALGORITHM.to_owned(),
    };
    let manifest: Arc<[ManifestEntry]> = files
        .iter()
        .map(|file| ManifestEntry {
            path: file.relative_path.clone(),
            size: file.size,
        })
        .collect();

    emit_with(events, || TransferEvent::Prepared {
        transfer_id,
        file_count,
        total_bytes,
        peer_name: peer.name.clone(),
        peer_id: peer.id.clone(),
        peer_fingerprint: peer.fingerprint,
        manifest: Arc::clone(&manifest),
    });
    emit_with(events, || TransferEvent::Connecting {
        transfer_id,
        address: peer.address,
    });

    let client_config = pinned_client_config(peer.fingerprint)?;
    let endpoint = create_client_endpoint(
        client_config,
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into(),
    )?;
    let connecting = endpoint
        .connect(peer.address, "gitler.local")
        .map_err(TransferError::Connect)?;
    let connection = tokio::select! {
        result = connecting => result.map_err(|source| TransferError::ConnectPeer {
            peer_name: peer.name.clone(),
            address: peer.address,
            source,
        })?,
        () = wait_for_shutdown(&mut cancel) => {
            endpoint.close(2_u32.into(), b"sender cancelled");
            let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
            return Err(TransferError::Cancelled.into());
        }
    };
    emit_with(events, || TransferEvent::Connected {
        transfer_id,
        remote: peer.address,
    });
    emit_with(events, || TransferEvent::Negotiating {
        transfer_id,
        remote: peer.address,
    });

    let (mut control_send, mut control_receive) = match run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "receiver did not accept control stream in time",
        &mut cancel,
        connection.open_bi(),
    )
    .await
    {
        Ok(pair) => pair,
        Err(TransferError::Cancelled) => return cancel_sender(&connection, &endpoint).await,
        Err(error) => return Err(error.into()),
    };
    match run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "receiver stalled before accepting transfer header",
        &mut cancel,
        write_message(&mut control_send, &header),
    )
    .await
    {
        Ok(()) => {}
        Err(TransferError::Cancelled) => return cancel_sender(&connection, &endpoint).await,
        Err(error) => return Err(error.into()),
    }
    match run_cancellable_timeout(
        MANIFEST_TIMEOUT,
        "receiver stalled before accepting transfer manifest",
        &mut cancel,
        write_manifest_chunks(&mut control_send, &manifest),
    )
    .await
    {
        Ok(()) => {}
        Err(TransferError::Cancelled) => return cancel_sender(&connection, &endpoint).await,
        Err(error) => return Err(error.into()),
    }
    control_send.finish().map_err(TransferError::ClosedStream)?;

    emit_with(events, || TransferEvent::AwaitingApproval {
        transfer_id,
        remote: peer.address,
        file_count,
        total_bytes,
        outgoing: true,
    });

    let response: TransferResponse = match run_cancellable_timeout(
        APPROVAL_TIMEOUT,
        "receiver did not respond to transfer request in time",
        &mut cancel,
        read_message(&mut control_receive),
    )
    .await
    {
        Ok(response) => response,
        Err(TransferError::Cancelled) => return cancel_sender(&connection, &endpoint).await,
        Err(error) => return Err(error.into()),
    };
    if !response.accepted {
        return Err(TransferError::Rejected {
            context: "receiver rejected transfer".to_owned(),
            reason: response.message,
        }
        .into());
    }
    emit_with(events, || TransferEvent::Approved {
        transfer_id,
        file_count,
        total_bytes,
        outgoing: true,
        metrics: Arc::clone(&metrics),
        manifest: Arc::clone(&manifest),
    });
    drop(manifest);

    let started = Instant::now();
    let observe_metrics = events.is_some();

    let mut large_files = Vec::new();
    let mut small_files = Vec::new();
    for (index, file) in files.into_iter().enumerate() {
        if file.size >= SMALL_FILE_THRESHOLD {
            large_files.push((index, file));
        } else {
            small_files.push((index, file));
        }
    }

    let mut tasks = JoinSet::new();
    let mut large_iter = large_files.into_iter();
    let mut active_large = 0_usize;

    while active_large < MAX_CONCURRENT_LARGE_STREAMS
        && spawn_next_large_file(
            &mut large_iter,
            &connection,
            observe_metrics,
            &metrics,
            &mut tasks,
        )
    {
        active_large += 1;
    }

    if !small_files.is_empty() {
        let worker_count = cmp::min(BATCH_WORKER_COUNT, small_files.len());
        let mut buckets: Vec<Vec<(usize, SendFile)>> =
            (0..worker_count).map(|_| Vec::new()).collect();
        for (pos, item) in small_files.into_iter().enumerate() {
            buckets[pos % worker_count].push(item);
        }
        for bucket in buckets {
            if bucket.is_empty() {
                continue;
            }
            let connection = connection.clone();
            let task_metrics = observe_metrics.then(|| Arc::clone(&metrics));
            tasks.spawn(async move {
                let (send, receive) = timeout(CONTROL_TIMEOUT, connection.open_bi())
                    .await
                    .map_err(|_| {
                        TransferError::Timeout("receiver did not accept batch stream in time")
                    })?
                    .map_err(TransferError::Connection)?;
                send_small_file_batch(bucket, send, receive, task_metrics).await?;
                Ok(StreamTaskKind::Batch)
            });
        }
    }

    loop {
        tokio::select! {
            next = tasks.join_next() => {
                let Some(result) = next else {
                    break;
                };
                match result {
                    Ok(Ok(kind)) => {
                        if matches!(kind, StreamTaskKind::Large) {
                            active_large = active_large.saturating_sub(1);
                            if spawn_next_large_file(
                                &mut large_iter,
                                &connection,
                                observe_metrics,
                                &metrics,
                                &mut tasks,
                            ) {
                                active_large += 1;
                            }
                        }
                    }
                    Ok(Err(error)) => {
                        abort_and_drain(&mut tasks).await;
                        connection.close(1_u32.into(), b"transfer failed");
                        let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
                        return Err(error);
                    }
                    Err(join_error) => {
                        abort_and_drain(&mut tasks).await;
                        connection.close(1_u32.into(), b"transfer failed");
                        let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
                        return Err(TransferError::TaskJoin(join_error.to_string()).into());
                    }
                }
            }
            () = wait_for_shutdown(&mut cancel) => {
                abort_and_drain(&mut tasks).await;
                return cancel_sender(&connection, &endpoint).await;
            }
        }
    }

    emit_with(events, || TransferEvent::Finalizing {
        transfer_id,
        outgoing: true,
    });
    let stats = TransferStats {
        files: file_count,
        total_bytes,
        elapsed: started.elapsed(),
    };
    connection.close(0_u32.into(), b"transfer complete");
    let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
    Ok(stats)
}

#[derive(Clone, Copy)]
enum StreamTaskKind {
    Large,
    Batch,
}

fn spawn_next_large_file(
    large_iter: &mut std::vec::IntoIter<(usize, SendFile)>,
    connection: &quinn::Connection,
    observe_metrics: bool,
    metrics: &Arc<TransferMetrics>,
    tasks: &mut JoinSet<Result<StreamTaskKind, GitlerError>>,
) -> bool {
    let Some((index, file)) = large_iter.next() else {
        return false;
    };
    let connection = connection.clone();
    let task_metrics = observe_metrics.then(|| Arc::clone(metrics));
    tasks.spawn(async move {
        let (send, receive) = timeout(CONTROL_TIMEOUT, connection.open_bi())
            .await
            .map_err(|_| TransferError::Timeout("receiver did not accept file stream in time"))?
            .map_err(TransferError::Connection)?;
        send_large_file(index, &file, send, receive, task_metrics).await?;
        Ok(StreamTaskKind::Large)
    });
    true
}

async fn abort_and_drain(tasks: &mut JoinSet<Result<StreamTaskKind, GitlerError>>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn cancel_sender(
    connection: &quinn::Connection,
    endpoint: &quinn::Endpoint,
) -> Result<TransferStats, GitlerError> {
    connection.close(2_u32.into(), b"sender cancelled");
    let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
    Err(TransferError::Cancelled.into())
}
