//! Pure async QUIC sender implementation without terminal or progress UI coupling.

use std::{
    cmp,
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    sync::{watch, Semaphore},
    task::JoinSet,
    time::timeout,
};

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
    emit, is_shutdown_requested,
    pipeline::{
        send_large_file, send_small_file_batch, BATCH_WORKER_COUNT, MAX_CONCURRENT_LARGE_STREAMS,
        SMALL_FILE_THRESHOLD,
    },
    wait_for_shutdown, EventSink, TransferError, TransferEvent, TransferStats, APPROVAL_TIMEOUT,
    CONTROL_TIMEOUT, MANIFEST_TIMEOUT,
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
    mut cancel: Option<watch::Receiver<bool>>,
) -> Result<TransferStats, GitlerError> {
    if is_shutdown_requested(cancel.as_ref()) {
        return Err(TransferError::Cancelled.into());
    }
    let total_bytes = files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.size)
            .ok_or(TransferError::TotalSizeOverflow)
    })?;
    let header = TransferHeader {
        version: VERSION,
        total_files: files.len() as u64,
        total_bytes,
        hash_algorithm: HASH_ALGORITHM.to_owned(),
    };
    let manifest: Vec<ManifestEntry> = files
        .iter()
        .map(|file| ManifestEntry {
            path: file.relative_path.clone(),
            size: file.size,
        })
        .collect();

    emit(
        events,
        TransferEvent::Prepared {
            file_count: files.len(),
            total_bytes,
            peer_name: peer.name.clone(),
            peer_id: peer.id.clone(),
        },
    );
    emit(
        events,
        TransferEvent::Connecting {
            address: peer.address,
        },
    );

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
    emit(
        events,
        TransferEvent::Connected {
            remote: peer.address,
        },
    );

    let (mut control_send, mut control_receive) = timeout(CONTROL_TIMEOUT, connection.open_bi())
        .await
        .map_err(|_| TransferError::Timeout("receiver did not accept control stream in time"))?
        .map_err(TransferError::Connection)?;
    timeout(CONTROL_TIMEOUT, write_message(&mut control_send, &header))
        .await
        .map_err(|_| {
            TransferError::Timeout("receiver stalled before accepting transfer header")
        })??;
    timeout(
        MANIFEST_TIMEOUT,
        write_manifest_chunks(&mut control_send, &manifest),
    )
    .await
    .map_err(|_| TransferError::Timeout("receiver stalled before accepting transfer manifest"))??;
    control_send.finish().map_err(TransferError::ClosedStream)?;

    let response: TransferResponse = tokio::select! {
        result = timeout(APPROVAL_TIMEOUT, read_message(&mut control_receive)) => {
            result.map_err(|_| {
                TransferError::Timeout("receiver did not respond to transfer request in time")
            })??
        }
        () = wait_for_shutdown(&mut cancel) => {
            return cancel_sender(&connection, &endpoint).await;
        }
    };
    if !response.accepted {
        return Err(TransferError::Rejected {
            context: "receiver rejected transfer".to_owned(),
            reason: response.message,
        }
        .into());
    }
    emit(
        events,
        TransferEvent::Approved {
            file_count: files.len(),
            total_bytes,
        },
    );

    let started = Instant::now();
    let file_count = files.len();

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

    if !large_files.is_empty() {
        let large_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_LARGE_STREAMS));
        for (index, file) in large_files {
            let connection = connection.clone();
            let permits = Arc::clone(&large_permits);
            let task_events = events.cloned();
            tasks.spawn(async move {
                let _permit = permits
                    .acquire_owned()
                    .await
                    .map_err(|error| TransferError::TaskJoin(error.to_string()))?;
                let (send, receive) = timeout(CONTROL_TIMEOUT, connection.open_bi())
                    .await
                    .map_err(|_| {
                        TransferError::Timeout("receiver did not accept file stream in time")
                    })?
                    .map_err(TransferError::Connection)?;
                send_large_file(index, &file, send, receive, task_events.as_ref()).await
            });
        }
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
            let task_events = events.cloned();
            tasks.spawn(async move {
                let (send, receive) = timeout(CONTROL_TIMEOUT, connection.open_bi())
                    .await
                    .map_err(|_| {
                        TransferError::Timeout("receiver did not accept batch stream in time")
                    })?
                    .map_err(TransferError::Connection)?;
                send_small_file_batch(bucket, send, receive, task_events.as_ref()).await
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
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tasks.abort_all();
                        connection.close(1_u32.into(), b"transfer failed");
                        let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
                        return Err(error);
                    }
                    Err(join_error) => {
                        tasks.abort_all();
                        connection.close(1_u32.into(), b"transfer failed");
                        let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
                        return Err(TransferError::TaskJoin(join_error.to_string()).into());
                    }
                }
            }
            () = wait_for_shutdown(&mut cancel) => {
                tasks.abort_all();
                return cancel_sender(&connection, &endpoint).await;
            }
        }
    }

    let stats = TransferStats {
        files: file_count,
        total_bytes,
        elapsed: started.elapsed(),
    };
    connection.close(0_u32.into(), b"transfer complete");
    let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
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

async fn cancel_sender(
    connection: &quinn::Connection,
    endpoint: &quinn::Endpoint,
) -> Result<TransferStats, GitlerError> {
    connection.close(2_u32.into(), b"sender cancelled");
    let _ = timeout(CLOSE_IDLE_TIMEOUT, endpoint.wait_idle()).await;
    Err(TransferError::Cancelled.into())
}
