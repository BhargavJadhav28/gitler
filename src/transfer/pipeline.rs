//! 3-stage zero-copy BLAKE3 transfer pipeline for large and batched small files.

use std::{
    cmp,
    collections::HashSet,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use bytes::{Buf, Bytes, BytesMut};
use quinn::{RecvStream, SendStream};
use tokio::{
    sync::{mpsc, watch, Notify},
    time::timeout,
};

use crate::{
    error::GitlerError,
    path::{ensure_safe_directory, SendFile, StagedFile},
    protocol::{
        read_status, read_u32_be, write_batch_header, write_single_file_header, write_status_error,
        write_status_ok, write_u32_be, ManifestEntry, BATCH_END_SENTINEL, DIGEST_LENGTH,
    },
};

use super::{
    emit_with, is_shutdown_requested, run_cancellable_timeout, wait_for_shutdown, EventSink,
    TransferError, TransferEvent, TransferId, TransferMetrics, CHUNK_TIMEOUT, CONTROL_TIMEOUT,
    REJECTION_FLUSH_TIMEOUT, VERBOSE_SAVE_THRESHOLD,
};

/// Chunk size used for streaming large files across the pipeline (1 MiB).
pub const PIPELINE_CHUNK_SIZE: usize = 1024 * 1024;
/// Files strictly smaller than this threshold are multiplexed into batch streams (256 KiB).
pub const SMALL_FILE_THRESHOLD: u64 = 256 * 1024;
/// Maximum number of concurrent single-file QUIC streams for large files.
pub const MAX_CONCURRENT_LARGE_STREAMS: usize = 8;
/// Maximum number of concurrent persistent batch streams for small files.
pub const BATCH_WORKER_COUNT: usize = 4;

const PIPELINE_CHANNEL_CAPACITY: usize = 6;
const BATCH_READ_QUEUE_CAPACITY: usize = 16;
const BATCH_WRITE_QUEUE_CAPACITY: usize = 32;
const BUFFER_POOL_MAX_BUFFERS: usize = 8;

/// Zero-copy `Bytes` owner that returns warm 1 MiB buffers to a shared pool on drop.
struct PooledChunk {
    data: Vec<u8>,
    len: usize,
    pool: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl AsRef<[u8]> for PooledChunk {
    fn as_ref(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

impl Drop for PooledChunk {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.data);
        if buf.len() == PIPELINE_CHUNK_SIZE {
            if let Ok(mut pool) = self.pool.lock() {
                if pool.len() < BUFFER_POOL_MAX_BUFFERS {
                    pool.push(buf);
                }
            }
        }
    }
}

fn take_pooled_buffer(pool: &Arc<Mutex<Vec<Vec<u8>>>>) -> Vec<u8> {
    if let Ok(mut guard) = pool.lock() {
        if let Some(buf) = guard.pop() {
            return buf;
        }
    }
    vec![0_u8; PIPELINE_CHUNK_SIZE]
}

/// Lock-free tracker ensuring every manifest index is received at most once.
pub(crate) struct CompletionTracker {
    claimed: Vec<AtomicBool>,
    completed: AtomicUsize,
    total: usize,
}

impl CompletionTracker {
    pub(crate) fn new(total: usize) -> Self {
        let claimed = (0..total).map(|_| AtomicBool::new(false)).collect();
        Self {
            claimed,
            completed: AtomicUsize::new(0),
            total,
        }
    }

    pub(crate) fn claim(&self, index: usize) -> Result<(), TransferError> {
        let slot = self
            .claimed
            .get(index)
            .ok_or(TransferError::OutOfRangeFileIndex {
                index,
                total: self.total,
            })?;
        if slot.swap(true, Ordering::AcqRel) {
            return Err(TransferError::DuplicateFileIndex { index });
        }
        Ok(())
    }

    pub(crate) fn mark_completed(&self, count: usize) {
        self.completed.fetch_add(count, Ordering::AcqRel);
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.completed.load(Ordering::Acquire) == self.total
    }

    #[cfg(test)]
    pub(crate) fn completed(&self) -> usize {
        self.completed.load(Ordering::Acquire)
    }
}

/// Tracks active `spawn_blocking` filesystem writer tasks so cancellation waits for every
/// in-flight disk commit or `.part` cleanup to finish before snapshotting terminal counts.
#[derive(Default)]
pub(crate) struct ActiveWriterTracker {
    active: AtomicUsize,
    notify: Notify,
}

/// RAII guard keeping [`ActiveWriterTracker`] non-zero until a blocking writer task exits.
pub(crate) struct WriterGuard {
    tracker: Arc<ActiveWriterTracker>,
}

impl ActiveWriterTracker {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn enter(self: &Arc<Self>) -> WriterGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        WriterGuard {
            tracker: Arc::clone(self),
        }
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub(crate) async fn wait_all_settled(&self) {
        loop {
            // Pin and enable the waiter BEFORE checking count to avoid lost wakeups.
            let mut notified = std::pin::pin!(self.notify.notified());
            notified.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for WriterGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.notify.notify_waiters();
        }
    }
}

/// Shared directory-existence cache so `create_dir_all` runs once per unique directory.
pub(crate) type VerifiedDirs = Arc<Mutex<HashSet<PathBuf>>>;

/// Sends a single large file over a `STREAM_KIND_SINGLE_FILE` bidirectional QUIC stream.
///
/// Stage 1 (`spawn_blocking`) reads 1 MiB `BytesMut` chunks from disk, hashes with BLAKE3, and
/// checks exact EOF. Stage 2 (async) pushes immutable `Bytes` into Quinn via `write_chunk`
/// (zero-copy). Stage 3 awaits the trailing binary status ACK.
pub(crate) async fn send_large_file(
    index: usize,
    file: &SendFile,
    mut send: SendStream,
    mut receive: RecvStream,
    metrics: Option<Arc<TransferMetrics>>,
) -> Result<(), GitlerError> {
    let _stream_guard = metrics.as_ref().map(TransferMetrics::enter_stream);
    let index_u32 = u32::try_from(index).map_err(|_| TransferError::OutOfRangeFileIndex {
        index,
        total: u32::MAX as usize,
    })?;
    timeout(
        CONTROL_TIMEOUT,
        write_single_file_header(&mut send, index_u32),
    )
    .await
    .map_err(|_| TransferError::Timeout("receiver stalled before accepting file header"))??;
    if let Some(ref metrics) = metrics {
        metrics.set_sampled_file_index(index);
    }

    let (data_tx, mut data_rx) = mpsc::channel::<Bytes>(PIPELINE_CHANNEL_CAPACITY);
    let source_path = file.source_path.clone();
    let declared_size = file.size;
    let buffer_pool: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

    let reader_task =
        tokio::task::spawn_blocking(move || -> Result<[u8; DIGEST_LENGTH], GitlerError> {
            let mut handle = File::open(&source_path)?;
            let mut hasher = blake3::Hasher::new();
            let mut remaining = declared_size;

            while remaining > 0 {
                let wanted = cmp::min(remaining, PIPELINE_CHUNK_SIZE as u64) as usize;
                let mut buffer = take_pooled_buffer(&buffer_pool);
                let mut filled = 0;
                while filled < wanted {
                    let read = handle.read(&mut buffer[filled..wanted])?;
                    if read == 0 {
                        return Err(TransferError::SourceShrank.into());
                    }
                    filled += read;
                }
                hasher.update(&buffer[..filled]);
                remaining -= filled as u64;
                let chunk = Bytes::from_owner(PooledChunk {
                    data: buffer,
                    len: filled,
                    pool: Arc::clone(&buffer_pool),
                });
                if data_tx.blocking_send(chunk).is_err() {
                    return Err(TransferError::EarlyEof.into());
                }
            }

            let mut extra = [0_u8; 1];
            if handle.read(&mut extra)? != 0 {
                return Err(TransferError::SourceGrew.into());
            }

            Ok(*hasher.finalize().as_bytes())
        });

    let mut stream_err: Option<GitlerError> = None;
    while let Some(chunk) = data_rx.recv().await {
        let chunk_len = chunk.len() as u64;
        match timeout(CHUNK_TIMEOUT, send.write_chunk(chunk)).await {
            Ok(Ok(())) => {
                if let Some(ref metrics) = metrics {
                    metrics.add_bytes(chunk_len);
                    metrics.set_sampled_file_index(index);
                }
            }
            Ok(Err(error)) => {
                stream_err = Some(TransferError::WriteStream(error).into());
                drop(data_rx);
                break;
            }
            Err(_) => {
                stream_err = Some(
                    TransferError::Timeout("receiver stalled while file data was being sent")
                        .into(),
                );
                drop(data_rx);
                break;
            }
        }
    }

    let reader_result = reader_task
        .await
        .map_err(|error| TransferError::TaskJoin(error.to_string()))?;

    if let Some(error) = stream_err {
        let _ = send.reset(0_u32.into());
        return Err(error);
    }

    let digest = match reader_result {
        Ok(digest) => digest,
        Err(error) => {
            let _ = send.reset(0_u32.into());
            return Err(error);
        }
    };

    timeout(
        CONTROL_TIMEOUT,
        send.write_chunk(Bytes::copy_from_slice(&digest)),
    )
    .await
    .map_err(|_| TransferError::Timeout("receiver stalled before file digest was sent"))?
    .map_err(TransferError::WriteStream)?;
    send.finish().map_err(TransferError::ClosedStream)?;

    let status = timeout(CONTROL_TIMEOUT, read_status(&mut receive))
        .await
        .map_err(|_| TransferError::Timeout("receiver stalled before acknowledging file"))??;
    if let Err(reason) = status {
        return Err(TransferError::Rejected {
            context: format!("receiver rejected {}", file.relative_path),
            reason,
        }
        .into());
    }

    if let Some(ref metrics) = metrics {
        metrics.inc_files_committed(1);
        metrics.add_bytes_committed(file.size);
    }
    Ok(())
}

/// Sends a bucket of small files sequentially over a single persistent `STREAM_KIND_BATCH_FILES` stream.
pub(crate) async fn send_small_file_batch(
    items: Vec<(usize, SendFile)>,
    mut send: SendStream,
    mut receive: RecvStream,
    metrics: Option<Arc<TransferMetrics>>,
) -> Result<(), GitlerError> {
    let _stream_guard = metrics.as_ref().map(TransferMetrics::enter_stream);
    timeout(CONTROL_TIMEOUT, write_batch_header(&mut send))
        .await
        .map_err(|_| TransferError::Timeout("receiver stalled before accepting batch header"))??;

    let (ready_tx, mut ready_rx) =
        mpsc::channel::<(usize, SendFile, Bytes, [u8; DIGEST_LENGTH])>(BATCH_READ_QUEUE_CAPACITY);

    let reader_task = tokio::task::spawn_blocking(move || -> Result<(), GitlerError> {
        for (index, file) in items {
            let size =
                usize::try_from(file.size).map_err(|_| TransferError::BatchFileTooLarge {
                    index,
                    size: file.size,
                })?;
            let (payload, digest) = read_and_hash_small_file(&file.source_path, size)?;
            if ready_tx
                .blocking_send((index, file, payload, digest))
                .is_err()
            {
                return Ok(());
            }
        }
        Ok(())
    });

    let mut stream_err: Option<GitlerError> = None;
    let mut sent_count = 0_u64;
    let mut sent_bytes = 0_u64;

    while let Some((index, _file, payload, digest)) = ready_rx.recv().await {
        let index_u32 = u32::try_from(index).map_err(|_| TransferError::OutOfRangeFileIndex {
            index,
            total: u32::MAX as usize,
        })?;
        let payload_len = payload.len() as u64;
        let write_result = timeout(CHUNK_TIMEOUT, async {
            send.write_chunk(Bytes::copy_from_slice(&index_u32.to_be_bytes()))
                .await?;
            if !payload.is_empty() {
                send.write_chunk(payload).await?;
            }
            send.write_chunk(Bytes::copy_from_slice(&digest)).await?;
            Ok::<(), quinn::WriteError>(())
        })
        .await;

        match write_result {
            Ok(Ok(())) => {
                sent_count += 1;
                sent_bytes += payload_len;
                if let Some(ref metrics) = metrics {
                    metrics.add_bytes(payload_len);
                    metrics.set_sampled_file_index(index);
                }
            }
            Ok(Err(error)) => {
                stream_err = Some(TransferError::WriteStream(error).into());
                drop(ready_rx);
                break;
            }
            Err(_) => {
                stream_err = Some(
                    TransferError::Timeout("receiver stalled while sending small-file batch")
                        .into(),
                );
                drop(ready_rx);
                break;
            }
        }
    }

    let reader_result = reader_task
        .await
        .map_err(|error| TransferError::TaskJoin(error.to_string()))?;

    if let Some(error) = stream_err {
        let _ = send.reset(0_u32.into());
        return Err(error);
    }
    if let Err(error) = reader_result {
        let _ = send.reset(0_u32.into());
        return Err(error);
    }

    timeout(CONTROL_TIMEOUT, write_u32_be(&mut send, BATCH_END_SENTINEL))
        .await
        .map_err(|_| {
            TransferError::Timeout("receiver stalled before accepting batch terminator")
        })??;
    send.finish().map_err(TransferError::ClosedStream)?;

    let status = timeout(CONTROL_TIMEOUT, read_status(&mut receive))
        .await
        .map_err(|_| TransferError::Timeout("receiver stalled before acknowledging batch"))??;
    if let Err(reason) = status {
        return Err(TransferError::Rejected {
            context: "receiver rejected small-file batch".to_owned(),
            reason,
        }
        .into());
    }

    if let Some(ref metrics) = metrics {
        metrics.inc_files_committed(sent_count);
        metrics.add_bytes_committed(sent_bytes);
    }
    Ok(())
}

fn read_and_hash_small_file(
    path: &Path,
    size: usize,
) -> Result<(Bytes, [u8; DIGEST_LENGTH]), GitlerError> {
    let mut handle = File::open(path)?;
    let mut buffer = BytesMut::zeroed(size);
    let mut filled = 0;
    while filled < size {
        let read = handle.read(&mut buffer[filled..size])?;
        if read == 0 {
            return Err(TransferError::SourceShrank.into());
        }
        filled += read;
    }
    let mut extra = [0_u8; 1];
    if handle.read(&mut extra)? != 0 {
        return Err(TransferError::SourceGrew.into());
    }
    let digest = *blake3::hash(&buffer).as_bytes();
    Ok((buffer.freeze(), digest))
}

enum WriterMsg {
    Data(Bytes),
    Finish([u8; DIGEST_LENGTH]),
}

/// Receives a single file on a `STREAM_KIND_SINGLE_FILE` stream using zero-copy `read_chunk`.
#[expect(
    clippy::too_many_arguments,
    reason = "internal pipeline entry point mirrors the shared per-stream receiver state"
)]
pub(crate) async fn receive_large_file(
    transfer_id: TransferId,
    mut send: SendStream,
    mut receive: RecvStream,
    output: PathBuf,
    manifest: Arc<[ManifestEntry]>,
    tracker: Arc<CompletionTracker>,
    verified_dirs: VerifiedDirs,
    metrics: Option<Arc<TransferMetrics>>,
    events: Option<EventSink>,
    writers: Arc<ActiveWriterTracker>,
    cancel_flag: Arc<AtomicBool>,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> Result<(), GitlerError> {
    let _stream_guard = metrics.as_ref().map(TransferMetrics::enter_stream);
    if cancel_flag.load(Ordering::Acquire) || is_shutdown_requested(shutdown.as_ref()) {
        return Err(TransferError::Cancelled.into());
    }
    let index = run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "sender did not identify file stream in time",
        &mut shutdown,
        read_u32_be(&mut receive),
    )
    .await? as usize;

    if let Err(error) = tracker.claim(index) {
        send_error_and_finish(&mut send, &error.to_string()).await;
        return Err(error.into());
    }
    let file_size = manifest[index].size;
    let emit_file_saved = events.is_some()
        && (manifest.len() <= VERBOSE_SAVE_THRESHOLD || tracing::enabled!(tracing::Level::INFO));
    let writer_events = if emit_file_saved { events } else { None };
    if let Some(ref metrics) = metrics {
        metrics.set_sampled_file_index(index);
    }

    let (write_tx, mut write_rx) = mpsc::channel::<WriterMsg>(PIPELINE_CHANNEL_CAPACITY);
    let writer_metrics = metrics.as_ref().map(Arc::clone);
    let writer_cancel = Arc::clone(&cancel_flag);
    let writer_guard = writers.enter();
    let writer_task = tokio::task::spawn_blocking(move || -> Result<(), GitlerError> {
        // Declared first so staged `.part` cleanup completes before releasing the tracker.
        let _writer_guard = writer_guard;
        if writer_cancel.load(Ordering::Acquire) {
            return Err(TransferError::Cancelled.into());
        }
        let rel_path = &manifest[index].path;
        let (directory, file_name) = resolve_verified_parent(&output, rel_path, &verified_dirs)?;
        let mut staged = StagedFile::create(&directory)?;
        let mut hasher = blake3::Hasher::new();
        let mut expected_digest: Option<[u8; DIGEST_LENGTH]> = None;

        while let Some(msg) = write_rx.blocking_recv() {
            if writer_cancel.load(Ordering::Acquire) {
                return Err(TransferError::Cancelled.into());
            }
            match msg {
                WriterMsg::Data(chunk) => {
                    hasher.update(&chunk);
                    staged.write_all(&chunk)?;
                }
                WriterMsg::Finish(digest) => {
                    expected_digest = Some(digest);
                    break;
                }
            }
        }

        if writer_cancel.load(Ordering::Acquire) {
            return Err(TransferError::Cancelled.into());
        }
        let Some(expected) = expected_digest else {
            return Err(TransferError::EarlyEof.into());
        };
        let actual = *hasher.finalize().as_bytes();
        if actual != expected {
            return Err(TransferError::DigestMismatch.into());
        }
        if writer_cancel.load(Ordering::Acquire) {
            return Err(TransferError::Cancelled.into());
        }
        let destination = staged.commit(&file_name)?;
        tracker.mark_completed(1);
        if let Some(ref metrics) = writer_metrics {
            metrics.inc_files_committed(1);
            metrics.add_bytes_committed(manifest[index].size);
        }
        emit_with(writer_events.as_ref(), || TransferEvent::FileSaved {
            transfer_id,
            index,
            path: rel_path.clone(),
            destination,
        });
        Ok(())
    });

    let mut remaining = file_size;
    let mut digest_buf = [0_u8; DIGEST_LENGTH];
    let mut digest_filled = 0;
    let mut read_error: Option<GitlerError> = None;

    while remaining > 0 || digest_filled < DIGEST_LENGTH {
        if cancel_flag.load(Ordering::Acquire) {
            read_error = Some(TransferError::Cancelled.into());
            break;
        }
        let chunk = match run_cancellable_timeout(
            CHUNK_TIMEOUT,
            "sender stalled while file data was being received",
            &mut shutdown,
            receive.read_chunk(PIPELINE_CHUNK_SIZE, true),
        )
        .await
        {
            Ok(Some(chunk)) => chunk,
            Ok(None) => {
                read_error = Some(
                    if remaining > 0 {
                        TransferError::EarlyEof
                    } else {
                        TransferError::MissingDigest
                    }
                    .into(),
                );
                break;
            }
            Err(error) => {
                read_error = Some(error.into());
                break;
            }
        };

        let mut bytes = chunk.bytes;
        if remaining > 0 {
            let take = cmp::min(remaining, bytes.len() as u64) as usize;
            let body_part = bytes.split_to(take);
            let send_outcome = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => None,
                sent = write_tx.send(WriterMsg::Data(body_part)) => Some(sent),
            };
            match send_outcome {
                None => {
                    read_error = Some(TransferError::Cancelled.into());
                    break;
                }
                Some(Err(_)) => break,
                Some(Ok(())) => {}
            }
            remaining -= take as u64;
            if let Some(ref metrics) = metrics {
                metrics.add_bytes(take as u64);
            }
        }
        if !bytes.is_empty() && digest_filled < DIGEST_LENGTH {
            let take = cmp::min(DIGEST_LENGTH - digest_filled, bytes.len());
            digest_buf[digest_filled..digest_filled + take].copy_from_slice(&bytes[..take]);
            digest_filled += take;
        }
    }

    if read_error.is_some() {
        cancel_flag.store(true, Ordering::Release);
    } else if digest_filled == DIGEST_LENGTH {
        let send_outcome = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => None,
            sent = write_tx.send(WriterMsg::Finish(digest_buf)) => Some(sent),
        };
        if send_outcome.is_none() {
            cancel_flag.store(true, Ordering::Release);
            read_error = Some(TransferError::Cancelled.into());
        }
    }
    drop(write_tx);

    let writer_result = writer_task
        .await
        .map_err(|error| TransferError::TaskJoin(error.to_string()))?;

    match (read_error, writer_result) {
        (Some(err), _) => {
            if !matches!(err, GitlerError::Transfer(TransferError::Cancelled)) {
                send_error_and_finish(&mut send, &err.to_string()).await;
            }
            return Err(err);
        }
        (None, Err(err)) => {
            if !matches!(err, GitlerError::Transfer(TransferError::Cancelled)) {
                send_error_and_finish(&mut send, &err.to_string()).await;
            }
            return Err(err);
        }
        (None, Ok(())) => {}
    }

    run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "sender stalled before file acknowledgement",
        &mut shutdown,
        write_status_ok(&mut send),
    )
    .await?;
    send.finish().map_err(TransferError::ClosedStream)?;
    Ok(())
}

/// Verified small-file payload queued for sequential staging and commit.
pub(crate) struct VerifiedFile {
    pub(crate) index: usize,
    pub(crate) payload: Bytes,
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared blocking writer helper mirrors the per-stream receiver state"
)]
pub(crate) fn write_verified_batch(
    transfer_id: TransferId,
    mut write_rx: mpsc::Receiver<VerifiedFile>,
    output: PathBuf,
    manifest: Arc<[ManifestEntry]>,
    tracker: Arc<CompletionTracker>,
    verified_dirs: VerifiedDirs,
    metrics: Option<Arc<TransferMetrics>>,
    events: Option<EventSink>,
    cancel_flag: Arc<AtomicBool>,
) -> Result<(), GitlerError> {
    while let Some(item) = write_rx.blocking_recv() {
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }
        let rel_path = &manifest[item.index].path;
        let (directory, file_name) = resolve_verified_parent(&output, rel_path, &verified_dirs)?;
        let mut staged = StagedFile::create(&directory)?;
        staged.write_all(&item.payload)?;
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }
        let destination = staged.commit(&file_name)?;
        tracker.mark_completed(1);
        if let Some(ref metrics) = metrics {
            metrics.inc_files_committed(1);
            metrics.add_bytes_committed(manifest[item.index].size);
        }
        emit_with(events.as_ref(), || TransferEvent::FileSaved {
            transfer_id,
            index: item.index,
            path: rel_path.clone(),
            destination,
        });
    }
    Ok(())
}

/// Receives a batch of small files on a `STREAM_KIND_BATCH_FILES` stream.
///
/// Each file's BLAKE3 digest is verified in memory before the destination file is created or
/// written on disk.
#[expect(
    clippy::too_many_arguments,
    reason = "internal pipeline entry point mirrors the shared per-stream receiver state"
)]
pub(crate) async fn receive_small_file_batch(
    transfer_id: TransferId,
    mut send: SendStream,
    mut receive: RecvStream,
    output: PathBuf,
    manifest: Arc<[ManifestEntry]>,
    tracker: Arc<CompletionTracker>,
    verified_dirs: VerifiedDirs,
    metrics: Option<Arc<TransferMetrics>>,
    events: Option<EventSink>,
    writers: Arc<ActiveWriterTracker>,
    cancel_flag: Arc<AtomicBool>,
    mut shutdown: Option<watch::Receiver<bool>>,
) -> Result<(), GitlerError> {
    let _stream_guard = metrics.as_ref().map(TransferMetrics::enter_stream);
    if cancel_flag.load(Ordering::Acquire) || is_shutdown_requested(shutdown.as_ref()) {
        return Err(TransferError::Cancelled.into());
    }

    let (write_tx, write_rx) = mpsc::channel::<VerifiedFile>(BATCH_WRITE_QUEUE_CAPACITY);
    let emit_file_saved = events.is_some()
        && (manifest.len() <= VERBOSE_SAVE_THRESHOLD || tracing::enabled!(tracing::Level::INFO));
    let writer_events = if emit_file_saved { events } else { None };
    let writer_manifest = Arc::clone(&manifest);
    let writer_metrics = metrics.as_ref().map(Arc::clone);
    let writer_tracker = Arc::clone(&tracker);
    let writer_cancel = Arc::clone(&cancel_flag);
    let writer_guard = writers.enter();

    let writer_task = tokio::task::spawn_blocking(move || {
        // Declared first so staged `.part` cleanup completes before releasing the tracker.
        let _writer_guard = writer_guard;
        write_verified_batch(
            transfer_id,
            write_rx,
            output,
            writer_manifest,
            writer_tracker,
            verified_dirs,
            writer_metrics,
            writer_events,
            writer_cancel,
        )
    });

    let mut reader = ChunkReader::new(&mut receive);
    let mut batch_error: Option<GitlerError> = None;

    loop {
        if cancel_flag.load(Ordering::Acquire) {
            batch_error = Some(TransferError::Cancelled.into());
            break;
        }
        let index_u32 = match run_cancellable_timeout(
            CONTROL_TIMEOUT,
            "sender stalled while sending batch file index",
            &mut shutdown,
            reader.read_u32_be(),
        )
        .await
        {
            Ok(value) => value,
            Err(error) => {
                batch_error = Some(error.into());
                break;
            }
        };

        if index_u32 == BATCH_END_SENTINEL {
            break;
        }

        let index = index_u32 as usize;
        if let Err(error) = tracker.claim(index) {
            batch_error = Some(error.into());
            break;
        }
        let entry = &manifest[index];
        if entry.size >= SMALL_FILE_THRESHOLD {
            batch_error = Some(
                TransferError::BatchFileTooLarge {
                    index,
                    size: entry.size,
                }
                .into(),
            );
            break;
        }
        let Ok(size) = usize::try_from(entry.size) else {
            batch_error = Some(
                TransferError::BatchFileTooLarge {
                    index,
                    size: entry.size,
                }
                .into(),
            );
            break;
        };
        if let Some(ref metrics) = metrics {
            metrics.set_sampled_file_index(index);
        }

        let payload = match run_cancellable_timeout(
            CHUNK_TIMEOUT,
            "sender stalled while sending batch file payload",
            &mut shutdown,
            reader.read_exact_bytes(size),
        )
        .await
        {
            Ok(payload) => payload,
            Err(error) => {
                batch_error = Some(error.into());
                break;
            }
        };

        let mut expected_digest = [0_u8; DIGEST_LENGTH];
        if let Err(error) = run_cancellable_timeout(
            CONTROL_TIMEOUT,
            "sender stalled before providing file digest",
            &mut shutdown,
            reader.read_exact_into(&mut expected_digest, TransferError::MissingDigest),
        )
        .await
        {
            batch_error = Some(error.into());
            break;
        }

        // Verify integrity strictly in memory before touching the filesystem.
        let actual_digest = *blake3::hash(&payload).as_bytes();
        if actual_digest != expected_digest {
            batch_error = Some(TransferError::DigestMismatch.into());
            break;
        }

        if cancel_flag.load(Ordering::Acquire) {
            batch_error = Some(TransferError::Cancelled.into());
            break;
        }
        let send_outcome = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => None,
            sent = write_tx.send(VerifiedFile { index, payload }) => Some(sent),
        };
        match send_outcome {
            None => {
                batch_error = Some(TransferError::Cancelled.into());
                break;
            }
            Some(Err(_)) => break,
            Some(Ok(())) => {
                if let Some(ref metrics) = metrics {
                    metrics.add_bytes(entry.size);
                }
            }
        }
    }

    if batch_error.is_some() {
        cancel_flag.store(true, Ordering::Release);
    }
    drop(write_tx);
    let writer_result = writer_task
        .await
        .map_err(|error| TransferError::TaskJoin(error.to_string()))?;

    if let Some(error) = batch_error {
        if !matches!(error, GitlerError::Transfer(TransferError::Cancelled)) {
            send_error_and_finish(&mut send, &error.to_string()).await;
        }
        return Err(error);
    }
    if let Err(error) = writer_result {
        if !matches!(error, GitlerError::Transfer(TransferError::Cancelled)) {
            send_error_and_finish(&mut send, &error.to_string()).await;
        }
        return Err(error);
    }
    if cancel_flag.load(Ordering::Acquire) {
        return Err(TransferError::Cancelled.into());
    }

    run_cancellable_timeout(
        CONTROL_TIMEOUT,
        "sender stalled before batch acknowledgement",
        &mut shutdown,
        write_status_ok(&mut send),
    )
    .await?;
    send.finish().map_err(TransferError::ClosedStream)?;
    Ok(())
}

async fn send_error_and_finish(send: &mut SendStream, message: &str) {
    let _ = timeout(CONTROL_TIMEOUT, write_status_error(send, message)).await;
    let _ = send.finish();
    // Wait briefly for the peer to receive STATUS_ERROR before dropping the Connection.
    let _ = timeout(REJECTION_FLUSH_TIMEOUT, send.stopped()).await;
}

/// Zero-copy buffered reader over a Quinn [`RecvStream`].
struct ChunkReader<'a> {
    stream: &'a mut RecvStream,
    buf: Bytes,
}

impl<'a> ChunkReader<'a> {
    fn new(stream: &'a mut RecvStream) -> Self {
        Self {
            stream,
            buf: Bytes::new(),
        }
    }

    async fn refill(&mut self, eof_error: TransferError) -> Result<(), TransferError> {
        let chunk = self
            .stream
            .read_chunk(PIPELINE_CHUNK_SIZE, true)
            .await
            .map_err(TransferError::ReadStream)?
            .ok_or(eof_error)?;
        self.buf = chunk.bytes;
        Ok(())
    }

    async fn read_exact_into(
        &mut self,
        mut dst: &mut [u8],
        eof_error: TransferError,
    ) -> Result<(), TransferError> {
        while !dst.is_empty() {
            if self.buf.is_empty() {
                let err = match &eof_error {
                    TransferError::MissingDigest => TransferError::MissingDigest,
                    _ => TransferError::EarlyEof,
                };
                self.refill(err).await?;
            }
            let take = cmp::min(self.buf.len(), dst.len());
            dst[..take].copy_from_slice(&self.buf[..take]);
            self.buf.advance(take);
            dst = &mut dst[take..];
        }
        Ok(())
    }

    async fn read_u32_be(&mut self) -> Result<u32, TransferError> {
        let mut bytes = [0_u8; 4];
        self.read_exact_into(&mut bytes, TransferError::EarlyEof)
            .await?;
        Ok(u32::from_be_bytes(bytes))
    }

    async fn read_exact_bytes(&mut self, len: usize) -> Result<Bytes, TransferError> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        if self.buf.len() >= len {
            return Ok(self.buf.split_to(len));
        }
        let mut out = BytesMut::with_capacity(len);
        while out.len() < len {
            if self.buf.is_empty() {
                self.refill(TransferError::EarlyEof).await?;
            }
            let take = cmp::min(self.buf.len(), len - out.len());
            out.extend_from_slice(&self.buf[..take]);
            self.buf.advance(take);
        }
        Ok(out.freeze())
    }
}

fn resolve_verified_parent(
    output: &Path,
    relative_path: &str,
    verified_dirs: &VerifiedDirs,
) -> Result<(PathBuf, String), GitlerError> {
    let rel = Path::new(relative_path);
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let file_name = rel
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(crate::path::PathError::InvalidDestinationName)?
        .to_owned();
    let directory = output.join(parent);

    let already_verified = verified_dirs
        .lock()
        .map(|set| set.contains(&directory))
        .unwrap_or(false);
    if !already_verified {
        let verified = ensure_safe_directory(output, parent)?;
        if let Ok(mut set) = verified_dirs.lock() {
            set.insert(verified.clone());
        }
        return Ok((verified, file_name));
    }

    Ok((directory, file_name))
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddrV4},
        sync::Arc,
        time::Duration,
    };

    use tokio::{sync::Notify, time::timeout};

    use super::{
        send_large_file, send_small_file_batch, ActiveWriterTracker, CompletionTracker,
        SMALL_FILE_THRESHOLD,
    };
    use crate::{
        error::GitlerError,
        path::SendFile,
        protocol::{
            read_stream_kind, read_u32_be, write_status_error, write_status_ok, BATCH_END_SENTINEL,
            DIGEST_LENGTH,
        },
        security::{pinned_client_config, Identity},
        transfer::{TransferError, TransferMetrics},
        transport::{create_client_endpoint, create_server_endpoint},
    };

    #[test]
    fn completion_tracker_should_reject_duplicate_and_out_of_range_indices() {
        let tracker = CompletionTracker::new(2);
        assert!(tracker.claim(0).is_ok());
        assert!(matches!(
            tracker.claim(0),
            Err(TransferError::DuplicateFileIndex { index: 0 })
        ));
        assert!(matches!(
            tracker.claim(2),
            Err(TransferError::OutOfRangeFileIndex { index: 2, total: 2 })
        ));
        tracker.mark_completed(1);
        assert!(!tracker.is_complete());
        assert!(tracker.claim(1).is_ok());
        tracker.mark_completed(1);
        assert!(tracker.is_complete());
    }

    #[tokio::test]
    async fn active_writer_tracker_should_wait_for_detached_blocking_writer_commit(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let writers = ActiveWriterTracker::new();
        let tracker = Arc::new(CompletionTracker::new(1));
        let entered = Arc::new(Notify::new());
        let entered_signal = Arc::clone(&entered);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let async_writers = Arc::clone(&writers);
        let async_tracker = Arc::clone(&tracker);
        let async_task = tokio::spawn(async move {
            let writer_guard = async_writers.enter();
            let blocking = tokio::task::spawn_blocking(move || {
                let _writer_guard = writer_guard;
                entered_signal.notify_one();
                let _ = release_rx.recv();
                async_tracker.mark_completed(1);
            });
            let _ = blocking.await;
        });

        timeout(Duration::from_secs(2), entered.notified()).await?;
        assert_eq!(writers.active_count(), 1);
        assert_eq!(tracker.completed(), 0);

        async_task.abort();
        let _ = async_task.await;

        let mut settle_fut = std::pin::pin!(writers.wait_all_settled());
        assert!(
            timeout(Duration::from_millis(50), &mut settle_fut)
                .await
                .is_err(),
            "wait_all_settled must block until the detached blocking writer drops its guard"
        );
        assert_eq!(writers.active_count(), 1);
        assert_eq!(tracker.completed(), 0);

        release_tx.send(())?;
        timeout(Duration::from_secs(2), &mut settle_fut).await?;
        assert_eq!(writers.active_count(), 0);
        assert_eq!(tracker.completed(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn send_small_file_batch_should_only_commit_after_ack(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mut items = Vec::new();
        let mut expected_bytes = 0_u64;
        for idx in 0..3usize {
            let path = tmp.path().join(format!("f{idx}.txt"));
            let data = format!("batch-payload-{idx}");
            expected_bytes += data.len() as u64;
            std::fs::write(&path, &data)?;
            items.push((
                idx,
                SendFile {
                    source_path: path,
                    relative_path: format!("f{idx}.txt"),
                    size: data.len() as u64,
                },
            ));
        }

        // Case 1: rejected ACK leaves files_committed at 0.
        {
            let identity = Identity::generate()?;
            let server_ep = create_server_endpoint(
                identity.server_config,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            )?;
            let addr = server_ep.local_addr()?;
            let client_ep = create_client_endpoint(
                pinned_client_config(identity.fingerprint)?,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            )?;

            let received_all = Arc::new(Notify::new());
            let received_signal = Arc::clone(&received_all);
            let release_ack = Arc::new(Notify::new());
            let release_signal = Arc::clone(&release_ack);
            let server = tokio::spawn(async move {
                let conn = server_ep
                    .accept()
                    .await
                    .ok_or(TransferError::EndpointClosed)?
                    .await
                    .map_err(TransferError::Connection)?;
                let (mut s_send, mut s_recv) =
                    conn.accept_bi().await.map_err(TransferError::Connection)?;
                let _kind = read_stream_kind(&mut s_recv).await?;
                let mut reader = super::ChunkReader::new(&mut s_recv);
                for _ in 0..3usize {
                    let index = reader.read_u32_be().await?;
                    let len = format!("batch-payload-{index}").len();
                    let _ = reader.read_exact_bytes(len).await?;
                    let mut digest = [0_u8; DIGEST_LENGTH];
                    reader
                        .read_exact_into(&mut digest, TransferError::MissingDigest)
                        .await?;
                }
                assert_eq!(reader.read_u32_be().await?, BATCH_END_SENTINEL);
                received_signal.notify_one();
                release_signal.notified().await;
                write_status_error(&mut s_send, "simulated digest mismatch").await?;
                s_send.finish().map_err(TransferError::ClosedStream)?;
                let _ = timeout(Duration::from_secs(2), s_send.stopped()).await;
                Ok::<_, GitlerError>(())
            });

            let client_conn = client_ep.connect(addr, "gitler.local")?.await?;
            let (c_send, c_recv) = client_conn.open_bi().await?;
            let metrics = Arc::new(TransferMetrics::new());
            let sender_metrics = Arc::clone(&metrics);
            let items_clone = items.clone();
            let sender = tokio::spawn(async move {
                send_small_file_batch(items_clone, c_send, c_recv, Some(sender_metrics)).await
            });

            timeout(Duration::from_secs(5), received_all.notified()).await?;
            tokio::task::yield_now().await;
            let mid = metrics.snapshot();
            assert_eq!(mid.bytes_transferred, expected_bytes);
            assert_eq!(mid.bytes_committed, 0);
            assert_eq!(mid.files_committed, 0);
            assert_eq!(mid.active_streams, 1);
            assert!(mid.sampled_file_index.is_some());

            release_ack.notify_one();
            let err = timeout(Duration::from_secs(5), sender).await??.unwrap_err();
            assert!(matches!(
                err,
                GitlerError::Transfer(TransferError::Rejected { .. })
            ));
            timeout(Duration::from_secs(5), server).await???;
            let after = metrics.snapshot();
            assert_eq!(after.bytes_committed, 0);
            assert_eq!(after.files_committed, 0);
            assert_eq!(after.active_streams, 0);
            client_ep.close(0_u32.into(), b"done");
        }

        // Case 2: OK ACK increments files_committed to the batch size.
        {
            let identity = Identity::generate()?;
            let server_ep = create_server_endpoint(
                identity.server_config,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            )?;
            let addr = server_ep.local_addr()?;
            let client_ep = create_client_endpoint(
                pinned_client_config(identity.fingerprint)?,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            )?;

            let received_all = Arc::new(Notify::new());
            let received_signal = Arc::clone(&received_all);
            let release_ack = Arc::new(Notify::new());
            let release_signal = Arc::clone(&release_ack);
            let server = tokio::spawn(async move {
                let conn = server_ep
                    .accept()
                    .await
                    .ok_or(TransferError::EndpointClosed)?
                    .await
                    .map_err(TransferError::Connection)?;
                let (mut s_send, mut s_recv) =
                    conn.accept_bi().await.map_err(TransferError::Connection)?;
                let _kind = read_stream_kind(&mut s_recv).await?;
                let mut reader = super::ChunkReader::new(&mut s_recv);
                for _ in 0..3usize {
                    let index = reader.read_u32_be().await?;
                    let len = format!("batch-payload-{index}").len();
                    let _ = reader.read_exact_bytes(len).await?;
                    let mut digest = [0_u8; DIGEST_LENGTH];
                    reader
                        .read_exact_into(&mut digest, TransferError::MissingDigest)
                        .await?;
                }
                assert_eq!(reader.read_u32_be().await?, BATCH_END_SENTINEL);
                received_signal.notify_one();
                release_signal.notified().await;
                write_status_ok(&mut s_send).await?;
                s_send.finish().map_err(TransferError::ClosedStream)?;
                let _ = timeout(Duration::from_secs(2), s_send.stopped()).await;
                Ok::<_, GitlerError>(())
            });

            let client_conn = client_ep.connect(addr, "gitler.local")?.await?;
            let (c_send, c_recv) = client_conn.open_bi().await?;
            let metrics = Arc::new(TransferMetrics::new());
            let sender_metrics = Arc::clone(&metrics);
            let sender = tokio::spawn(async move {
                send_small_file_batch(items, c_send, c_recv, Some(sender_metrics)).await
            });

            timeout(Duration::from_secs(5), received_all.notified()).await?;
            tokio::task::yield_now().await;
            assert_eq!(metrics.snapshot().bytes_transferred, expected_bytes);
            assert_eq!(metrics.snapshot().bytes_committed, 0);
            assert_eq!(metrics.snapshot().files_committed, 0);

            release_ack.notify_one();
            timeout(Duration::from_secs(5), sender).await???;
            timeout(Duration::from_secs(5), server).await???;
            let after = metrics.snapshot();
            assert_eq!(after.bytes_committed, expected_bytes);
            assert_eq!(after.files_committed, 3);
            assert_eq!(after.active_streams, 0);
            client_ep.close(0_u32.into(), b"done");
        }
        Ok(())
    }

    #[tokio::test]
    async fn send_large_file_should_only_commit_after_ack() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let payload = vec![0x33_u8; SMALL_FILE_THRESHOLD as usize];
        let path = tmp.path().join("big.bin");
        std::fs::write(&path, &payload)?;
        let file = SendFile {
            source_path: path,
            relative_path: "big.bin".to_owned(),
            size: payload.len() as u64,
        };

        let identity = Identity::generate()?;
        let server_ep = create_server_endpoint(
            identity.server_config,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
        )?;
        let addr = server_ep.local_addr()?;
        let client_ep = create_client_endpoint(
            pinned_client_config(identity.fingerprint)?,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
        )?;

        let received_all = Arc::new(Notify::new());
        let received_signal = Arc::clone(&received_all);
        let release_ack = Arc::new(Notify::new());
        let release_signal = Arc::clone(&release_ack);
        let expected_len = payload.len();
        let server = tokio::spawn(async move {
            let conn = server_ep
                .accept()
                .await
                .ok_or(TransferError::EndpointClosed)?
                .await
                .map_err(TransferError::Connection)?;
            let (mut s_send, mut s_recv) =
                conn.accept_bi().await.map_err(TransferError::Connection)?;
            let _kind = read_stream_kind(&mut s_recv).await?;
            let _index = read_u32_be(&mut s_recv).await?;
            let mut reader = super::ChunkReader::new(&mut s_recv);
            let _ = reader.read_exact_bytes(expected_len).await?;
            let mut digest = [0_u8; DIGEST_LENGTH];
            reader
                .read_exact_into(&mut digest, TransferError::MissingDigest)
                .await?;
            received_signal.notify_one();
            release_signal.notified().await;
            write_status_error(&mut s_send, "rejected").await?;
            s_send.finish().map_err(TransferError::ClosedStream)?;
            let _ = timeout(Duration::from_secs(2), s_send.stopped()).await;
            Ok::<_, GitlerError>(())
        });

        let client_conn = client_ep.connect(addr, "gitler.local")?.await?;
        let (c_send, c_recv) = client_conn.open_bi().await?;
        let metrics = Arc::new(TransferMetrics::new());
        let sender_metrics = Arc::clone(&metrics);
        let sender = tokio::spawn(async move {
            send_large_file(0, &file, c_send, c_recv, Some(sender_metrics)).await
        });

        timeout(Duration::from_secs(5), received_all.notified()).await?;
        tokio::task::yield_now().await;
        let mid = metrics.snapshot();
        assert_eq!(mid.bytes_transferred, expected_len as u64);
        assert_eq!(mid.bytes_committed, 0);
        assert_eq!(mid.files_committed, 0);
        assert_eq!(mid.active_streams, 1);

        release_ack.notify_one();
        let err = timeout(Duration::from_secs(5), sender).await??.unwrap_err();
        assert!(matches!(
            err,
            GitlerError::Transfer(TransferError::Rejected { .. })
        ));
        timeout(Duration::from_secs(5), server).await???;
        let after = metrics.snapshot();
        assert_eq!(after.bytes_committed, 0);
        assert_eq!(after.files_committed, 0);
        assert_eq!(after.active_streams, 0);
        client_ep.close(0_u32.into(), b"done");
        Ok(())
    }
}
