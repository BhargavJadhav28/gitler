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
use tokio::{sync::mpsc, time::timeout};

use crate::{
    error::GitlerError,
    path::{ensure_safe_directory, SendFile, StagedFile},
    protocol::{
        read_status, read_u32_be, write_batch_header, write_single_file_header, write_status_error,
        write_status_ok, write_u32_be, ManifestEntry, BATCH_END_SENTINEL, DIGEST_LENGTH,
    },
};

use super::{
    emit, EventSink, TransferError, TransferEvent, CHUNK_TIMEOUT, CONTROL_TIMEOUT,
    REJECTION_FLUSH_TIMEOUT,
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
    events: Option<&EventSink>,
) -> Result<(), GitlerError> {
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
    emit(
        events,
        TransferEvent::FileStarted {
            index,
            path: file.relative_path.clone(),
            size: file.size,
            outgoing: true,
        },
    );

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
                emit(
                    events,
                    TransferEvent::Progress {
                        index,
                        bytes: chunk_len,
                    },
                );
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
        emit(events, TransferEvent::FileAborted { index });
        return Err(error);
    }

    let digest = match reader_result {
        Ok(digest) => digest,
        Err(error) => {
            let _ = send.reset(0_u32.into());
            emit(events, TransferEvent::FileAborted { index });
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
        emit(events, TransferEvent::FileAborted { index });
        return Err(TransferError::Rejected {
            context: format!("receiver rejected {}", file.relative_path),
            reason,
        }
        .into());
    }

    emit(
        events,
        TransferEvent::FileCompleted {
            index,
            path: file.relative_path.clone(),
            destination: None,
            outgoing: true,
        },
    );
    Ok(())
}

/// Sends a bucket of small files sequentially over a single persistent `STREAM_KIND_BATCH_FILES` stream.
pub(crate) async fn send_small_file_batch(
    items: Vec<(usize, SendFile)>,
    mut send: SendStream,
    mut receive: RecvStream,
    events: Option<&EventSink>,
) -> Result<(), GitlerError> {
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

    while let Some((index, file, payload, digest)) = ready_rx.recv().await {
        let index_u32 = u32::try_from(index).map_err(|_| TransferError::OutOfRangeFileIndex {
            index,
            total: u32::MAX as usize,
        })?;
        emit(
            events,
            TransferEvent::FileStarted {
                index,
                path: file.relative_path.clone(),
                size: file.size,
                outgoing: true,
            },
        );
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
                emit(
                    events,
                    TransferEvent::Progress {
                        index,
                        bytes: payload_len,
                    },
                );
                emit(
                    events,
                    TransferEvent::FileCompleted {
                        index,
                        path: file.relative_path,
                        destination: None,
                        outgoing: true,
                    },
                );
            }
            Ok(Err(error)) => {
                emit(events, TransferEvent::FileAborted { index });
                stream_err = Some(TransferError::WriteStream(error).into());
                drop(ready_rx);
                break;
            }
            Err(_) => {
                emit(events, TransferEvent::FileAborted { index });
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
pub(crate) async fn receive_large_file(
    mut send: SendStream,
    mut receive: RecvStream,
    output: PathBuf,
    manifest: Arc<[ManifestEntry]>,
    tracker: Arc<CompletionTracker>,
    verified_dirs: VerifiedDirs,
    events: Option<EventSink>,
) -> Result<(), GitlerError> {
    let index = timeout(CONTROL_TIMEOUT, read_u32_be(&mut receive))
        .await
        .map_err(|_| TransferError::Timeout("sender did not identify file stream in time"))??
        as usize;

    if let Err(error) = tracker.claim(index) {
        send_error_and_finish(&mut send, &error.to_string()).await;
        return Err(error.into());
    }
    let entry = &manifest[index];

    emit(
        events.as_ref(),
        TransferEvent::FileStarted {
            index,
            path: entry.path.clone(),
            size: entry.size,
            outgoing: false,
        },
    );

    let (write_tx, mut write_rx) = mpsc::channel::<WriterMsg>(PIPELINE_CHANNEL_CAPACITY);
    let rel_path = entry.path.clone();
    let writer_task = tokio::task::spawn_blocking(move || -> Result<PathBuf, GitlerError> {
        let (directory, file_name) = resolve_verified_parent(&output, &rel_path, &verified_dirs)?;
        let mut staged = StagedFile::create(&directory)?;
        let mut hasher = blake3::Hasher::new();
        let mut expected_digest: Option<[u8; DIGEST_LENGTH]> = None;

        while let Some(msg) = write_rx.blocking_recv() {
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

        let Some(expected) = expected_digest else {
            return Err(TransferError::EarlyEof.into());
        };
        let actual = *hasher.finalize().as_bytes();
        if actual != expected {
            return Err(TransferError::DigestMismatch.into());
        }
        Ok(staged.commit(&file_name)?)
    });

    let mut remaining = entry.size;
    let mut digest_buf = [0_u8; DIGEST_LENGTH];
    let mut digest_filled = 0;
    let mut read_error: Option<GitlerError> = None;

    while remaining > 0 || digest_filled < DIGEST_LENGTH {
        let chunk =
            match timeout(CHUNK_TIMEOUT, receive.read_chunk(PIPELINE_CHUNK_SIZE, true)).await {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) => {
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
                Ok(Err(error)) => {
                    read_error = Some(TransferError::ReadStream(error).into());
                    break;
                }
                Err(_) => {
                    read_error = Some(
                        TransferError::Timeout("sender stalled while file data was being received")
                            .into(),
                    );
                    break;
                }
            };

        let mut bytes = chunk.bytes;
        if remaining > 0 {
            let take = cmp::min(remaining, bytes.len() as u64) as usize;
            let body_part = bytes.split_to(take);
            if write_tx.send(WriterMsg::Data(body_part)).await.is_err() {
                break;
            }
            remaining -= take as u64;
            emit(
                events.as_ref(),
                TransferEvent::Progress {
                    index,
                    bytes: take as u64,
                },
            );
        }
        if !bytes.is_empty() && digest_filled < DIGEST_LENGTH {
            let take = cmp::min(DIGEST_LENGTH - digest_filled, bytes.len());
            digest_buf[digest_filled..digest_filled + take].copy_from_slice(&bytes[..take]);
            digest_filled += take;
        }
    }

    if read_error.is_none() && digest_filled == DIGEST_LENGTH {
        let _ = write_tx.send(WriterMsg::Finish(digest_buf)).await;
    }
    drop(write_tx);

    let writer_result = writer_task
        .await
        .map_err(|error| TransferError::TaskJoin(error.to_string()))?;

    let destination = match (read_error, writer_result) {
        (Some(err), _) => {
            emit(events.as_ref(), TransferEvent::FileAborted { index });
            send_error_and_finish(&mut send, &err.to_string()).await;
            return Err(err);
        }
        (None, Err(err)) => {
            emit(events.as_ref(), TransferEvent::FileAborted { index });
            send_error_and_finish(&mut send, &err.to_string()).await;
            return Err(err);
        }
        (None, Ok(destination)) => destination,
    };

    tracker.mark_completed(1);
    timeout(CONTROL_TIMEOUT, write_status_ok(&mut send))
        .await
        .map_err(|_| TransferError::Timeout("sender stalled before file acknowledgement"))??;
    send.finish().map_err(TransferError::ClosedStream)?;

    emit(
        events.as_ref(),
        TransferEvent::FileCompleted {
            index,
            path: entry.path.clone(),
            destination: Some(destination),
            outgoing: false,
        },
    );
    Ok(())
}

/// Receives a batch of small files on a `STREAM_KIND_BATCH_FILES` stream.
///
/// Each file's BLAKE3 digest is verified in memory before the destination file is created or
/// written on disk.
pub(crate) async fn receive_small_file_batch(
    mut send: SendStream,
    mut receive: RecvStream,
    output: PathBuf,
    manifest: Arc<[ManifestEntry]>,
    tracker: Arc<CompletionTracker>,
    verified_dirs: VerifiedDirs,
    events: Option<EventSink>,
) -> Result<(), GitlerError> {
    struct VerifiedFile {
        index: usize,
        relative_path: String,
        payload: Bytes,
    }

    let (write_tx, mut write_rx) = mpsc::channel::<VerifiedFile>(BATCH_WRITE_QUEUE_CAPACITY);
    let writer_events = events.clone();
    let writer_tracker = Arc::clone(&tracker);

    let writer_task = tokio::task::spawn_blocking(move || -> Result<(), GitlerError> {
        while let Some(item) = write_rx.blocking_recv() {
            let (directory, file_name) =
                resolve_verified_parent(&output, &item.relative_path, &verified_dirs)?;
            let mut staged = StagedFile::create(&directory)?;
            staged.write_all(&item.payload)?;
            let destination = staged.commit(&file_name)?;
            writer_tracker.mark_completed(1);
            emit(
                writer_events.as_ref(),
                TransferEvent::FileCompleted {
                    index: item.index,
                    path: item.relative_path,
                    destination: Some(destination),
                    outgoing: false,
                },
            );
        }
        Ok(())
    });

    let mut reader = ChunkReader::new(&mut receive);
    let mut batch_error: Option<GitlerError> = None;

    loop {
        let index_u32 = match timeout(CONTROL_TIMEOUT, reader.read_u32_be()).await {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                batch_error = Some(error);
                break;
            }
            Err(_) => {
                batch_error = Some(
                    TransferError::Timeout("sender stalled while sending batch file index").into(),
                );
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
        let size = usize::try_from(entry.size).map_err(|_| TransferError::BatchFileTooLarge {
            index,
            size: entry.size,
        })?;

        emit(
            events.as_ref(),
            TransferEvent::FileStarted {
                index,
                path: entry.path.clone(),
                size: entry.size,
                outgoing: false,
            },
        );

        let payload = match timeout(CHUNK_TIMEOUT, reader.read_exact_bytes(size)).await {
            Ok(Ok(payload)) => payload,
            Ok(Err(error)) => {
                emit(events.as_ref(), TransferEvent::FileAborted { index });
                batch_error = Some(error);
                break;
            }
            Err(_) => {
                emit(events.as_ref(), TransferEvent::FileAborted { index });
                batch_error = Some(
                    TransferError::Timeout("sender stalled while sending batch file payload")
                        .into(),
                );
                break;
            }
        };

        let mut expected_digest = [0_u8; DIGEST_LENGTH];
        if let Err(error) = match timeout(
            CONTROL_TIMEOUT,
            reader.read_exact_into(&mut expected_digest, TransferError::MissingDigest),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                Err(TransferError::Timeout("sender stalled before providing file digest").into())
            }
        } {
            emit(events.as_ref(), TransferEvent::FileAborted { index });
            batch_error = Some(error);
            break;
        }

        // Verify integrity strictly in memory before touching the filesystem.
        let actual_digest = *blake3::hash(&payload).as_bytes();
        if actual_digest != expected_digest {
            emit(events.as_ref(), TransferEvent::FileAborted { index });
            batch_error = Some(TransferError::DigestMismatch.into());
            break;
        }

        emit(
            events.as_ref(),
            TransferEvent::Progress {
                index,
                bytes: entry.size,
            },
        );

        if write_tx
            .send(VerifiedFile {
                index,
                relative_path: entry.path.clone(),
                payload,
            })
            .await
            .is_err()
        {
            break;
        }
    }

    drop(write_tx);
    let writer_result = writer_task
        .await
        .map_err(|error| TransferError::TaskJoin(error.to_string()))?;

    if let Some(error) = batch_error {
        send_error_and_finish(&mut send, &error.to_string()).await;
        return Err(error);
    }
    if let Err(error) = writer_result {
        send_error_and_finish(&mut send, &error.to_string()).await;
        return Err(error);
    }

    timeout(CONTROL_TIMEOUT, write_status_ok(&mut send))
        .await
        .map_err(|_| TransferError::Timeout("sender stalled before batch acknowledgement"))??;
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

    async fn refill(&mut self, eof_error: TransferError) -> Result<(), GitlerError> {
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
    ) -> Result<(), GitlerError> {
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

    async fn read_u32_be(&mut self) -> Result<u32, GitlerError> {
        let mut bytes = [0_u8; 4];
        self.read_exact_into(&mut bytes, TransferError::EarlyEof)
            .await?;
        Ok(u32::from_be_bytes(bytes))
    }

    async fn read_exact_bytes(&mut self, len: usize) -> Result<Bytes, GitlerError> {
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
    use super::CompletionTracker;
    use crate::transfer::TransferError;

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
}
