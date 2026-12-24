//! Wire protocol v3 types, streaming manifest framing, and compact binary data headers.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Wire protocol version negotiated via mDNS and transfer headers.
pub const VERSION: u16 = 3;
/// TLS ALPN identifier for `gitler` protocol v3.
pub const ALPN: &[u8] = b"gitler/3";
/// Byte length of per-file BLAKE3 integrity digests.
pub const DIGEST_LENGTH: usize = 32;
/// Hash algorithm identifier advertised in [`TransferHeader`].
pub const HASH_ALGORITHM: &str = "blake3";

/// Maximum serialized byte length for a single control-stream JSON frame.
pub const MAX_MESSAGE_LENGTH: usize = 256 * 1024;
/// Maximum cumulative serialized bytes accepted across all [`ManifestChunk`] frames.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of file entries permitted in a single transfer manifest.
pub const MAX_MANIFEST_FILES: usize = 1_000_000;

/// Binary data stream discriminator for a single (typically large) file stream.
pub const STREAM_KIND_SINGLE_FILE: u8 = 0x01;
/// Binary data stream discriminator for a batched small-file stream.
pub const STREAM_KIND_BATCH_FILES: u8 = 0x02;
/// Index sentinel terminating a [`STREAM_KIND_BATCH_FILES`] stream.
pub const BATCH_END_SENTINEL: u32 = u32::MAX;

/// Binary receiver reply indicating integrity verification succeeded.
pub const STATUS_OK: u8 = 0x00;
/// Binary receiver reply indicating an error message follows (`u16 BE len` + UTF-8 bytes).
pub const STATUS_ERROR: u8 = 0x01;

/// Initial control-stream header describing transfer protocol metadata and totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferHeader {
    /// Protocol version advertised by the sender.
    pub version: u16,
    /// Total number of files that will follow in [`ManifestChunk`] frames.
    pub total_files: u64,
    /// Combined payload length in bytes of all files in the transfer.
    pub total_bytes: u64,
    /// Per-file digest algorithm name (`"blake3"` for protocol v3).
    pub hash_algorithm: String,
}

/// One streamed slice of the transfer manifest.
///
/// A chunk with an empty `entries` vector marks the end of the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestChunk {
    /// File metadata entries carried by this frame.
    pub entries: Vec<ManifestEntry>,
}

/// Metadata entry for a single file in a streamed transfer manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Normalized forward-slash relative path for the file.
    pub path: String,
    /// Exact byte length expected on the data stream.
    pub size: u64,
}

/// Receiver response accepting or rejecting a transfer request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResponse {
    /// Whether the receiver accepted the transfer.
    pub accepted: bool,
    /// Human-readable status or rejection reason.
    pub message: String,
}

impl TransferResponse {
    /// Constructs an acceptance response with the given status `message`.
    pub fn accepted(message: impl Into<String>) -> Self {
        Self {
            accepted: true,
            message: message.into(),
        }
    }

    /// Constructs a rejection response with the given reason `message`.
    pub fn rejected(message: impl Into<String>) -> Self {
        Self {
            accepted: false,
            message: message.into(),
        }
    }
}

/// Errors produced when encoding, decoding, or framing protocol messages.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// Underlying async stream I/O failure.
    #[error("protocol I/O failed: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("protocol message is invalid: {0}")]
    Json(#[from] serde_json::Error),

    /// Frame size exceeded the protocol maximum.
    #[error("protocol message has {actual} bytes; maximum is {maximum}")]
    MessageTooLarge {
        /// Actual or declared payload size in bytes.
        actual: usize,
        /// Maximum permitted payload size in bytes.
        maximum: usize,
    },

    /// Cumulative manifest bytes exceeded [`MAX_MANIFEST_BYTES`].
    #[error("transfer manifest exceeds maximum byte size of {maximum}")]
    ManifestTooLarge {
        /// Maximum permitted cumulative manifest bytes.
        maximum: usize,
    },

    /// Manifest file count exceeded [`MAX_MANIFEST_FILES`].
    #[error("transfer manifest exceeds maximum file count of {maximum}")]
    TooManyFiles {
        /// Maximum permitted file count.
        maximum: usize,
    },

    /// Receiver sent an unknown binary status byte.
    #[error("invalid binary status code: 0x{0:02x}")]
    InvalidStatus(u8),

    /// Binary error message was not valid UTF-8.
    #[error("invalid UTF-8 in binary status message: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

/// Serializes `value` as JSON and writes it with a big-endian `u32` length prefix.
///
/// # Errors
///
/// Returns [`ProtocolError`] if serialization fails, the encoded frame exceeds
/// [`MAX_MESSAGE_LENGTH`], or writing to `writer` fails.
pub async fn write_message<W, T>(writer: &mut W, value: &T) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)?;
    write_frame(writer, &payload).await
}

/// Writes an already-serialized JSON frame with a big-endian `u32` length prefix.
async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.len() > MAX_MESSAGE_LENGTH {
        return Err(ProtocolError::MessageTooLarge {
            actual: payload.len(),
            maximum: MAX_MESSAGE_LENGTH,
        });
    }

    let length = u32::try_from(payload.len()).map_err(|_| ProtocolError::MessageTooLarge {
        actual: payload.len(),
        maximum: MAX_MESSAGE_LENGTH,
    })?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    Ok(())
}

/// Reads a length-prefixed JSON frame from `reader` and deserializes it as `T`.
///
/// # Errors
///
/// Returns [`ProtocolError`] if the declared length exceeds [`MAX_MESSAGE_LENGTH`], reading
/// fails, or the payload is invalid JSON for `T`.
pub async fn read_message<R, T>(reader: &mut R) -> Result<T, ProtocolError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let (value, _bytes) = read_message_with_size(reader).await?;
    Ok(value)
}

/// Reads a length-prefixed JSON frame and returns the decoded value plus frame payload byte count.
async fn read_message_with_size<R, T>(reader: &mut R) -> Result<(T, usize), ProtocolError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut length_bytes = [0_u8; 4];
    reader.read_exact(&mut length_bytes).await?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > MAX_MESSAGE_LENGTH {
        return Err(ProtocolError::MessageTooLarge {
            actual: length,
            maximum: MAX_MESSAGE_LENGTH,
        });
    }

    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).await?;
    Ok((serde_json::from_slice(&payload)?, length))
}

/// Writes `entries` as one or more [`ManifestChunk`] frames followed by an empty terminator.
///
/// Each frame is kept below [`MAX_MESSAGE_LENGTH`] regardless of entry path lengths.
///
/// # Errors
///
/// Returns [`ProtocolError`] if the manifest exceeds limits, serialization fails, or writing to
/// `writer` fails.
pub async fn write_manifest_chunks<W: AsyncWrite + Unpin>(
    writer: &mut W,
    entries: &[ManifestEntry],
) -> Result<(), ProtocolError> {
    if entries.len() > MAX_MANIFEST_FILES {
        return Err(ProtocolError::TooManyFiles {
            maximum: MAX_MANIFEST_FILES,
        });
    }

    // Reserve headroom for `{"entries":[...]}` wrapper bytes and commas.
    const TARGET_CHUNK_BYTES: usize = MAX_MESSAGE_LENGTH - 64;

    let mut chunk_entries = Vec::new();
    let mut estimated_bytes: usize = 0;

    for entry in entries {
        let entry_bytes = serde_json::to_vec(entry)?.len() + 1;
        if !chunk_entries.is_empty() && estimated_bytes + entry_bytes > TARGET_CHUNK_BYTES {
            write_message(
                writer,
                &ManifestChunk {
                    entries: std::mem::take(&mut chunk_entries),
                },
            )
            .await?;
            estimated_bytes = 0;
        }
        chunk_entries.push(entry.clone());
        estimated_bytes += entry_bytes;
    }

    if !chunk_entries.is_empty() {
        write_message(
            writer,
            &ManifestChunk {
                entries: chunk_entries,
            },
        )
        .await?;
    }

    write_message(writer, &ManifestChunk { entries: vec![] }).await
}

/// Reads streamed [`ManifestChunk`] frames until an empty terminator chunk is received.
///
/// Enforces [`MAX_MANIFEST_BYTES`] and [`MAX_MANIFEST_FILES`] limits incrementally while reading.
///
/// # Errors
///
/// Returns [`ProtocolError`] if any chunk exceeds limits, the cumulative manifest exceeds limits,
/// or reading/decoding fails.
pub async fn read_manifest_chunks<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_files: Option<usize>,
) -> Result<Vec<ManifestEntry>, ProtocolError> {
    let initial_cap = expected_files
        .unwrap_or(0)
        .min(MAX_MANIFEST_FILES)
        .min(4096);
    let mut all_entries = Vec::with_capacity(initial_cap);
    let mut total_bytes: usize = 0;

    loop {
        let (chunk, frame_len): (ManifestChunk, usize) = read_message_with_size(reader).await?;
        total_bytes = total_bytes
            .checked_add(frame_len)
            .filter(|&sum| sum <= MAX_MANIFEST_BYTES)
            .ok_or(ProtocolError::ManifestTooLarge {
                maximum: MAX_MANIFEST_BYTES,
            })?;

        if chunk.entries.is_empty() {
            break;
        }

        let new_len = all_entries
            .len()
            .checked_add(chunk.entries.len())
            .filter(|&len| len <= MAX_MANIFEST_FILES)
            .ok_or(ProtocolError::TooManyFiles {
                maximum: MAX_MANIFEST_FILES,
            })?;
        all_entries.reserve(new_len.saturating_sub(all_entries.capacity()));
        all_entries.extend(chunk.entries);
    }

    Ok(all_entries)
}

/// Writes the compact binary header for a single-file data stream: `[0x01][u32 BE index]`.
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] if writing fails.
pub async fn write_single_file_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    index: u32,
) -> Result<(), ProtocolError> {
    let mut header = [0_u8; 5];
    header[0] = STREAM_KIND_SINGLE_FILE;
    header[1..5].copy_from_slice(&index.to_be_bytes());
    writer.write_all(&header).await?;
    Ok(())
}

/// Writes the compact binary discriminator for a batched small-file stream: `[0x02]`.
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] if writing fails.
pub async fn write_batch_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
) -> Result<(), ProtocolError> {
    writer.write_all(&[STREAM_KIND_BATCH_FILES]).await?;
    Ok(())
}

/// Reads the single-byte stream kind discriminator from a data stream.
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] if reading fails.
pub async fn read_stream_kind<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u8, ProtocolError> {
    let mut byte = [0_u8; 1];
    reader.read_exact(&mut byte).await?;
    Ok(byte[0])
}

/// Writes a big-endian `u32` (used for file indices and [`BATCH_END_SENTINEL`]).
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] if writing fails.
pub async fn write_u32_be<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: u32,
) -> Result<(), ProtocolError> {
    writer.write_all(&value.to_be_bytes()).await?;
    Ok(())
}

/// Reads a big-endian `u32` (used for file indices and [`BATCH_END_SENTINEL`]).
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] if reading fails.
pub async fn read_u32_be<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u32, ProtocolError> {
    let mut bytes = [0_u8; 4];
    reader.read_exact(&mut bytes).await?;
    Ok(u32::from_be_bytes(bytes))
}

/// Writes a compact binary OK reply: `[0x00]`.
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] if writing fails.
pub async fn write_status_ok<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), ProtocolError> {
    writer.write_all(&[STATUS_OK]).await?;
    Ok(())
}

/// Writes a compact binary error reply: `[0x01][u16 BE msg_len][UTF-8 message]`.
///
/// Messages longer than `u16::MAX` bytes are safely truncated on a UTF-8 character boundary.
///
/// # Errors
///
/// Returns [`ProtocolError::Io`] if writing fails.
pub async fn write_status_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &str,
) -> Result<(), ProtocolError> {
    let truncated = truncate_utf8(message, u16::MAX as usize);
    let bytes = truncated.as_bytes();
    let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    let mut header = [0_u8; 3];
    header[0] = STATUS_ERROR;
    header[1..3].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    writer.write_all(&bytes[..len as usize]).await?;
    Ok(())
}

/// Reads a compact binary receiver status reply.
///
/// Returns `Ok(Ok(()))` for [`STATUS_OK`] or `Ok(Err(message))` for [`STATUS_ERROR`].
///
/// # Errors
///
/// Returns [`ProtocolError`] if reading fails, the status byte is unknown, or the error message
/// is invalid UTF-8.
pub async fn read_status<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Result<(), String>, ProtocolError> {
    let mut code = [0_u8; 1];
    reader.read_exact(&mut code).await?;
    match code[0] {
        STATUS_OK => Ok(Ok(())),
        STATUS_ERROR => {
            let mut len_bytes = [0_u8; 2];
            reader.read_exact(&mut len_bytes).await?;
            let len = u16::from_be_bytes(len_bytes) as usize;
            let mut buf = vec![0_u8; len];
            reader.read_exact(&mut buf).await?;
            let message = String::from_utf8(buf)?;
            Ok(Err(message))
        }
        other => Err(ProtocolError::InvalidStatus(other)),
    }
}

fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::{
        read_manifest_chunks, read_message, read_status, read_stream_kind, read_u32_be,
        write_batch_header, write_manifest_chunks, write_message, write_single_file_header,
        write_status_error, write_status_ok, write_u32_be, ManifestEntry, ProtocolError,
        TransferHeader, BATCH_END_SENTINEL, HASH_ALGORITHM, MAX_MESSAGE_LENGTH,
        STREAM_KIND_BATCH_FILES, STREAM_KIND_SINGLE_FILE, VERSION,
    };

    #[tokio::test]
    async fn header_message_should_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let expected = TransferHeader {
            version: VERSION,
            total_files: 12,
            total_bytes: 4096,
            hash_algorithm: HASH_ALGORITHM.to_owned(),
        };
        let (mut writer, mut reader) = tokio::io::duplex(1024);

        write_message(&mut writer, &expected).await?;
        let actual: TransferHeader = read_message(&mut reader).await?;

        assert_eq!(actual, expected);
        Ok(())
    }

    #[tokio::test]
    async fn manifest_chunks_should_round_trip_across_multiple_frames(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Construct > 300 KiB of entries to force multi-chunk streaming.
        let entries: Vec<ManifestEntry> = (0..1_200)
            .map(|i| ManifestEntry {
                path: format!("dir-{:04}/subdir/{}.bin", i, "a".repeat(250)),
                size: i as u64,
            })
            .collect();
        let (mut writer, mut reader) = tokio::io::duplex(512 * 1024);

        let expected = entries.clone();
        let write_task =
            tokio::spawn(async move { write_manifest_chunks(&mut writer, &entries).await });
        let actual = read_manifest_chunks(&mut reader, Some(expected.len())).await?;
        write_task.await??;

        assert_eq!(actual, expected);
        Ok(())
    }

    #[tokio::test]
    async fn binary_stream_headers_should_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let (mut writer, mut reader) = tokio::io::duplex(64);

        write_single_file_header(&mut writer, 42).await?;
        write_batch_header(&mut writer).await?;
        write_u32_be(&mut writer, BATCH_END_SENTINEL).await?;

        assert_eq!(
            read_stream_kind(&mut reader).await?,
            STREAM_KIND_SINGLE_FILE
        );
        assert_eq!(read_u32_be(&mut reader).await?, 42);
        assert_eq!(
            read_stream_kind(&mut reader).await?,
            STREAM_KIND_BATCH_FILES
        );
        assert_eq!(read_u32_be(&mut reader).await?, BATCH_END_SENTINEL);
        Ok(())
    }

    #[tokio::test]
    async fn binary_status_replies_should_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let (mut writer, mut reader) = tokio::io::duplex(256);

        write_status_ok(&mut writer).await?;
        write_status_error(&mut writer, "BLAKE3 digest mismatch").await?;

        assert_eq!(read_status(&mut reader).await?, Ok(()));
        assert_eq!(
            read_status(&mut reader).await?,
            Err("BLAKE3 digest mismatch".to_owned())
        );
        Ok(())
    }

    #[tokio::test]
    async fn read_status_should_reject_unknown_code() -> Result<(), Box<dyn std::error::Error>> {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_all(&[0x7f]).await?;

        let error = read_status(&mut reader).await.unwrap_err();

        assert!(matches!(error, ProtocolError::InvalidStatus(0x7f)));
        Ok(())
    }

    #[tokio::test]
    async fn read_message_should_reject_oversized_declared_length(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (mut writer, mut reader) = tokio::io::duplex(4);
        writer
            .write_all(&((MAX_MESSAGE_LENGTH + 1) as u32).to_be_bytes())
            .await?;

        let error = read_message::<_, TransferHeader>(&mut reader)
            .await
            .unwrap_err();

        assert!(matches!(error, ProtocolError::MessageTooLarge { .. }));
        Ok(())
    }

    #[tokio::test]
    async fn read_message_should_reject_truncated_payload() -> Result<(), Box<dyn std::error::Error>>
    {
        let (mut writer, mut reader) = tokio::io::duplex(32);
        writer.write_all(&4_u32.to_be_bytes()).await?;
        writer.write_all(b"{}\n").await?;
        writer.shutdown().await?;

        let error = read_message::<_, TransferHeader>(&mut reader)
            .await
            .unwrap_err();

        assert!(matches!(error, ProtocolError::Io(_)));
        Ok(())
    }

    #[tokio::test]
    async fn read_message_should_reject_malformed_json() -> Result<(), Box<dyn std::error::Error>> {
        let payload = b"not-json";
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&(payload.len() as u32).to_be_bytes())
            .await?;
        writer.write_all(payload).await?;

        let error = read_message::<_, TransferHeader>(&mut reader)
            .await
            .unwrap_err();

        assert!(matches!(error, ProtocolError::Json(_)));
        Ok(())
    }

    #[tokio::test]
    async fn write_message_should_reject_oversized_serialized_payload(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let payload = "x".repeat(MAX_MESSAGE_LENGTH);
        let (mut writer, _reader) = tokio::io::duplex(64);

        let error = write_message(&mut writer, &payload).await.unwrap_err();

        assert!(matches!(error, ProtocolError::MessageTooLarge { .. }));
        Ok(())
    }
}
