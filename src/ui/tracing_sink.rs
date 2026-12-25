//! Single-subscriber tracing router separating stderr output from fullscreen TUI log buffers.
//!
//! Installing one global subscriber whose sink switches between [`LogTarget::Stderr`] and
//! [`LogTarget::Buffer`] prevents background tracing events from corrupting active alternate-screen
//! frames while still preserving bounded, sanitized diagnostics for log drawers and stderr output.

#[cfg(any(feature = "tui", test))]
use std::collections::VecDeque;
#[cfg(any(feature = "tui", test))]
use std::sync::Mutex;
use std::{
    fmt::{self, Write as FmtWrite},
    io::{self, Write as IoWrite},
    sync::{Arc, PoisonError, RwLock},
};

use anyhow::{Context, Result};
use tracing::{
    field::{Field, Visit},
    Event, Level, Subscriber,
};
use tracing_subscriber::{
    layer::{Context as LayerContext, SubscriberExt},
    util::SubscriberInitExt,
    EnvFilter, Layer,
};

use super::sanitize::sanitize_plain;

/// Maximum number of log entries retained in a [`LogBuffer`].
#[cfg(any(feature = "tui", test))]
pub const MAX_LOG_RECORDS: usize = 256;

/// Maximum UTF-8 byte length of a single sanitized log entry message.
pub const MAX_LOG_RECORD_BYTES: usize = 512;

/// Single sanitized tracing record captured in a [`LogBuffer`].
#[cfg(any(feature = "tui", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Severity level emitted by tracing.
    pub level: Level,
    /// Plain, ANSI-free, byte-bounded log message.
    pub message: String,
}

/// Thread-safe bounded ring buffer for tracing records displayed inside a fullscreen TUI.
#[cfg(any(feature = "tui", test))]
#[derive(Debug, Default)]
pub struct LogBuffer {
    entries: Mutex<VecDeque<LogEntry>>,
}

#[cfg(any(feature = "tui", test))]
impl LogBuffer {
    /// Creates an empty bounded log buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sanitizes, truncates to [`MAX_LOG_RECORD_BYTES`] on a UTF-8 boundary, and appends a record.
    ///
    /// Drops the oldest entry once [`MAX_LOG_RECORDS`] entries are already stored.
    pub fn push(&self, level: Level, raw_message: &str) {
        let mut sanitized = sanitize_plain(raw_message);
        truncate_utf8_bytes(&mut sanitized, MAX_LOG_RECORD_BYTES);

        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        while entries.len() >= MAX_LOG_RECORDS {
            entries.pop_front();
        }
        entries.push_back(LogEntry {
            level,
            message: sanitized,
        });
    }

    /// Returns a cloned snapshot of buffered entries in chronological order.
    #[cfg(test)]
    pub fn snapshot(&self) -> Vec<LogEntry> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.iter().cloned().collect()
    }

    /// Returns a cloned snapshot of at most the last `max_entries` buffered entries in order.
    pub fn tail_snapshot(&self, max_entries: usize) -> Vec<LogEntry> {
        if max_entries == 0 {
            return Vec::new();
        }
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let skip = entries.len().saturating_sub(max_entries);
        entries.iter().skip(skip).cloned().collect()
    }

    /// Returns the number of entries currently buffered.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Destination sink for routed tracing events.
#[derive(Debug, Clone)]
pub enum LogTarget {
    /// Write sanitized single-line records directly to stderr.
    Stderr,
    /// Capture sanitized records into a bounded in-memory ring buffer.
    #[cfg(any(feature = "tui", test))]
    Buffer(Arc<LogBuffer>),
}

/// Switchable tracing layer handle installed once at process startup.
#[derive(Debug, Clone)]
pub struct LogRouter {
    target: Arc<RwLock<LogTarget>>,
}

impl LogRouter {
    /// Creates a new router targeting `initial`.
    pub fn new(initial: LogTarget) -> Self {
        Self {
            target: Arc::new(RwLock::new(initial)),
        }
    }

    /// Atomically swaps the destination sink for subsequent tracing events.
    #[cfg(any(feature = "tui", test))]
    pub fn set_target(&self, target: LogTarget) {
        let mut guard = self.target.write().unwrap_or_else(PoisonError::into_inner);
        *guard = target;
    }

    /// Returns a clone of the active destination sink.
    pub fn target(&self) -> LogTarget {
        self.target
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn emit(&self, level: Level, raw_message: &str) {
        match self.target() {
            #[cfg(any(feature = "tui", test))]
            LogTarget::Buffer(buffer) => buffer.push(level, raw_message),
            LogTarget::Stderr => {
                let mut sanitized = sanitize_plain(raw_message);
                truncate_utf8_bytes(&mut sanitized, MAX_LOG_RECORD_BYTES);
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "{level} {sanitized}");
            }
        }
    }
}

impl<S: Subscriber> Layer<S> for LogRouter {
    fn on_event(&self, event: &Event<'_>, _ctx: LayerContext<'_, S>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        self.emit(*event.metadata().level(), &visitor.finish());
    }
}

/// Installs the single global tracing subscriber backed by a switchable [`LogRouter`].
///
/// # Errors
///
/// Returns an error if a global tracing subscriber has already been installed.
pub fn init_tracing(verbosity: u8, initial_target: LogTarget) -> Result<LogRouter> {
    let default_filter = match verbosity {
        0 => "gitler=warn",
        1 => "gitler=info",
        _ => "gitler=debug",
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let router = LogRouter::new(initial_target);

    tracing_subscriber::registry()
        .with(filter)
        .with(router.clone())
        .try_init()
        .context("failed to initialize logging")?;
    Ok(router)
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: String,
}

impl MessageVisitor {
    fn append_field(&mut self, name: &str, value: fmt::Arguments<'_>) {
        if !self.fields.is_empty() {
            self.fields.push(' ');
        }
        let _ = write!(self.fields, "{name}={value}");
    }

    fn finish(self) -> String {
        match (self.message, self.fields.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} {}", self.fields),
            (None, _) => self.fields,
        }
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.append_field(field.name(), format_args!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.append_field(field.name(), format_args!("{value}"));
        }
    }
}

/// Truncates `text` to at most `max_bytes` bytes without splitting a UTF-8 code point.
///
/// Uses `str::is_char_boundary` rather than `floor_char_boundary` to remain compatible with
/// MSRV 1.88.
fn truncate_utf8_bytes(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    text.truncate(boundary);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tracing::Level;

    use super::{LogBuffer, LogRouter, LogTarget, MAX_LOG_RECORDS, MAX_LOG_RECORD_BYTES};

    #[test]
    fn buffer_should_bound_records_to_max_capacity() {
        let buffer = LogBuffer::new();
        for idx in 0..(MAX_LOG_RECORDS + 44) {
            buffer.push(Level::INFO, &format!("msg-{idx}"));
        }

        let snapshot = buffer.snapshot();
        assert_eq!(snapshot.len(), MAX_LOG_RECORDS);
        assert_eq!(snapshot[0].message, "msg-44");
        assert_eq!(
            snapshot[MAX_LOG_RECORDS - 1].message,
            format!("msg-{}", MAX_LOG_RECORDS + 43)
        );
    }

    #[test]
    fn buffer_should_truncate_long_utf8_messages_cleanly() {
        let buffer = LogBuffer::new();
        // 3-byte UTF-8 characters so byte 512 falls mid-character.
        let long = "日".repeat(4_000);
        buffer.push(Level::WARN, &long);

        let snapshot = buffer.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert!(snapshot[0].message.len() <= MAX_LOG_RECORD_BYTES);
        assert_eq!(snapshot[0].message.len(), 510);
        assert!(snapshot[0].message.chars().all(|c| c == '日'));
    }

    #[test]
    fn buffer_should_strip_ansi_and_control_sequences() {
        let buffer = LogBuffer::new();
        buffer.push(Level::ERROR, "boom \x1b[31mred\x1b[0m\x1b]0;evil\x07\r\n");

        let snapshot = buffer.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].level, Level::ERROR);
        assert_eq!(snapshot[0].message, "boom red");
    }

    #[test]
    fn buffer_tail_snapshot_should_return_last_entries_in_chronological_order() {
        let buffer = LogBuffer::new();
        assert!(buffer.tail_snapshot(5).is_empty());

        for idx in 0..10 {
            buffer.push(Level::INFO, &format!("msg-{idx}"));
        }

        assert!(buffer.tail_snapshot(0).is_empty());
        let last_three: Vec<String> = buffer
            .tail_snapshot(3)
            .into_iter()
            .map(|entry| entry.message)
            .collect();
        assert_eq!(last_three, vec!["msg-7", "msg-8", "msg-9"]);

        assert_eq!(buffer.tail_snapshot(10).len(), 10);
        assert_eq!(buffer.tail_snapshot(50).len(), 10);
    }

    #[test]
    fn router_should_switch_target_buffer() {
        let first = Arc::new(LogBuffer::new());
        let second = Arc::new(LogBuffer::new());
        let router = LogRouter::new(LogTarget::Buffer(Arc::clone(&first)));
        router.emit(Level::INFO, "first-msg");
        router.set_target(LogTarget::Buffer(Arc::clone(&second)));
        router.emit(Level::WARN, "second-msg");

        assert_eq!(first.len(), 1);
        assert_eq!(first.snapshot()[0].message, "first-msg");
        assert_eq!(second.len(), 1);
        assert_eq!(second.snapshot()[0].message, "second-msg");
    }
}
