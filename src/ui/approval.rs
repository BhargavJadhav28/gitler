//! Cancellation-safe approval broker for fullscreen TUI mode and stderr-safe line fallback.
//!
//! Fullscreen sessions route requests through a bounded async channel whose pending entries carry
//! an RAII drop guard. Line-oriented fallback (`--plain`, `--json`, `--quiet`, redirected human
//! output, or builds without `feature = "tui"`) shares a single persistent lazy stdin reader
//! thread so dropped approval futures never leak threads, never retain manifests, never deadlock
//! stderr/stdout locks, and never let stale input approve a future transfer.

use std::{
    io::{self, BufRead, IsTerminal, Write},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex as StdMutex, OnceLock, PoisonError,
    },
};

#[cfg(feature = "tui")]
use tokio::sync::mpsc;
use tokio::sync::{oneshot, Mutex};

#[cfg(feature = "tui")]
use crate::transfer::TransferId;
use crate::transfer::{ApprovalFuture, ApprovalHandler, ApprovalRequest, TransferError};

use super::{
    sanitize::{has_suspicious_chars, sanitize_for_inspection},
    telemetry::format_bytes,
};

/// Capacity of the bounded channel carrying approval requests and cancellations to the TUI.
///
/// Sized well above the receiver's `MAX_ACTIVE_TRANSFERS` (`8`) so concurrent requests and
/// cancellation notifications enqueue without starving one another.
#[cfg(feature = "tui")]
pub const APPROVAL_BROKER_CAPACITY: usize = 32;

const PREVIEW_FILE_LIMIT: usize = 5;
const CANCEL_NOTICE: &str = "\n(request cancelled)\n";
const CANCEL_BARRIER_NOTICE: &str = "\nPrevious transfer was cancelled while awaiting input. Press Enter to clear buffered input and review the next request: ";

type RegisteredPrompt = (u64, oneshot::Receiver<io::Result<bool>>);

/// Incoming approval request awaiting an explicit human decision bound to `request_id`.
#[cfg(feature = "tui")]
#[derive(Debug)]
pub struct PendingApproval {
    /// Unique monotonic identifier assigned by [`ApprovalBroker`].
    pub request_id: u64,
    /// Transfer metadata and shared immutable manifest (`Arc<[ManifestEntry]>`).
    pub request: ApprovalRequest,
    /// One-shot reply channel accepting `true` to receive or `false` to decline.
    pub reply: oneshot::Sender<bool>,
}

/// Event delivered from [`ApprovalBroker`] to the fullscreen receiver UI loop.
#[cfg(feature = "tui")]
#[derive(Debug)]
pub enum BrokerEvent {
    /// A new incoming transfer requires explicit approval.
    Requested(PendingApproval),
    /// An in-flight approval future was dropped before a decision was received.
    Cancelled {
        /// Identifier originally assigned in [`BrokerEvent::Requested`].
        request_id: u64,
        /// Correlated transfer identifier.
        transfer_id: TransferId,
    },
}

/// Cancellation-safe [`ApprovalHandler`] forwarding requests to a bounded UI channel.
///
/// Cloning [`ApprovalRequest`] only increments the reference count on its shared manifest slice;
/// manifest entry strings are never deep-copied.
#[cfg(feature = "tui")]
#[derive(Debug)]
pub struct ApprovalBroker {
    tx: mpsc::Sender<BrokerEvent>,
    next_id: AtomicU64,
}

/// Creates a bounded [`ApprovalBroker`] paired with its UI-side event receiver.
#[cfg(feature = "tui")]
pub fn approval_broker() -> (Arc<ApprovalBroker>, mpsc::Receiver<BrokerEvent>) {
    let (tx, rx) = mpsc::channel(APPROVAL_BROKER_CAPACITY);
    let broker = Arc::new(ApprovalBroker {
        tx,
        next_id: AtomicU64::new(1),
    });
    (broker, rx)
}

#[cfg(feature = "tui")]
#[derive(Debug)]
struct ApprovalDropGuard {
    request_id: u64,
    transfer_id: TransferId,
    tx: mpsc::Sender<BrokerEvent>,
    decided: bool,
}

#[cfg(feature = "tui")]
impl Drop for ApprovalDropGuard {
    fn drop(&mut self) {
        if !self.decided {
            let _ = self.tx.try_send(BrokerEvent::Cancelled {
                request_id: self.request_id,
                transfer_id: self.transfer_id,
            });
        }
    }
}

#[cfg(feature = "tui")]
impl ApprovalHandler for ApprovalBroker {
    fn approve<'a>(&'a self, request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        let tx = self.tx.clone();
        let request_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let transfer_id = request.transfer_id;

        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel::<bool>();
            let pending = PendingApproval {
                request_id,
                request: request.clone(),
                reply: reply_tx,
            };
            if tx.send(BrokerEvent::Requested(pending)).await.is_err() {
                // UI receiver closed or dropped: fail closed.
                return Ok(false);
            }

            let mut guard = ApprovalDropGuard {
                request_id,
                transfer_id,
                tx,
                decided: false,
            };

            let outcome = reply_rx.await;
            guard.decided = true;
            // Dropping reply_tx without sending fails closed.
            Ok(matches!(outcome, Ok(true)))
        })
    }
}

#[derive(Debug)]
enum ReaderState {
    NotStarted,
    Running,
    Eof,
    Failed(String),
}

type PromptSlot = Option<(u64, oneshot::Sender<io::Result<bool>>)>;

#[derive(Debug)]
struct LinePromptBroker {
    active_prompt_id: Arc<AtomicU64>,
    slot: Arc<StdMutex<PromptSlot>>,
    reader_state: Arc<StdMutex<ReaderState>>,
    prior_prompt_cancelled: AtomicBool,
    next_id: AtomicU64,
    gate: Arc<Mutex<()>>,
}

impl LinePromptBroker {
    fn new() -> Self {
        Self {
            active_prompt_id: Arc::new(AtomicU64::new(0)),
            slot: Arc::new(StdMutex::new(None)),
            reader_state: Arc::new(StdMutex::new(ReaderState::NotStarted)),
            prior_prompt_cancelled: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
            gate: Arc::new(Mutex::new(())),
        }
    }

    fn is_eof(&self) -> bool {
        let state = self
            .reader_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        matches!(*state, ReaderState::Eof)
    }

    fn ensure_stdin_reader(&self) -> Result<(), TransferError> {
        let mut state = self
            .reader_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match &*state {
            ReaderState::Running | ReaderState::Eof => return Ok(()),
            ReaderState::Failed(msg) => return Err(TransferError::ApprovalIo(msg.clone())),
            ReaderState::NotStarted => {}
        }

        let active_prompt_id = Arc::clone(&self.active_prompt_id);
        let slot = Arc::clone(&self.slot);
        let reader_state = Arc::clone(&self.reader_state);
        std::thread::Builder::new()
            .name("gitler-approval-line".to_owned())
            .spawn(move || {
                let stdin = io::stdin();
                let mut reader = stdin.lock();
                run_reader_loop(&mut reader, &active_prompt_id, &slot, &reader_state);
            })
            .map_err(|error| TransferError::ApprovalTask(error.to_string()))?;

        *state = ReaderState::Running;
        Ok(())
    }

    #[cfg(test)]
    fn start_with_reader<R: BufRead + Send + 'static>(&self, mut reader: R) -> Result<(), String> {
        let mut state = self
            .reader_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !matches!(*state, ReaderState::NotStarted) {
            return Ok(());
        }
        let active_prompt_id = Arc::clone(&self.active_prompt_id);
        let slot = Arc::clone(&self.slot);
        let reader_state = Arc::clone(&self.reader_state);
        std::thread::Builder::new()
            .name("gitler-approval-line-test".to_owned())
            .spawn(move || {
                run_reader_loop(&mut reader, &active_prompt_id, &slot, &reader_state);
            })
            .map_err(|error| error.to_string())?;
        *state = ReaderState::Running;
        Ok(())
    }

    fn register_prompt(&self) -> Result<Option<RegisteredPrompt>, TransferError> {
        // Lock order: `reader_state` -> `slot` (matches reader shutdown paths).
        let state = self
            .reader_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match &*state {
            ReaderState::Eof => return Ok(None),
            ReaderState::Failed(msg) => return Err(TransferError::ApprovalIo(msg.clone())),
            ReaderState::NotStarted | ReaderState::Running => {}
        }

        let prompt_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel::<io::Result<bool>>();
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        *slot = Some((prompt_id, tx));
        self.active_prompt_id.store(prompt_id, Ordering::Release);
        Ok(Some((prompt_id, rx)))
    }

    fn clear_prompt(&self, prompt_id: u64) -> bool {
        if self
            .active_prompt_id
            .compare_exchange(prompt_id, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.as_ref().is_some_and(|(id, _)| *id == prompt_id) {
                slot.take();
                return true;
            }
        }
        false
    }
}

fn global_line_broker() -> &'static LinePromptBroker {
    static BROKER: OnceLock<LinePromptBroker> = OnceLock::new();
    BROKER.get_or_init(LinePromptBroker::new)
}

fn run_reader_loop<R: BufRead>(
    reader: &mut R,
    active_prompt_id: &AtomicU64,
    slot: &StdMutex<PromptSlot>,
    reader_state: &StdMutex<ReaderState>,
) {
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                let mut state = reader_state.lock().unwrap_or_else(PoisonError::into_inner);
                *state = ReaderState::Eof;
                deliver_answer(active_prompt_id, slot, Ok(false));
                break;
            }
            Ok(_) => {
                let accepted = parse_approval_answer(&line);
                deliver_answer(active_prompt_id, slot, Ok(accepted));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let message = err.to_string();
                let mut state = reader_state.lock().unwrap_or_else(PoisonError::into_inner);
                *state = ReaderState::Failed(message);
                deliver_answer(active_prompt_id, slot, Err(err));
                break;
            }
        }
    }
}

fn deliver_answer(
    active_prompt_id: &AtomicU64,
    slot: &StdMutex<PromptSlot>,
    result: io::Result<bool>,
) {
    let sender = {
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        match guard.take() {
            Some((id, tx)) => {
                if active_prompt_id
                    .compare_exchange(id, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    Some(tx)
                } else {
                    None
                }
            }
            None => None,
        }
    };
    if let Some(tx) = sender {
        let _ = tx.send(result);
    }
}

struct LinePromptDropGuard<'a> {
    broker: &'a LinePromptBroker,
    prompt_id: u64,
    use_stderr: bool,
    emit_cancel_notice: bool,
    completed: bool,
}

impl Drop for LinePromptDropGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let cleared = self.broker.clear_prompt(self.prompt_id);
        if cleared {
            // Keep a cancellation barrier armed until a fresh line is consumed and discarded.
            self.broker
                .prior_prompt_cancelled
                .store(true, Ordering::Release);
            if self.emit_cancel_notice {
                let _ = write_output_text(self.use_stderr, CANCEL_NOTICE);
            }
        }
    }
}

fn write_output_text(use_stderr: bool, text: &str) -> io::Result<()> {
    if use_stderr {
        let stderr = io::stderr();
        let mut writer = stderr.lock();
        writer.write_all(text.as_bytes())?;
        writer.flush()
    } else {
        let stdout = io::stdout();
        let mut writer = stdout.lock();
        writer.write_all(text.as_bytes())?;
        writer.flush()
    }
}

/// Serialized line-oriented [`ApprovalHandler`] for `--plain`, `--json`, and `--quiet` modes.
///
/// Shares a single process-wide lazy stdin reader thread so cancelled prompts exit immediately
/// without leaking OS threads, retaining manifests, or applying stale input to future transfers.
/// When `use_stderr` is `true`, prompts and previews are written strictly to `stderr` so
/// structured `stdout` output is never contaminated.
#[derive(Debug)]
pub struct LineApprovalHandler {
    use_stderr: bool,
}

impl LineApprovalHandler {
    /// Creates a line-oriented approval handler.
    ///
    /// Pass `use_stderr = true` whenever `stdout` carries machine-readable, quiet, or redirected
    /// output.
    pub fn new(use_stderr: bool) -> Self {
        Self { use_stderr }
    }
}

impl ApprovalHandler for LineApprovalHandler {
    fn approve<'a>(&'a self, request: &'a ApprovalRequest) -> ApprovalFuture<'a> {
        let use_stderr = self.use_stderr;
        // Format synchronously only when interactive so the returned future never holds `request`.
        let prompt = if check_terminal_available(
            io::stdin().is_terminal(),
            io::stderr().is_terminal(),
            use_stderr,
        )
        .is_ok()
        {
            Some(format_approval_prompt(request))
        } else {
            None
        };
        Box::pin(async move {
            let Some(prompt) = prompt else {
                return Err(TransferError::NonInteractiveApprovalRequired);
            };

            let broker = global_line_broker();
            let _gate = broker.gate.lock().await;
            check_terminal_available(
                io::stdin().is_terminal(),
                io::stderr().is_terminal(),
                use_stderr,
            )?;

            broker.ensure_stdin_reader()?;
            run_broker_prompt(broker, &prompt, use_stderr, write_output_text).await
        })
    }
}

async fn run_broker_prompt<F>(
    broker: &LinePromptBroker,
    prompt: &str,
    use_stderr: bool,
    mut write_text: F,
) -> Result<bool, TransferError>
where
    F: FnMut(bool, &str) -> io::Result<()> + Send,
{
    if broker.prior_prompt_cancelled.load(Ordering::Acquire) {
        let Some((barrier_id, barrier_rx)) = broker.register_prompt()? else {
            // Stdin already reached EOF: fail closed immediately.
            return Ok(false);
        };

        let mut barrier_guard = LinePromptDropGuard {
            broker,
            prompt_id: barrier_id,
            use_stderr,
            emit_cancel_notice: false,
            completed: false,
        };

        // Discard any partial input left buffered when the prior prompt was cancelled.
        if let Err(err) = write_text(use_stderr, CANCEL_BARRIER_NOTICE) {
            barrier_guard.completed = true;
            broker.clear_prompt(barrier_id);
            return Err(TransferError::ApprovalIo(err.to_string()));
        }

        let barrier_result = barrier_rx.await;
        barrier_guard.completed = true;
        match barrier_result {
            Err(recv_err) => return Err(TransferError::ApprovalTask(recv_err.to_string())),
            Ok(Err(io_err)) => return Err(TransferError::ApprovalIo(io_err.to_string())),
            Ok(Ok(_discarded_answer)) => {
                if broker.is_eof() {
                    return Ok(false);
                }
                broker
                    .prior_prompt_cancelled
                    .store(false, Ordering::Release);
            }
        }
    }

    let Some((prompt_id, rx)) = broker.register_prompt()? else {
        // Stdin already reached EOF: fail closed immediately.
        return Ok(false);
    };

    let mut guard = LinePromptDropGuard {
        broker,
        prompt_id,
        use_stderr,
        emit_cancel_notice: true,
        completed: false,
    };

    // Output lock is acquired and released strictly before waiting for stdin input.
    if let Err(err) = write_text(use_stderr, prompt) {
        guard.emit_cancel_notice = false;
        guard.completed = true;
        broker.clear_prompt(prompt_id);
        return Err(TransferError::ApprovalIo(err.to_string()));
    }

    let outcome = rx
        .await
        .map_err(|error| TransferError::ApprovalTask(error.to_string()))?
        .map_err(|error| TransferError::ApprovalIo(error.to_string()));
    guard.completed = true;
    outcome
}

#[cfg(test)]
async fn approve_with_broker<F>(
    broker: &LinePromptBroker,
    request: &ApprovalRequest,
    use_stderr: bool,
    write_text: F,
) -> Result<bool, TransferError>
where
    F: FnMut(bool, &str) -> io::Result<()> + Send,
{
    let prompt = format_approval_prompt(request);
    let _gate = broker.gate.lock().await;
    run_broker_prompt(broker, &prompt, use_stderr, write_text).await
}

fn check_terminal_available(
    stdin_is_tty: bool,
    stderr_is_tty: bool,
    use_stderr: bool,
) -> Result<(), TransferError> {
    if !stdin_is_tty || (use_stderr && !stderr_is_tty) {
        return Err(TransferError::NonInteractiveApprovalRequired);
    }
    Ok(())
}

fn format_approval_prompt(request: &ApprovalRequest) -> String {
    let file_count = request.files.len();
    let mut out = String::new();
    out.push_str("\nIncoming transfer request\n");
    out.push_str(&format!("  From:  {}\n", request.remote));
    out.push_str(&format!(
        "  Total: {} file{} ({})\n",
        file_count,
        plural_suffix(file_count),
        format_bytes(request.total_bytes),
    ));

    let mut had_suspicious = false;
    let mut preview_lines = String::new();
    for entry in request.files.iter().take(PREVIEW_FILE_LIMIT) {
        let inspected = sanitize_for_inspection(&entry.path);
        if inspected.had_suspicious {
            had_suspicious = true;
        }
        preview_lines.push_str(&format!(
            "  - {} ({})\n",
            inspected.display,
            format_bytes(entry.size),
        ));
    }

    if !had_suspicious {
        for entry in request.files.iter().skip(PREVIEW_FILE_LIMIT) {
            if has_suspicious_chars(&entry.path) {
                had_suspicious = true;
                break;
            }
        }
    }

    if had_suspicious {
        out.push_str(
            "  ! Warning: suspicious escape, control, bidi, or invisible characters detected in filenames\n",
        );
    }

    out.push_str("  Files:\n");
    out.push_str(&preview_lines);
    let remaining = file_count.saturating_sub(PREVIEW_FILE_LIMIT);
    if remaining > 0 {
        out.push_str(&format!("  - and {remaining} more\n"));
    }
    out.push_str("\nAccept this transfer? [y/N] ");
    out
}

#[cfg(test)]
fn prompt_with_io<R: BufRead, W: Write>(
    request: &ApprovalRequest,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<bool> {
    let prompt = format_approval_prompt(request);
    writer.write_all(prompt.as_bytes())?;
    writer.flush()?;

    let mut answer = String::new();
    reader.read_line(&mut answer)?;
    Ok(parse_approval_answer(&answer))
}

fn parse_approval_answer(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn plural_suffix(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "s"
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::Future,
        io::{self, BufRead, Cursor, Read},
        net::SocketAddr,
        sync::{atomic::Ordering, mpsc as std_mpsc, Arc},
        time::Duration,
    };

    use tokio::time::timeout;

    #[cfg(feature = "tui")]
    use crate::transfer::ApprovalHandler;
    use crate::{
        protocol::ManifestEntry,
        transfer::{ApprovalRequest, TransferError, TransferId},
    };

    #[cfg(feature = "tui")]
    use super::{approval_broker, BrokerEvent, APPROVAL_BROKER_CAPACITY};
    use super::{
        approve_with_broker, check_terminal_available, parse_approval_answer, prompt_with_io,
        LinePromptBroker, LinePromptDropGuard, CANCEL_BARRIER_NOTICE,
    };

    struct ChannelReader {
        rx: std_mpsc::Receiver<Vec<u8>>,
        pending: Vec<u8>,
        offset: usize,
    }

    impl ChannelReader {
        fn new(rx: std_mpsc::Receiver<Vec<u8>>) -> Self {
            Self {
                rx,
                pending: Vec::new(),
                offset: 0,
            }
        }
    }

    impl Read for ChannelReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let available = self.fill_buf()?;
            let n = available.len().min(buf.len());
            buf[..n].copy_from_slice(&available[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for ChannelReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.offset >= self.pending.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.pending = chunk;
                        self.offset = 0;
                    }
                    Err(_) => {
                        self.pending.clear();
                        self.offset = 0;
                        return Ok(&[]);
                    }
                }
            }
            Ok(&self.pending[self.offset..])
        }

        fn consume(&mut self, amt: usize) {
            self.offset = self.offset.saturating_add(amt).min(self.pending.len());
        }
    }

    fn make_request(transfer_id: TransferId, files: Arc<[ManifestEntry]>) -> ApprovalRequest {
        let total_bytes = files
            .iter()
            .fold(0_u64, |acc, f| acc.saturating_add(f.size));
        ApprovalRequest {
            transfer_id,
            remote: SocketAddr::from(([192, 168, 1, 20], 4242)),
            files,
            total_bytes,
        }
    }

    #[cfg(feature = "tui")]
    fn sample_files(name: &str) -> Arc<[ManifestEntry]> {
        Arc::from(vec![ManifestEntry {
            path: name.to_owned(),
            size: 1024,
        }])
    }

    #[cfg(feature = "tui")]
    #[tokio::test]
    async fn approval_broker_should_bind_accept_and_decline_to_exact_request_id() {
        let (broker, mut rx) = approval_broker();
        let files_a = sample_files("alpha.txt");
        let files_b = sample_files("beta.txt");
        let req_a = make_request(10, Arc::clone(&files_a));
        let req_b = make_request(11, Arc::clone(&files_b));

        let broker_a = Arc::clone(&broker);
        let task_a = tokio::spawn(async move { broker_a.approve(&req_a).await });
        let broker_b = Arc::clone(&broker);
        let task_b = tokio::spawn(async move { broker_b.approve(&req_b).await });

        let mut pending = Vec::new();
        for _ in 0..2 {
            match timeout(Duration::from_secs(1), rx.recv()).await {
                Ok(Some(BrokerEvent::Requested(req))) => pending.push(req),
                other => panic!("expected Requested event, got {other:?}"),
            }
        }

        // Resolve second request as accept and first as decline to verify exact binding.
        let (first, second) = if pending[0].request.transfer_id == 10 {
            let b = pending.pop().unwrap_or_else(|| unreachable!());
            let a = pending.pop().unwrap_or_else(|| unreachable!());
            (a, b)
        } else {
            let a = pending.pop().unwrap_or_else(|| unreachable!());
            let b = pending.pop().unwrap_or_else(|| unreachable!());
            (a, b)
        };
        assert_ne!(first.request_id, second.request_id);
        assert!(second.reply.send(true).is_ok());
        assert!(first.reply.send(false).is_ok());

        assert!(matches!(task_a.await, Ok(Ok(false))));
        assert!(matches!(task_b.await, Ok(Ok(true))));
    }

    #[cfg(feature = "tui")]
    #[tokio::test]
    async fn dropping_in_flight_approval_future_should_emit_cancelled_immediately() {
        let (broker, mut rx) = approval_broker();
        let request = make_request(99, sample_files("large.bin"));

        let mut fut = broker.approve(&request);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());

        let pending = match timeout(Duration::from_secs(1), rx.recv()).await {
            Ok(Some(BrokerEvent::Requested(req))) => req,
            other => panic!("expected Requested event, got {other:?}"),
        };
        let req_id = pending.request_id;

        // Drop the in-flight future before sending any reply.
        drop(fut);

        match timeout(Duration::from_secs(1), rx.recv()).await {
            Ok(Some(BrokerEvent::Cancelled {
                request_id,
                transfer_id,
            })) => {
                assert_eq!(request_id, req_id);
                assert_eq!(transfer_id, 99);
            }
            other => panic!("expected Cancelled event, got {other:?}"),
        }
    }

    #[cfg(feature = "tui")]
    #[tokio::test]
    async fn approval_broker_should_fail_closed_when_receiver_or_reply_is_dropped() {
        let (broker, rx) = approval_broker();
        drop(rx);
        let req = make_request(1, sample_files("secret.txt"));
        assert!(matches!(broker.approve(&req).await, Ok(false)));

        let (broker2, mut rx2) = approval_broker();
        let req2 = make_request(2, sample_files("secret2.txt"));
        let broker_clone = Arc::clone(&broker2);
        let task = tokio::spawn(async move { broker_clone.approve(&req2).await });

        match timeout(Duration::from_secs(1), rx2.recv()).await {
            Ok(Some(BrokerEvent::Requested(pending))) => {
                drop(pending.reply);
            }
            other => panic!("expected Requested event, got {other:?}"),
        }
        assert!(matches!(task.await, Ok(Ok(false))));
    }

    #[cfg(feature = "tui")]
    #[tokio::test]
    async fn approval_broker_should_enqueue_eight_concurrent_requests_without_cloning_manifest() {
        let (broker, mut rx) = approval_broker();
        let shared_manifest = sample_files("shared/manifest.bin");
        let mut handles = Vec::new();

        for idx in 0..8_u64 {
            let broker = Arc::clone(&broker);
            let req = make_request(100 + idx, Arc::clone(&shared_manifest));
            handles.push(tokio::spawn(async move { broker.approve(&req).await }));
        }

        let mut seen_ids = std::collections::HashSet::new();
        for _ in 0..8 {
            match timeout(Duration::from_secs(1), rx.recv()).await {
                Ok(Some(BrokerEvent::Requested(pending))) => {
                    assert!(seen_ids.insert(pending.request_id));
                    assert!(Arc::ptr_eq(&pending.request.files, &shared_manifest));
                    assert!(pending.reply.send(false).is_ok());
                }
                other => panic!("expected Requested event, got {other:?}"),
            }
        }
        assert_eq!(seen_ids.len(), 8);

        for handle in handles {
            assert!(matches!(handle.await, Ok(Ok(false))));
        }
    }

    #[cfg(feature = "tui")]
    #[tokio::test]
    async fn dropping_cancelled_future_on_full_channel_should_not_block_or_panic() {
        let (broker, _rx) = approval_broker();
        let reqs: Vec<_> = (0..(APPROVAL_BROKER_CAPACITY as u64))
            .map(|idx| make_request(idx, sample_files("fill.bin")))
            .collect();
        let mut futures = Vec::with_capacity(reqs.len());
        for req in &reqs {
            let mut fut = broker.approve(req);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            futures.push(fut);
        }
        // Channel is now completely full; dropping must remain non-blocking.
        drop(futures);
    }

    #[tokio::test]
    async fn line_broker_should_discard_stale_input_after_cancel_and_serve_next_prompt() {
        let (tx_in, rx_in) = std_mpsc::channel::<Vec<u8>>();
        let broker = LinePromptBroker::new();
        assert!(broker.start_with_reader(ChannelReader::new(rx_in)).is_ok());

        // First prompt is cancelled immediately via drop guard before input arrives.
        let (id1, rx1) = broker
            .register_prompt()
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert_eq!(broker.active_prompt_id.load(Ordering::Acquire), id1);
        let guard1 = LinePromptDropGuard {
            broker: &broker,
            prompt_id: id1,
            use_stderr: true,
            emit_cancel_notice: false,
            completed: false,
        };
        drop(guard1);
        drop(rx1);
        assert_eq!(broker.active_prompt_id.load(Ordering::Acquire), 0);
        assert!(broker.prior_prompt_cancelled.load(Ordering::Acquire));

        // A delayed "yes" typed for the cancelled prompt must be discarded.
        assert!(tx_in.send(b"yes\n".to_vec()).is_ok());
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Second prompt must NOT inherit the stale "yes"; it receives its own explicit "no".
        let (id2, rx2) = broker
            .register_prompt()
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert_ne!(id1, id2);
        assert!(tx_in.send(b"no\n".to_vec()).is_ok());
        let outcome = timeout(Duration::from_secs(1), rx2).await;
        assert!(matches!(outcome, Ok(Ok(Ok(false)))));
        assert_eq!(broker.active_prompt_id.load(Ordering::Acquire), 0);

        // Third prompt proves the same persistent reader serves subsequent answers.
        let (_id3, rx3) = broker
            .register_prompt()
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert!(tx_in.send(b"y\n".to_vec()).is_ok());
        let outcome3 = timeout(Duration::from_secs(1), rx3).await;
        assert!(matches!(outcome3, Ok(Ok(Ok(true)))));
    }

    #[tokio::test]
    async fn line_broker_should_fail_closed_on_eof_and_not_hang_future_prompts() {
        let (tx_in, rx_in) = std_mpsc::channel::<Vec<u8>>();
        let broker = LinePromptBroker::new();
        assert!(broker.start_with_reader(ChannelReader::new(rx_in)).is_ok());

        let (_id1, rx1) = broker
            .register_prompt()
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        drop(tx_in);
        let outcome = timeout(Duration::from_secs(1), rx1).await;
        assert!(matches!(outcome, Ok(Ok(Ok(false)))));

        // Subsequent prompts immediately observe EOF instead of blocking.
        let next = broker.register_prompt().unwrap_or_else(|_| unreachable!());
        assert!(next.is_none());
    }

    #[test]
    fn line_approval_terminal_check_should_require_tty_and_never_auto_accept() {
        assert!(matches!(
            check_terminal_available(false, true, true),
            Err(TransferError::NonInteractiveApprovalRequired)
        ));
        assert!(matches!(
            check_terminal_available(false, false, false),
            Err(TransferError::NonInteractiveApprovalRequired)
        ));
        assert!(matches!(
            check_terminal_available(true, false, true),
            Err(TransferError::NonInteractiveApprovalRequired)
        ));
        assert!(check_terminal_available(true, false, false).is_ok());
        assert!(check_terminal_available(true, true, true).is_ok());
    }

    #[test]
    fn line_approval_prompt_should_sanitize_filenames_and_warn_on_suspicious_chars() {
        let files: Arc<[ManifestEntry]> = Arc::from(vec![
            ManifestEntry {
                path: "invoice\u{202E}fdp.exe".to_owned(),
                size: 512,
            },
            ManifestEntry {
                path: "notes\x1b[31m.txt".to_owned(),
                size: 64,
            },
        ]);
        let req = make_request(50, files);
        let mut input = Cursor::new(b"y\n");
        let mut output = Vec::new();

        let accepted = prompt_with_io(&req, &mut input, &mut output);
        assert!(matches!(accepted, Ok(true)));
        let rendered = String::from_utf8_lossy(&output);
        assert!(rendered.contains("[U+202E]"));
        assert!(rendered.contains("[ESC]"));
        assert!(rendered.contains("Warning: suspicious"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
    }

    #[test]
    fn line_approval_prompt_should_detect_suspicious_file_beyond_preview_limit() {
        let mut entries: Vec<ManifestEntry> = (0..6)
            .map(|i| ManifestEntry {
                path: format!("clean-{i}.txt"),
                size: 10,
            })
            .collect();
        entries.push(ManifestEntry {
            path: "hidden\u{200B}.sh".to_owned(),
            size: 10,
        });
        let req = make_request(51, Arc::from(entries));
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();

        let accepted = prompt_with_io(&req, &mut input, &mut output);
        assert!(matches!(accepted, Ok(false)));
        let rendered = String::from_utf8_lossy(&output);
        assert!(rendered.contains("Warning: suspicious"));
        assert!(rendered.contains("and 2 more"));
    }

    #[tokio::test]
    async fn line_broker_should_discard_stale_partial_yes_at_cancellation_barrier() {
        let (tx_in, rx_in) = std_mpsc::channel::<Vec<u8>>();
        let broker = Arc::new(LinePromptBroker::new());
        assert!(broker.start_with_reader(ChannelReader::new(rx_in)).is_ok());

        // Sender A is active when the operator types "y" without Enter, then A disconnects.
        let (id_a, rx_a) = broker
            .register_prompt()
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        let guard_a = LinePromptDropGuard {
            broker: &broker,
            prompt_id: id_a,
            use_stderr: true,
            emit_cancel_notice: false,
            completed: false,
        };
        drop(guard_a);
        drop(rx_a);
        assert!(broker.prior_prompt_cancelled.load(Ordering::Acquire));

        // Sender B starts; barrier notice is printed before B's approval prompt.
        let (written_tx, mut written_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let broker_b = Arc::clone(&broker);
        let req_b = make_request(
            2,
            Arc::from(vec![ManifestEntry {
                path: "beta.bin".to_owned(),
                size: 2048,
            }]),
        );
        let task_b = tokio::spawn(async move {
            approve_with_broker(&broker_b, &req_b, true, move |_stderr, text| {
                let _ = written_tx.send(text.to_owned());
                Ok(())
            })
            .await
        });

        let first_msg = timeout(Duration::from_secs(1), written_rx.recv())
            .await
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert_eq!(first_msg, CANCEL_BARRIER_NOTICE);
        assert!(!first_msg.contains("Accept this transfer?"));

        // Operator presses Enter, completing the stale partial "y" into "y\n".
        assert!(tx_in.send(b"y\n".to_vec()).is_ok());

        // Barrier discards "y\n" and only then prints Sender B's real approval prompt.
        let second_msg = timeout(Duration::from_secs(1), written_rx.recv())
            .await
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert!(second_msg.contains("Accept this transfer?"));
        assert!(!task_b.is_finished());
        assert!(!broker.prior_prompt_cancelled.load(Ordering::Acquire));

        // Fresh "n\n" declines Sender B.
        assert!(tx_in.send(b"n\n".to_vec()).is_ok());
        assert!(matches!(task_b.await, Ok(Ok(false))));

        // Repeat the same barrier flow with a fresh "y\n" accepting Sender C.
        let (id_c0, rx_c0) = broker
            .register_prompt()
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        drop(LinePromptDropGuard {
            broker: &broker,
            prompt_id: id_c0,
            use_stderr: true,
            emit_cancel_notice: false,
            completed: false,
        });
        drop(rx_c0);

        let (written_tx2, mut written_rx2) = tokio::sync::mpsc::unbounded_channel::<String>();
        let broker_c = Arc::clone(&broker);
        let req_c = make_request(
            3,
            Arc::from(vec![ManifestEntry {
                path: "gamma.bin".to_owned(),
                size: 512,
            }]),
        );
        let task_c = tokio::spawn(async move {
            approve_with_broker(&broker_c, &req_c, true, move |_stderr, text| {
                let _ = written_tx2.send(text.to_owned());
                Ok(())
            })
            .await
        });
        let barrier_c = timeout(Duration::from_secs(1), written_rx2.recv())
            .await
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert_eq!(barrier_c, CANCEL_BARRIER_NOTICE);
        assert!(tx_in.send(b"y\n".to_vec()).is_ok());
        let prompt_c = timeout(Duration::from_secs(1), written_rx2.recv())
            .await
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert!(prompt_c.contains("Accept this transfer?"));
        assert!(tx_in.send(b"y\n".to_vec()).is_ok());
        assert!(matches!(task_c.await, Ok(Ok(true))));

        // Cancelling while awaiting the barrier keeps the barrier armed for the next prompt.
        let (id_d0, rx_d0) = broker
            .register_prompt()
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        drop(LinePromptDropGuard {
            broker: &broker,
            prompt_id: id_d0,
            use_stderr: true,
            emit_cancel_notice: false,
            completed: false,
        });
        drop(rx_d0);
        let (written_tx3, mut written_rx3) = tokio::sync::mpsc::unbounded_channel::<String>();
        let broker_d = Arc::clone(&broker);
        let req_d = make_request(
            4,
            Arc::from(vec![ManifestEntry {
                path: "delta.bin".to_owned(),
                size: 100,
            }]),
        );
        let mut fut_d = Box::pin(approve_with_broker(
            &broker_d,
            &req_d,
            true,
            move |_stderr, text| {
                let _ = written_tx3.send(text.to_owned());
                Ok(())
            },
        ));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(fut_d.as_mut().poll(&mut cx).is_pending());
        let barrier_d = timeout(Duration::from_secs(1), written_rx3.recv())
            .await
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert_eq!(barrier_d, CANCEL_BARRIER_NOTICE);
        drop(fut_d);
        assert!(broker.prior_prompt_cancelled.load(Ordering::Acquire));

        // EOF during the barrier fails closed without printing the next approval prompt.
        let (written_tx4, mut written_rx4) = tokio::sync::mpsc::unbounded_channel::<String>();
        let broker_e = Arc::clone(&broker);
        let req_e = make_request(
            5,
            Arc::from(vec![ManifestEntry {
                path: "epsilon.bin".to_owned(),
                size: 100,
            }]),
        );
        let task_e = tokio::spawn(async move {
            approve_with_broker(&broker_e, &req_e, true, move |_stderr, text| {
                let _ = written_tx4.send(text.to_owned());
                Ok(())
            })
            .await
        });
        let barrier_e = timeout(Duration::from_secs(1), written_rx4.recv())
            .await
            .unwrap_or_else(|_| unreachable!())
            .unwrap_or_else(|| unreachable!());
        assert_eq!(barrier_e, CANCEL_BARRIER_NOTICE);
        drop(tx_in);
        assert!(matches!(task_e.await, Ok(Ok(false))));
        assert!(written_rx4.try_recv().is_err());
    }

    #[test]
    fn line_approval_prompt_should_detect_suspicious_file_past_5000_and_206a() {
        let mut entries: Vec<ManifestEntry> = (0..5_000)
            .map(|i| ManifestEntry {
                path: format!("clean-{i:04}.txt"),
                size: 10,
            })
            .collect();
        entries.push(ManifestEntry {
            path: "z\u{202E}.txt".to_owned(),
            size: 10,
        });
        let req = make_request(52, Arc::from(entries));
        let mut input = Cursor::new(b"");
        let mut output = Vec::new();
        let accepted = prompt_with_io(&req, &mut input, &mut output);
        assert!(matches!(accepted, Ok(false)));
        let rendered = String::from_utf8_lossy(&output);
        assert!(rendered.contains("Warning: suspicious"));

        let req_sym = make_request(
            53,
            Arc::from(vec![ManifestEntry {
                path: "x\u{206A}.txt".to_owned(),
                size: 10,
            }]),
        );
        let mut input_sym = Cursor::new(b"");
        let mut output_sym = Vec::new();
        let accepted_sym = prompt_with_io(&req_sym, &mut input_sym, &mut output_sym);
        assert!(matches!(accepted_sym, Ok(false)));
        let rendered_sym = String::from_utf8_lossy(&output_sym);
        assert!(rendered_sym.contains("[U+206A]"));
        assert!(rendered_sym.contains("Warning: suspicious"));
    }

    #[test]
    fn parse_approval_answer_should_accept_only_explicit_yes() {
        assert!(parse_approval_answer("y\n"));
        assert!(parse_approval_answer("YES\r\n"));
        assert!(parse_approval_answer(" yes "));
        assert!(!parse_approval_answer(""));
        assert!(!parse_approval_answer("\n"));
        assert!(!parse_approval_answer("n"));
        assert!(!parse_approval_answer("no"));
        assert!(!parse_approval_answer("maybe"));
    }
}
