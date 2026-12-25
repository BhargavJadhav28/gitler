//! Exclusive fullscreen terminal RAII guard, panic restoration hook, and OSC 52 encoding.

use std::{
    io::{self, Write},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Once,
    },
};

use crossterm::{
    cursor::{Hide, Show},
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};

const MAX_OSC52_PAYLOAD_BYTES: usize = 512;
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// `0` indicates no fullscreen terminal is active; each thread receives a unique nonzero tag.
static FULLSCREEN_OWNER_THREAD: AtomicU64 = AtomicU64::new(0);
static NEXT_THREAD_TAG: AtomicU64 = AtomicU64::new(1);
static PANIC_HOOK_ONCE: Once = Once::new();

std::thread_local! {
    static CURRENT_THREAD_TAG: u64 = NEXT_THREAD_TAG.fetch_add(1, Ordering::Relaxed);
}

fn current_thread_tag() -> u64 {
    CURRENT_THREAD_TAG.try_with(|&tag| tag).unwrap_or(0)
}

/// RAII guard owning raw mode, alternate screen, bracketed paste, and cursor visibility.
///
/// Tracks each enabled state individually so partial initialization unwinds cleanly and
/// repeated restoration calls are safe and idempotent. Records the entering thread tag so an
/// unrelated background thread panic does not tear down the active terminal UI.
#[derive(Debug)]
pub struct TerminalGuard {
    raw_mode: bool,
    alt_screen: bool,
    bracketed_paste: bool,
    cursor_hidden: bool,
    owner_thread: u64,
}

impl TerminalGuard {
    /// Installs the panic restore hook and transitions stdout into exclusive fullscreen mode.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error after rolling back any mode already enabled.
    pub fn enter() -> io::Result<Self> {
        install_panic_restore_hook();
        let owner_thread = current_thread_tag();

        let mut guard = Self {
            raw_mode: false,
            alt_screen: false,
            bracketed_paste: false,
            cursor_hidden: false,
            owner_thread,
        };

        enable_raw_mode()?;
        guard.raw_mode = true;
        FULLSCREEN_OWNER_THREAD.store(owner_thread, Ordering::Release);

        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        guard.alt_screen = true;

        execute!(stdout, EnableBracketedPaste)?;
        guard.bracketed_paste = true;

        execute!(stdout, Hide)?;
        guard.cursor_hidden = true;

        Ok(guard)
    }

    /// Restores every terminal mode acquired by this guard.
    ///
    /// Calling `restore` more than once is a no-op.
    ///
    /// # Errors
    ///
    /// Returns the first I/O error encountered while still attempting all remaining steps.
    pub fn restore(&mut self) -> io::Result<()> {
        let mut first_err: Option<io::Error> = None;
        let mut stdout = io::stdout();

        if self.bracketed_paste {
            if let Err(err) = execute!(stdout, DisableBracketedPaste) {
                first_err.get_or_insert(err);
            }
            self.bracketed_paste = false;
        }
        if self.cursor_hidden {
            if let Err(err) = execute!(stdout, Show) {
                first_err.get_or_insert(err);
            }
            self.cursor_hidden = false;
        }
        if self.alt_screen {
            if let Err(err) = execute!(stdout, LeaveAlternateScreen) {
                first_err.get_or_insert(err);
            }
            self.alt_screen = false;
        }
        if self.raw_mode {
            if let Err(err) = disable_raw_mode() {
                first_err.get_or_insert(err);
            }
            self.raw_mode = false;
            clear_owner_if_match(&FULLSCREEN_OWNER_THREAD, self.owner_thread);
        }

        let _ = stdout.flush();
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Installs a chained process-global panic hook once for best-effort terminal restoration.
///
/// Restores terminal modes only when the panicking thread matches the thread that entered
/// fullscreen mode so unrelated background worker panics do not disturb an active UI. If an
/// async UI task migrates across runtime worker threads before unwinding, [`TerminalGuard::drop`]
/// still performs restoration as the frame unwinds. Uses an atomic tag rather than a mutex so
/// panics cannot deadlock before delegating to the previous hook.
pub fn install_panic_restore_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let panicking_thread = current_thread_tag();
            if clear_owner_if_match(&FULLSCREEN_OWNER_THREAD, panicking_thread) {
                restore_terminal_best_effort();
            }
            previous(info);
        }));
    });
}

fn clear_owner_if_match(owner: &AtomicU64, thread_tag: u64) -> bool {
    if thread_tag == 0 {
        return false;
    }
    owner
        .compare_exchange(thread_tag, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

fn restore_terminal_best_effort() {
    let mut stdout = io::stdout();
    let _ = execute!(stdout, DisableBracketedPaste, Show, LeaveAlternateScreen);
    let _ = stdout.flush();
    let _ = disable_raw_mode();
}

/// Formats a copyable direct-connect `gitler send` command for a concrete IPv4 endpoint.
///
/// Ends with `-- ` so an accidental paste into a shell never triggers `<PATH>` redirection.
/// Returns `None` if `ip` is unspecified (`0.0.0.0`) or `port` is `0`.
pub fn format_direct_connect_command(
    ip: Ipv4Addr,
    port: u16,
    fingerprint: &[u8; 32],
) -> Option<String> {
    if ip.is_unspecified() || port == 0 {
        return None;
    }
    Some(format!(
        "gitler send --addr {ip}:{port} --fingerprint {} -- ",
        hex::encode(fingerprint)
    ))
}

/// Encodes a validated ASCII clipboard payload as an OSC 52 terminal escape sequence.
///
/// Returns `None` if `text` is empty, exceeds 512 bytes, or contains any byte outside printable
/// ASCII (`0x20..=0x7E`).
pub fn encode_osc52_clipboard(text: &str) -> Option<String> {
    if text.is_empty() || text.len() > MAX_OSC52_PAYLOAD_BYTES {
        return None;
    }
    if !text.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    let encoded = base64_encode(text.as_bytes());
    Some(format!("\x1b]52;c;{encoded}\x07"))
}

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(
            BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize],
        ));
        out.push(char::from(
            BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64_ALPHABET[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::{clear_owner_if_match, encode_osc52_clipboard, format_direct_connect_command};

    #[test]
    fn clear_owner_if_match_should_ignore_other_threads_and_zero() {
        let owner = AtomicU64::new(42);
        assert!(!clear_owner_if_match(&owner, 0));
        assert!(!clear_owner_if_match(&owner, 7));
        assert_eq!(owner.load(Ordering::Acquire), 42);
        assert!(clear_owner_if_match(&owner, 42));
        assert_eq!(owner.load(Ordering::Acquire), 0);
    }

    #[test]
    fn format_direct_connect_command_should_reject_unspecified_ip_and_zero_port() {
        let fp = [0xABu8; 32];
        assert_eq!(
            format_direct_connect_command(Ipv4Addr::UNSPECIFIED, 4242, &fp),
            None
        );
        assert_eq!(
            format_direct_connect_command(Ipv4Addr::new(192, 168, 1, 10), 0, &fp),
            None
        );

        let expected = format!(
            "gitler send --addr 192.168.1.10:4242 --fingerprint {} -- ",
            hex::encode(fp)
        );
        let cmd = format_direct_connect_command(Ipv4Addr::new(192, 168, 1, 10), 4242, &fp);
        assert_eq!(cmd, Some(expected));
        assert!(!cmd.unwrap_or_default().contains("<PATH>"));
    }

    #[test]
    fn encode_osc52_clipboard_should_match_rfc4648_vectors() {
        // RFC 4648 Section 10 test vectors (non-empty subset).
        let vectors = [
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, b64) in vectors {
            assert_eq!(
                encode_osc52_clipboard(plain),
                Some(format!("\x1b]52;c;{b64}\x07"))
            );
        }
    }

    #[test]
    fn encode_osc52_clipboard_should_reject_invalid_payloads() {
        assert_eq!(encode_osc52_clipboard(""), None);
        assert_eq!(encode_osc52_clipboard(&"a".repeat(513)), None);
        assert!(encode_osc52_clipboard(&"a".repeat(512)).is_some());
        assert_eq!(encode_osc52_clipboard("hello\nworld"), None);
        assert_eq!(encode_osc52_clipboard("hello\x1b[31m"), None);
        assert_eq!(encode_osc52_clipboard("hello\x07"), None);
        assert_eq!(encode_osc52_clipboard("hello\t"), None);
        assert_eq!(encode_osc52_clipboard("café"), None);
        assert_eq!(encode_osc52_clipboard("\x7f"), None);
    }
}
