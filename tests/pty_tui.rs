//! Real Linux PTY integration tests verifying fullscreen TUI lifecycle, resize handling,
//! input safety isolation, inline auto-accept mode, JSON stdout purity inside a TTY, and
//! terminal restoration (`termios`, alternate screen, cursor visibility).

#![forbid(unsafe_code)]
#![cfg(all(unix, feature = "tui"))]

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const BIN: &str = env!("CARGO_BIN_EXE_gitler");

/// Executes an inline Python 3 stdlib PTY driver script with `BIN` as `argv[1]` and `args` as
/// `argv[2..]`, returning the raw process output after verifying `python3` is available.
fn run_pty_script(script: &str, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let output = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(BIN)
        .args(args)
        .output()
        .map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                "python3 is required to run real-PTY integration tests".to_owned()
            } else {
                format!("failed to invoke python3 for PTY test: {err}")
            }
        })?;
    Ok(output)
}

fn assert_pty_ok(test_name: &str, output: &Output) {
    assert!(
        output.status.success(),
        "{test_name} failed (status={:?}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn collect_all_files(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn assert_no_part_files(root: &Path) -> std::io::Result<()> {
    let part_files: Vec<PathBuf> = collect_all_files(root)?
        .into_iter()
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("part"))
        .collect();
    assert!(
        part_files.is_empty(),
        "expected no .part files under {}, found: {part_files:?}",
        root.display()
    );
    Ok(())
}

/// Shared Python 3 stdlib PTY harness injected ahead of each test scenario.
///
/// Keeps `slave_fd` open in the parent solely to inspect restored `termios` flags after the child
/// exits; therefore completion is detected via `proc.poll()` followed by a bounded non-blocking
/// drain of `master_fd`.
const PTY_PRELUDE: &str = r#"
import base64
import errno
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

ANSI_RE = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
OSC52_RE = re.compile(rb"\x1b\]52;c;([A-Za-z0-9+/=]+)\x07")

def clean_env():
    env = os.environ.copy()
    for key in ("NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "GITLER_PLAIN"):
        env.pop(key, None)
    env["TERM"] = "xterm-256color"
    env["LANG"] = "C.UTF-8"
    return env

def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

def strip_ansi(data):
    return ANSI_RE.sub(b"", data).decode("utf-8", errors="replace")

class PtyProcess:
    def __init__(self, argv, rows=24, cols=80, separate_stderr=False):
        self.master_fd, self.slave_fd = pty.openpty()
        set_winsize(self.slave_fd, rows, cols)
        self.buf = bytearray()
        self.stderr_fd = self.slave_fd if separate_stderr is False else subprocess.PIPE

        def setup_ctty():
            os.setsid()
            # On macOS (BSD PTYs), TIOCSCTTY causes the kernel to revoke() slave_fd
            # when the session leader exits, making post-exit tcgetattr(slave_fd)
            # fail with ENOTTY. Skipping TIOCSCTTY on darwin preserves live post-exit
            # termios inspection while keeping stdin/stdout/stderr on the PTY slave
            # and preserving an isolated process group for SIGWINCH/SIGINT/SIGTERM.
            if sys.platform != "darwin":
                fcntl.ioctl(self.slave_fd, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen(
            argv,
            stdin=self.slave_fd,
            stdout=self.slave_fd,
            stderr=self.stderr_fd,
            env=clean_env(),
            preexec_fn=setup_ctty,
            close_fds=True,
        )

    def read_some(self, timeout=0.05):
        rlist, _, _ = select.select([self.master_fd], [], [], timeout)
        if not rlist:
            return b""
        try:
            chunk = os.read(self.master_fd, 65536)
        except OSError as exc:
            if exc.errno in (errno.EIO, errno.EBADF):
                return b""
            raise
        if chunk:
            self.buf.extend(chunk)
        return chunk

    def wait_for(self, predicate, timeout=10.0, desc="condition"):
        deadline = time.monotonic() + timeout
        while True:
            if predicate(bytes(self.buf)):
                return bytes(self.buf)
            if self.proc.poll() is not None:
                self.drain(0.1)
                if predicate(bytes(self.buf)):
                    return bytes(self.buf)
                raise AssertionError(
                    f"process exited early (rc={self.proc.returncode}) while waiting for {desc}; "
                    f"screen={strip_ansi(bytes(self.buf))!r}"
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(
                    f"timed out after {timeout}s waiting for {desc}; "
                    f"screen={strip_ansi(bytes(self.buf))!r}"
                )
            self.read_some(min(0.05, remaining))

    def drain(self, quiet_window=0.1):
        end = time.monotonic() + quiet_window
        while time.monotonic() < end:
            remaining = max(0.0, end - time.monotonic())
            chunk = self.read_some(min(0.05, remaining))
            if not chunk and self.proc.poll() is not None:
                break

    def pump_sleep(self, duration):
        """Sleeps for `duration` seconds while continuously draining `master_fd`
        so small BSD/macOS PTY output buffers (1 KiB TTYHOG) never block the child."""
        end = time.monotonic() + duration
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            self.read_some(min(0.02, remaining))

    def write(self, data):
        os.write(self.master_fd, data)

    def resize(self, rows, cols):
        set_winsize(self.slave_fd, rows, cols)
        # Ensure SIGWINCH reaches the foreground process group immediately.
        try:
            os.killpg(os.getpgid(self.proc.pid), signal.SIGWINCH)
        except ProcessLookupError:
            pass

    def termios_flags(self):
        attrs = termios.tcgetattr(self.slave_fd)
        lflag = attrs[3]
        return {
            "icanon": bool(lflag & termios.ICANON),
            "echo": bool(lflag & termios.ECHO),
        }

    def wait_exit(self, timeout=10.0):
        deadline = time.monotonic() + timeout
        stderr_data = b""
        while self.proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.proc.kill()
                self.proc.wait()
                raise AssertionError(
                    f"timed out waiting for process exit; screen={strip_ansi(bytes(self.buf))!r}"
                )
            self.read_some(min(0.05, remaining))
        self.drain(0.15)
        if self.proc.stderr is not None:
            stderr_data = self.proc.stderr.read()
        return self.proc.returncode, bytes(self.buf), stderr_data, self.termios_flags()

    def close(self):
        if self.proc.poll() is None:
            try:
                self.proc.kill()
                self.proc.wait(timeout=3)
            except Exception:
                pass
        for fd in (self.slave_fd, self.master_fd):
            try:
                os.close(fd)
            except OSError:
                pass
        if self.proc.stderr is not None:
            try:
                self.proc.stderr.close()
            except OSError:
                pass

def extract_direct_connect(p):
    p.write(b"c")
    raw_copy = p.wait_for(
        lambda b: OSC52_RE.search(b) is not None,
        timeout=5.0,
        desc="OSC 52 direct-connect sequence",
    )
    m = OSC52_RE.search(raw_copy)
    assert m is not None
    cmd_text = base64.b64decode(m.group(1)).decode("ascii")
    assert cmd_text.endswith(" -- "), f"expected OSC 52 command to end with ' -- ', got: {cmd_text!r}"
    target = re.search(r"--addr\s+(\S+)\s+--fingerprint\s+([0-9a-f]{64})\s+--\s$", cmd_text)
    assert target is not None, f"unexpected direct-connect command: {cmd_text!r}"
    return target.group(1), target.group(2)

def wait_process_exit(proc, timeout=10.0, desc="helper", pty_proc=None):
    if pty_proc is not None:
        deadline = time.monotonic() + timeout
        while proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                out, err = proc.communicate()
                raise AssertionError(
                    f"timed out waiting for {desc}; stdout={out!r} stderr={err!r} "
                    f"pty_screen={strip_ansi(bytes(pty_proc.buf))!r}"
                )
            pty_proc.read_some(min(0.02, remaining))
        out, err = proc.communicate(timeout=2.0)
        return proc.returncode, out, err
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        raise AssertionError(f"timed out waiting for {desc}; stdout={out!r} stderr={err!r}")
"#;

#[test]
fn pty_receive_fullscreen_lifecycle_resize_and_termios_restore(
) -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 temp path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir = sys.argv[1], sys.argv[2]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-box"], rows=24, cols=80)
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-box" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="initial fullscreen render",
    )
    active_flags = p.termios_flags()
    assert not active_flags["icanon"], f"expected raw mode (ICANON off), got {{active_flags}}"
    assert not active_flags["echo"], f"expected raw mode (ECHO off), got {{active_flags}}"

    # Resize to narrow 32x12 layout and verify fresh narrow footer renders cleanly.
    # Match individual keycaps because Ratatui emits cursor moves instead of blank gap spaces.
    mark_narrow = len(p.buf)
    p.resize(12, 32)
    p.wait_for(
        lambda b: all(tok in strip_ansi(b[mark_narrow:]) for tok in ("c Copy", "f FP", "? Help", "q Quit")),
        timeout=5.0,
        desc="narrow 32x12 resize redraw",
    )
    assert p.proc.poll() is None, "receiver died on 32x12 resize"

    # Resize to wide 100x30 layout and verify wide footer renders cleanly.
    mark_wide = len(p.buf)
    p.resize(30, 100)
    p.wait_for(
        lambda b: "d Details" in strip_ansi(b[mark_wide:]),
        timeout=5.0,
        desc="wide 100x30 resize redraw",
    )
    assert p.proc.poll() is None, "receiver died on 100x30 resize"

    p.write(b"q")
    rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    assert rc == 0, f"expected exit 0 on 'q', got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"

    after_alt = strip_ansi(raw.split(b"\x1b[?1049l")[-1])
    assert "Receiver stopped (no transfers)." in after_alt, f"missing permanent receipt: {{after_alt!r}}"
finally:
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str])?;
    assert_pty_ok(
        "pty_receive_fullscreen_lifecycle_resize_and_termios_restore",
        &output,
    );
    Ok(())
}

#[test]
fn pty_receive_once_interactive_accept_filter_and_auto_exit(
) -> Result<(), Box<dyn std::error::Error>> {
    // Subcase A: Filter isolation (`/` -> `a` must NOT accept!) followed by `Esc` + `a` accept.
    {
        let src_tmp = tempfile::tempdir()?;
        let out_tmp = tempfile::tempdir()?;
        let payload: Vec<u8> = (0_usize..(128 * 1024 + 137))
            .map(|i| (i.wrapping_mul(17) % 251) as u8)
            .collect();
        let src_file = src_tmp.path().join("alpha-secret.txt");
        std::fs::write(&src_file, &payload)?;

        let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
        let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
        let script = format!(
            r#"{PTY_PRELUDE}
bin_path, out_dir, src_file = sys.argv[1], sys.argv[2], sys.argv[3]
p = PtyProcess([bin_path, "receive", "--once", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-once-ok"], rows=36, cols=120)
sender = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-once-ok" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    # Use built-in OSC 52 copy keybinding (`c`) to extract exact ephemeral addr and 64-hex fingerprint.
    addr, fp = extract_direct_connect(p)

    sender = subprocess.Popen(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )

    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "alpha-secret.txt" in strip_ansi(b),
        timeout=10.0,
        desc="approval UI with incoming filename",
    )

    # Enter `/` filter mode, type `a`, confirm it did NOT trigger premature accept.
    # Use buffer offsets because Ratatui cell-diffing only emits changed cells (e.g. `a_`
    # without re-emitting unchanged prefix text).
    mark_filter = len(p.buf)
    p.write(b"/")
    p.wait_for(
        lambda b: "Filter: _" in strip_ansi(b[mark_filter:]),
        timeout=5.0,
        desc="filter input mode active",
    )
    mark_filter_a = len(p.buf)
    p.write(b"a")
    p.wait_for(
        lambda b: "a_" in strip_ansi(b[mark_filter_a:]),
        timeout=5.0,
        desc="filter query shows 'a_'",
    )
    assert sender.poll() is None, "sender exited prematurely when 'a' was typed in filter mode"
    assert p.proc.poll() is None, "receiver exited prematurely when 'a' was typed in filter mode"

    # Exit filter mode with Esc, then accept with `a`; receiver --once must auto-exit without extra key.
    mark_esc = len(p.buf)
    p.write(b"\x1b")
    p.wait_for(
        lambda b: "a Accept all 1" in strip_ansi(b[mark_esc:]),
        timeout=5.0,
        desc="returned to approval controls after Esc",
    )
    p.write(b"a")

    recv_rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    send_rc, send_out, send_err = wait_process_exit(sender, timeout=10.0, desc="sender accept")
    sender = None

    assert recv_rc == 0, f"expected receiver rc=0, got {{recv_rc}}; screen={{strip_ansi(raw)!r}}"
    assert send_rc == 0, f"expected sender rc=0, got {{send_rc}}; stdout={{send_out!r}} stderr={{send_err!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"
    after_alt = strip_ansi(raw.split(b"\x1b[?1049l")[-1])
    assert "Saved 1 file" in after_alt, f"missing permanent receive receipt: {{after_alt!r}}"
finally:
    if sender is not None and sender.poll() is None:
        sender.kill()
        sender.wait()
    p.close()
"#
        );

        let output = run_pty_script(&script, &[out_str, src_str])?;
        assert_pty_ok(
            "pty_receive_once_interactive_accept_filter_and_auto_exit (subcase A accept)",
            &output,
        );
        assert_eq!(
            std::fs::read(out_tmp.path().join("alpha-secret.txt"))?,
            payload
        );
        assert_no_part_files(out_tmp.path())?;
    }

    // Subcase B: Decline via `n` auto-exits non-zero, restores terminal, writes zero files.
    {
        let src_tmp = tempfile::tempdir()?;
        let out_tmp = tempfile::tempdir()?;
        let src_file = src_tmp.path().join("decline-me.txt");
        std::fs::write(&src_file, b"must never be saved")?;

        let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
        let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
        let script = format!(
            r#"{PTY_PRELUDE}
bin_path, out_dir, src_file = sys.argv[1], sys.argv[2], sys.argv[3]
p = PtyProcess([bin_path, "receive", "--once", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-once-no"], rows=36, cols=120)
sender = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-once-no" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    addr, fp = extract_direct_connect(p)

    sender = subprocess.Popen(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )

    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "decline-me.txt" in strip_ansi(b),
        timeout=10.0,
        desc="approval UI with incoming filename",
    )
    p.write(b"n")

    recv_rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    send_rc, send_out, send_err = wait_process_exit(sender, timeout=10.0, desc="sender decline")
    sender = None

    assert recv_rc != 0, f"expected receiver non-zero on decline, got {{recv_rc}}"
    assert send_rc != 0, f"expected sender non-zero on decline, got {{send_rc}}"
    send_err_text = send_err.decode("utf-8", errors="replace").lower()
    assert "declin" in send_err_text or "reject" in send_err_text, (
        f"expected declined/rejected in sender stderr, got {{send_err_text!r}}"
    )
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"
finally:
    if sender is not None and sender.poll() is None:
        sender.kill()
        sender.wait()
    p.close()
"#
        );

        let output = run_pty_script(&script, &[out_str, src_str])?;
        assert_pty_ok(
            "pty_receive_once_interactive_accept_filter_and_auto_exit (subcase B decline)",
            &output,
        );
        assert!(collect_all_files(out_tmp.path())?.is_empty());
        assert_no_part_files(out_tmp.path())?;
    }
    Ok(())
}

#[test]
fn pty_receive_once_accept_all_stays_inline_without_alt_screen(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload = b"inline auto-accept transfer payload bytes".to_vec();
    let src_file = src_tmp.path().join("inline.txt");
    std::fs::write(&src_file, &payload)?;

    let unique_name = format!("pty-inline-{}", std::process::id());
    let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, src_file, rx_name = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
p = PtyProcess([bin_path, "receive", "--once", "--accept-all", "--bind", "127.0.0.1", "--output", out_dir, "--name", rx_name], rows=24, cols=100)
sender = None
try:
    addr_re = re.compile(r"Address:\s+(127\.0\.0\.1:\d+)")
    fp_re = re.compile(r"Fingerprint:\s+([0-9a-f]{{64}})")

    def ready_parsed(b):
        plain = strip_ansi(b)
        if rx_name not in plain or "AUTO-ACCEPT" not in plain:
            return False
        return addr_re.search(plain) is not None and fp_re.search(plain) is not None

    raw_ready = p.wait_for(
        ready_parsed,
        timeout=10.0,
        desc="inline receiver ready lines with loopback address and fingerprint",
    )
    plain_ready = strip_ansi(raw_ready)
    addr = addr_re.search(plain_ready).group(1)
    fp = fp_re.search(plain_ready).group(1)
    sender = subprocess.Popen(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )

    recv_rc, raw, _err, final_flags = p.wait_exit(timeout=12.0)
    send_rc, send_out, send_err = wait_process_exit(sender, timeout=10.0, desc="inline sender")
    sender = None

    assert recv_rc == 0, f"expected receiver rc=0, got {{recv_rc}}; screen={{strip_ansi(raw)!r}}"
    assert send_rc == 0, f"expected sender rc=0, got {{send_rc}}; stdout={{send_out!r}} stderr={{send_err!r}}"
    assert b"\x1b[?1049h" not in raw, "receive --once --accept-all must NOT enter alternate screen"
    plain = strip_ansi(raw)
    assert "Saved 1 file" in plain, f"missing permanent inline receipt: {{plain!r}}"
    assert final_flags["icanon"], f"ICANON unexpected: {{final_flags}}"
    assert final_flags["echo"], f"ECHO unexpected: {{final_flags}}"
finally:
    if sender is not None and sender.poll() is None:
        sender.kill()
        sender.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, src_str, &unique_name])?;
    assert_pty_ok(
        "pty_receive_once_accept_all_stays_inline_without_alt_screen",
        &output,
    );
    assert_eq!(std::fs::read(out_tmp.path().join("inline.txt"))?, payload);
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_receive_json_in_tty_keeps_stdout_pure_json() -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload = b"json-over-pty-purity".to_vec();
    let src_file = src_tmp.path().join("tty_json.txt");
    std::fs::write(&src_file, &payload)?;

    let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, src_file = sys.argv[1], sys.argv[2], sys.argv[3]
p = PtyProcess(
    [bin_path, "receive", "--once", "--accept-all", "--bind", "127.0.0.1", "--json", "--output", out_dir],
    rows=24,
    cols=100,
    separate_stderr=True,
)
sender = None
try:
    def first_ready_event(b):
        for line in b.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line.decode("utf-8"))
                if obj.get("event") == "ready":
                    return obj
            except Exception:
                return None
        return None

    raw_ready = p.wait_for(
        lambda b: first_ready_event(b) is not None,
        timeout=10.0,
        desc="ready JSON line in PTY",
    )
    ready = first_ready_event(raw_ready)
    assert ready is not None
    addr = f"127.0.0.1:{{ready['port']}}"
    fp = ready["fingerprint"]

    sender = subprocess.Popen(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--quiet"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )

    recv_rc, raw, _err, _flags = p.wait_exit(timeout=10.0)
    send_rc, send_out, send_err = wait_process_exit(sender, timeout=10.0, desc="json tty sender")
    sender = None

    assert recv_rc == 0, f"expected receiver rc=0, got {{recv_rc}}; stdout={{raw!r}}"
    assert send_rc == 0, f"expected sender rc=0, got {{send_rc}}; stderr={{send_err!r}}"
    assert send_out == b"", f"expected empty sender --quiet stdout, got {{send_out!r}}"
    assert b"\x1b" not in raw, f"ANSI escape leaked into --json stdout inside PTY: {{raw!r}}"

    events = []
    for line in raw.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        events.append(json.loads(stripped))

    assert len(events) == 2, f"expected exactly 2 JSON events, got {{events!r}}"
    assert events[0]["event"] == "ready", f"unexpected first event: {{events[0]!r}}"
    assert events[1]["event"] == "completed", f"unexpected second event: {{events[1]!r}}"
    assert events[1]["role"] == "receiver", f"unexpected role: {{events[1]!r}}"
    assert events[1]["files"] == 1, f"unexpected file count: {{events[1]!r}}"
finally:
    if sender is not None and sender.poll() is None:
        sender.kill()
        sender.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, src_str])?;
    assert_pty_ok("pty_receive_json_in_tty_keeps_stdout_pure_json", &output);
    assert_eq!(std::fs::read(out_tmp.path().join("tty_json.txt"))?, payload);
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_receive_ctrl_c_restores_terminal_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 temp path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir = sys.argv[1], sys.argv[2]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-ctrlc"], rows=24, cols=80)
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-ctrlc" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="initial fullscreen render before Ctrl+C",
    )
    active_flags = p.termios_flags()
    assert not active_flags["icanon"], f"expected raw mode before Ctrl+C, got {{active_flags}}"
    assert not active_flags["echo"], f"expected ECHO off before Ctrl+C, got {{active_flags}}"

    p.write(b"\x03")
    rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    assert rc == 0, f"expected clean exit 0 on Ctrl+C, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence after Ctrl+C"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence after Ctrl+C"
    assert final_flags["icanon"], f"ICANON not restored after Ctrl+C: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored after Ctrl+C: {{final_flags}}"
finally:
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str])?;
    assert_pty_ok("pty_receive_ctrl_c_restores_terminal_cleanly", &output);
    Ok(())
}

#[test]
fn pty_p0_disconnect_during_filter_blocks_carryover_accept_for_next_sender(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload_a = b"sender-a-must-disconnect".to_vec();
    let payload_b = b"sender-b-requires-explicit-review-and-accept".to_vec();
    let file_a = src_tmp.path().join("first-a.txt");
    let file_b = src_tmp.path().join("second-b.txt");
    std::fs::write(&file_a, &payload_a)?;
    std::fs::write(&file_b, &payload_b)?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let file_a_str = file_a.to_str().ok_or("non-UTF-8 file_a path")?;
    let file_b_str = file_b.to_str().ok_or("non-UTF-8 file_b path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, file_a, file_b = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-p0-a"], rows=36, cols=120)
sender_a = None
sender_b = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-p0-a" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    addr, fp = extract_direct_connect(p)

    sender_a = subprocess.Popen(
        [bin_path, "send", file_a, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )
    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "first-a.txt" in strip_ansi(b),
        timeout=10.0,
        desc="sender A approval UI",
    )

    mark_queue = len(p.buf)
    sender_b = subprocess.Popen(
        [bin_path, "send", file_b, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )
    p.wait_for(
        lambda b: "1 of 2 pending" in strip_ansi(b[mark_queue:]),
        timeout=10.0,
        desc="sender B queued behind sender A",
    )

    # Enter `/` filter mode on A.
    mark_filter = len(p.buf)
    p.write(b"/")
    p.wait_for(
        lambda b: "Filter: _" in strip_ansi(b[mark_filter:]),
        timeout=5.0,
        desc="filter mode active on sender A",
    )

    # Interrupt sender A (SIGINT triggers graceful QUIC CONNECTION_CLOSE over UDP;
    # SIGKILL leaves the socket silent until Quinn's 30s idle timeout).
    mark_disc = len(p.buf)
    sender_a.send_signal(signal.SIGINT)
    sender_a.wait(timeout=5)
    sender_a = None
    p.wait_for(
        lambda b: "Review Paused" in strip_ansi(b[mark_disc:]) or "disconnected" in strip_ansi(b[mark_disc:]).lower(),
        timeout=10.0,
        desc="DisconnectedNotice interstitial",
    )

    # Simulate operator finishing typing 'a' right after A disconnected.
    p.write(b"a")
    p.pump_sleep(0.45)
    assert sender_b.poll() is None, "carryover 'a' accepted sender B while paused on DisconnectedNotice"
    assert not os.path.exists(os.path.join(out_dir, "second-b.txt")), "second-b.txt written on carryover 'a'"

    # Explicitly press Enter to advance to sender B, then wait past arm delay and accept.
    mark_enter = len(p.buf)
    p.write(b"\r")
    p.wait_for(
        lambda b: "second-b.txt" in strip_ansi(b[mark_enter:]),
        timeout=5.0,
        desc="sender B focused after Enter",
    )
    p.pump_sleep(0.45)
    p.write(b"a")

    send_b_rc, send_b_out, send_b_err = wait_process_exit(
        sender_b, timeout=10.0, desc="sender B accept", pty_proc=p
    )
    sender_b = None
    assert send_b_rc == 0, f"expected sender B rc=0, got {{send_b_rc}}; out={{send_b_out!r}} err={{send_b_err!r}}"

    p.write(b"q")
    rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    assert rc == 0, f"expected receiver rc=0, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"
finally:
    for proc in (sender_a, sender_b):
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, file_a_str, file_b_str])?;
    assert_pty_ok(
        "pty_p0_disconnect_during_filter_blocks_carryover_accept_for_next_sender",
        &output,
    );
    assert!(!out_tmp.path().join("first-a.txt").exists());
    assert_eq!(
        std::fs::read(out_tmp.path().join("second-b.txt"))?,
        payload_b
    );
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p0_consecutive_accept_keypresses_do_not_accept_two_requests(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload_a = b"batch-a-approved-by-first-key".to_vec();
    let payload_b = b"batch-b-must-stay-pending".to_vec();
    let file_a = src_tmp.path().join("batch-a.txt");
    let file_b = src_tmp.path().join("batch-b.txt");
    std::fs::write(&file_a, &payload_a)?;
    std::fs::write(&file_b, &payload_b)?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let file_a_str = file_a.to_str().ok_or("non-UTF-8 file_a path")?;
    let file_b_str = file_b.to_str().ok_or("non-UTF-8 file_b path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, file_a, file_b = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-p0-b"], rows=36, cols=120)
sender_a = None
sender_b = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-p0-b" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    addr, fp = extract_direct_connect(p)

    sender_a = subprocess.Popen(
        [bin_path, "send", file_a, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )
    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "batch-a.txt" in strip_ansi(b),
        timeout=10.0,
        desc="sender A approval UI",
    )

    mark_queue = len(p.buf)
    sender_b = subprocess.Popen(
        [bin_path, "send", file_b, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )
    p.wait_for(
        lambda b: "1 of 2 pending" in strip_ansi(b[mark_queue:]),
        timeout=10.0,
        desc="sender B queued behind sender A",
    )

    # Wait past the 350ms arm delay for A, then send two 'a' keypresses together.
    p.pump_sleep(0.45)
    p.write(b"aa")

    send_a_rc, send_a_out, send_a_err = wait_process_exit(
        sender_a, timeout=10.0, desc="sender A accept", pty_proc=p
    )
    sender_a = None
    assert send_a_rc == 0, f"expected sender A rc=0, got {{send_a_rc}}; out={{send_a_out!r}} err={{send_a_err!r}}"

    p.pump_sleep(0.55)
    assert sender_b.poll() is None, "double 'aa' keypress accepted sender B without arm delay"
    assert not os.path.exists(os.path.join(out_dir, "batch-b.txt")), "batch-b.txt written by double 'aa'"
    screen_after_aa = strip_ansi(bytes(p.buf))
    assert "Enter" in screen_after_aa, f"expected NextQueued barrier prompt after double 'aa', got {{screen_after_aa!r}}"

    # Press Enter to leave the NextQueued barrier, wait for B to focus, then decline B explicitly.
    mark_enter = len(p.buf)
    p.write(b"\r")
    p.wait_for(
        lambda b: "batch-b.txt" in strip_ansi(b[mark_enter:]),
        timeout=5.0,
        desc="sender B focused after Enter",
    )
    p.write(b"n")
    send_b_rc, _out, _err = wait_process_exit(
        sender_b, timeout=10.0, desc="sender B decline", pty_proc=p
    )
    sender_b = None
    assert send_b_rc != 0, f"expected sender B non-zero on decline, got {{send_b_rc}}"

    p.write(b"q")
    rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    assert rc == 0, f"expected receiver rc=0, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"
finally:
    for proc in (sender_a, sender_b):
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, file_a_str, file_b_str])?;
    assert_pty_ok(
        "pty_p0_consecutive_accept_keypresses_do_not_accept_two_requests",
        &output,
    );
    assert_eq!(
        std::fs::read(out_tmp.path().join("batch-a.txt"))?,
        payload_a
    );
    assert!(!out_tmp.path().join("batch-b.txt").exists());
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p1_json_receive_once_unblocks_when_sender_disconnects_mid_prompt(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let src_file = src_tmp.path().join("mid-prompt.txt");
    std::fs::write(&src_file, b"must never be saved on disconnect")?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, src_file = sys.argv[1], sys.argv[2], sys.argv[3]
master_fd, slave_fd = pty.openpty()
set_winsize(slave_fd, 24, 100)

def setup_ctty():
    os.setsid()
    fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    [bin_path, "receive", "--once", "--bind", "127.0.0.1", "--json", "--output", out_dir],
    stdin=slave_fd,
    stdout=subprocess.PIPE,
    stderr=slave_fd,
    env=clean_env(),
    preexec_fn=setup_ctty,
    close_fds=True,
)
sender = None
stdout_buf = bytearray()
stderr_buf = bytearray()
stdout_fd = proc.stdout.fileno()
stdout_eof = False

def pump(timeout=0.05):
    global stdout_eof
    fds = [master_fd]
    if not stdout_eof:
        fds.append(stdout_fd)
    rlist, _, _ = select.select(fds, [], [], timeout)
    for fd in rlist:
        try:
            chunk = os.read(fd, 65536)
        except OSError as exc:
            if exc.errno in (errno.EIO, errno.EBADF):
                if fd == stdout_fd:
                    stdout_eof = True
                continue
            raise
        if not chunk:
            if fd == stdout_fd:
                stdout_eof = True
            continue
        if fd == stdout_fd:
            stdout_buf.extend(chunk)
        else:
            stderr_buf.extend(chunk)

def parse_ready():
    for line in bytes(stdout_buf).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped.decode("utf-8"))
        except Exception:
            continue
        if obj.get("event") == "ready":
            return obj
    return None

try:
    deadline = time.monotonic() + 10.0
    ready = None
    while ready is None:
        ready = parse_ready()
        if ready is not None:
            break
        if proc.poll() is not None:
            pump(0.05)
            ready = parse_ready()
            if ready is not None:
                break
            raise AssertionError(
                f"receiver exited early (rc={{proc.returncode}}) before ready JSON; "
                f"stdout={{bytes(stdout_buf)!r}} stderr={{bytes(stderr_buf)!r}}"
            )
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for ready JSON; stdout={{bytes(stdout_buf)!r}}")
        pump(0.05)

    addr = f"127.0.0.1:{{ready['port']}}"
    fp = ready["fingerprint"]
    sender = subprocess.Popen(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )

    deadline = time.monotonic() + 10.0
    while True:
        err_text = strip_ansi(bytes(stderr_buf))
        if "mid-prompt.txt" in err_text and "Accept this transfer?" in err_text:
            break
        if proc.poll() is not None:
            raise AssertionError(f"receiver exited early (rc={{proc.returncode}}) before prompt; stderr={{err_text!r}}")
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for interactive stderr prompt; stderr={{err_text!r}}")
        pump(0.05)

    # Interrupt sender (SIGINT sends QUIC CONNECTION_CLOSE over UDP) WITHOUT writing to PTY stdin.
    sender.send_signal(signal.SIGINT)
    sender.wait(timeout=5)
    sender = None

    exit_deadline = time.monotonic() + 5.0
    while proc.poll() is None:
        if time.monotonic() >= exit_deadline:
            proc.kill()
            proc.wait()
            raise AssertionError(
                f"receiver hung past 5s after sender disconnected mid-prompt; stderr={{bytes(stderr_buf)!r}}"
            )
        pump(0.05)

    drain_end = time.monotonic() + 0.15
    while time.monotonic() < drain_end:
        pump(0.05)

    assert proc.returncode != 0, f"expected non-zero exit when sender disconnects mid-prompt, got {{proc.returncode}}"
    raw_stdout = bytes(stdout_buf)
    assert b"\x1b" not in raw_stdout, f"ANSI escape leaked into --json stdout: {{raw_stdout!r}}"
    for line in raw_stdout.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        json.loads(stripped)
finally:
    if sender is not None and sender.poll() is None:
        sender.kill()
        sender.wait()
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    for fd in (slave_fd, master_fd):
        try:
            os.close(fd)
        except OSError:
            pass
    if proc.stdout is not None:
        try:
            proc.stdout.close()
        except OSError:
            pass
"#
    );

    let output = run_pty_script(&script, &[out_str, src_str])?;
    assert_pty_ok(
        "pty_p1_json_receive_once_unblocks_when_sender_disconnects_mid_prompt",
        &output,
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p1_receive_once_quit_during_approval_reports_cancelled_not_no_transfers(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let src_file = src_tmp.path().join("never-saved.txt");
    std::fs::write(&src_file, b"quit-during-approval-must-not-write")?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, src_file = sys.argv[1], sys.argv[2], sys.argv[3]
p = PtyProcess([bin_path, "receive", "--once", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-quit-pending"], rows=36, cols=120)
sender = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-quit-pending" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    addr, fp = extract_direct_connect(p)

    sender = subprocess.Popen(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )
    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "never-saved.txt" in strip_ansi(b),
        timeout=10.0,
        desc="approval UI with never-saved.txt",
    )

    p.write(b"q")
    recv_rc, raw, _err, final_flags = p.wait_exit(timeout=5.0)
    send_rc, _send_out, _send_err = wait_process_exit(sender, timeout=5.0, desc="sender after quit")
    sender = None

    assert recv_rc == 0, f"expected clean exit 0 on 'q', got {{recv_rc}}; screen={{strip_ansi(raw)!r}}"
    assert send_rc != 0, f"expected sender non-zero after receiver quit, got {{send_rc}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"

    after_alt = strip_ansi(raw.split(b"\x1b[?1049l")[-1])
    assert "Receiver stopped (no transfers)." not in after_alt, (
        f"post-exit receipt falsely reported no transfers: {{after_alt!r}}"
    )
    lower = after_alt.lower()
    assert "cancelled" in lower or "declined" in lower, (
        f"expected cancelled/declined receipt after quit during approval, got: {{after_alt!r}}"
    )
finally:
    if sender is not None and sender.poll() is None:
        sender.kill()
        sender.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, src_str])?;
    assert_pty_ok(
        "pty_p1_receive_once_quit_during_approval_reports_cancelled_not_no_transfers",
        &output,
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_fast_send_emits_no_transient_progress_flicker() -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload: Vec<u8> = (0_usize..(20 * 1024))
        .map(|i| (i.wrapping_mul(31) % 253) as u8)
        .collect();
    let src_file = src_tmp.path().join("fast-20k.bin");
    std::fs::write(&src_file, &payload)?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, src_file = sys.argv[1], sys.argv[2], sys.argv[3]
receiver = subprocess.Popen(
    [bin_path, "receive", "--once", "--accept-all", "--bind", "127.0.0.1", "--json", "--output", out_dir],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env=clean_env(),
)
p = None
try:
    ready_line = receiver.stdout.readline()
    assert ready_line, "receiver exited before emitting ready JSON line"
    ready = json.loads(ready_line.decode("utf-8"))
    assert ready["event"] == "ready", f"unexpected ready event: {{ready!r}}"
    addr = f"127.0.0.1:{{ready['port']}}"
    fp = ready["fingerprint"]

    p = PtyProcess(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp],
        rows=24,
        cols=100,
    )
    send_rc, raw, _err, _flags = p.wait_exit(timeout=10.0)
    recv_rc, recv_out, recv_err = wait_process_exit(receiver, timeout=10.0, desc="json loopback receiver")
    receiver = None

    assert send_rc == 0, f"expected sender rc=0, got {{send_rc}}; screen={{strip_ansi(raw)!r}}"
    assert recv_rc == 0, f"expected receiver rc=0, got {{recv_rc}}; out={{recv_out!r}} err={{recv_err!r}}"
    assert b"\r\x1b[2K" not in raw, f"fast 20 KiB send emitted transient progress redraw: {{raw!r}}"
    plain = strip_ansi(raw)
    assert "Sent 1 file" in plain, f"missing permanent send receipt: {{plain!r}}"
finally:
    if p is not None:
        p.close()
    if receiver is not None and receiver.poll() is None:
        receiver.kill()
        receiver.wait()
"#
    );

    let output = run_pty_script(&script, &[out_str, src_str])?;
    assert_pty_ok("pty_fast_send_emits_no_transient_progress_flicker", &output);
    assert_eq!(std::fs::read(out_tmp.path().join("fast-20k.bin"))?, payload);
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_receive_external_sigint_restores_terminal_cleanly() -> Result<(), Box<dyn std::error::Error>>
{
    let out_tmp = tempfile::tempdir()?;
    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 temp path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir = sys.argv[1], sys.argv[2]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-sigint"], rows=24, cols=80)
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-sigint" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="initial fullscreen render before external SIGINT",
    )
    active_flags = p.termios_flags()
    assert not active_flags["icanon"], f"expected raw mode before SIGINT, got {{active_flags}}"
    assert not active_flags["echo"], f"expected ECHO off before SIGINT, got {{active_flags}}"

    os.kill(p.proc.pid, signal.SIGINT)
    rc, raw, _err, final_flags = p.wait_exit(timeout=5.0)
    assert rc == 0, f"expected clean exit 0 on external SIGINT, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence after external SIGINT"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence after external SIGINT"
    assert final_flags["icanon"], f"ICANON not restored after external SIGINT: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored after external SIGINT: {{final_flags}}"
finally:
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str])?;
    assert_pty_ok(
        "pty_receive_external_sigint_restores_terminal_cleanly",
        &output,
    );
    Ok(())
}

#[test]
fn pty_p0a_line_cancel_stale_partial_yes_cannot_approve_next_sender(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let file_a = src_tmp.path().join("first-a.txt");
    let file_b = src_tmp.path().join("second-b.txt");
    std::fs::write(&file_a, b"cancelled-sender-a-bytes")?;
    std::fs::write(&file_b, b"sender-b-must-never-auto-approve")?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let file_a_str = file_a.to_str().ok_or("non-UTF-8 file_a path")?;
    let file_b_str = file_b.to_str().ok_or("non-UTF-8 file_b path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, file_a, file_b = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
master_fd, slave_fd = pty.openpty()
set_winsize(slave_fd, 24, 100)

def setup_ctty():
    os.setsid()
    fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

proc = subprocess.Popen(
    [bin_path, "receive", "--json", "--bind", "127.0.0.1", "--output", out_dir],
    stdin=slave_fd,
    stdout=subprocess.PIPE,
    stderr=slave_fd,
    env=clean_env(),
    preexec_fn=setup_ctty,
    close_fds=True,
)
sender_a = None
sender_b = None
stdout_buf = bytearray()
stderr_buf = bytearray()
stdout_fd = proc.stdout.fileno()
stdout_eof = False

def pump(timeout=0.05):
    global stdout_eof
    fds = [master_fd]
    if not stdout_eof:
        fds.append(stdout_fd)
    rlist, _, _ = select.select(fds, [], [], timeout)
    for fd in rlist:
        try:
            chunk = os.read(fd, 65536)
        except OSError as exc:
            if exc.errno in (errno.EIO, errno.EBADF):
                if fd == stdout_fd:
                    stdout_eof = True
                continue
            raise
        if not chunk:
            if fd == stdout_fd:
                stdout_eof = True
            continue
        if fd == stdout_fd:
            stdout_buf.extend(chunk)
        else:
            stderr_buf.extend(chunk)

def wait_stderr(predicate, timeout=10.0, desc="stderr condition"):
    deadline = time.monotonic() + timeout
    while True:
        if predicate():
            return
        if proc.poll() is not None:
            pump(0.05)
            if predicate():
                return
            raise AssertionError(
                f"receiver exited early (rc={{proc.returncode}}) waiting for {{desc}}; "
                f"stderr={{strip_ansi(bytes(stderr_buf))!r}}"
            )
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"timed out after {{timeout}}s waiting for {{desc}}; "
                f"stderr={{strip_ansi(bytes(stderr_buf))!r}}"
            )
        pump(0.05)

def parse_ready():
    for line in bytes(stdout_buf).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped.decode("utf-8"))
        except Exception:
            continue
        if obj.get("event") == "ready":
            return obj
    return None

try:
    deadline = time.monotonic() + 10.0
    ready = None
    while ready is None:
        ready = parse_ready()
        if ready is not None:
            break
        if proc.poll() is not None:
            pump(0.05)
            ready = parse_ready()
            if ready is not None:
                break
            raise AssertionError(
                f"receiver exited early (rc={{proc.returncode}}) before ready JSON; "
                f"stdout={{bytes(stdout_buf)!r}} stderr={{bytes(stderr_buf)!r}}"
            )
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for ready JSON; stdout={{bytes(stdout_buf)!r}}")
        pump(0.05)

    addr = f"127.0.0.1:{{ready['port']}}"
    fp = ready["fingerprint"]
    sender_a = subprocess.Popen(
        [bin_path, "send", file_a, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )
    wait_stderr(
        lambda: "first-a.txt" in strip_ansi(bytes(stderr_buf))
        and "Accept this transfer? [y/N]" in strip_ansi(bytes(stderr_buf)),
        timeout=10.0,
        desc="sender A [y/N] prompt",
    )

    # Write partial 'y' WITHOUT a newline so it stays buffered in canonical TTY input.
    os.write(master_fd, b"y")

    sender_b = subprocess.Popen(
        [bin_path, "send", file_b, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )
    time.sleep(0.15)

    # Interrupt sender A so A cancels while B queues behind the broker gate.
    sender_a.send_signal(signal.SIGINT)
    send_a_rc = sender_a.wait(timeout=5)
    sender_a = None
    assert send_a_rc != 0, f"expected sender A non-zero on SIGINT, got {{send_a_rc}}"

    wait_stderr(
        lambda: "Press Enter" in strip_ansi(bytes(stderr_buf))
        and "buffered input" in strip_ansi(bytes(stderr_buf)),
        timeout=10.0,
        desc="line cancellation barrier prompt",
    )

    # Complete the stale buffered "y\n"; the barrier must swallow it without approving B.
    mark_barrier = len(stderr_buf)
    os.write(master_fd, b"\n")
    wait_stderr(
        lambda: "second-b.txt" in strip_ansi(bytes(stderr_buf[mark_barrier:]))
        and "Accept this transfer? [y/N]" in strip_ansi(bytes(stderr_buf[mark_barrier:])),
        timeout=10.0,
        desc="sender B fresh [y/N] prompt",
    )

    end_wait = time.monotonic() + 0.25
    while time.monotonic() < end_wait:
        pump(0.05)
    assert sender_b.poll() is None, "stale buffered 'y\\n' auto-approved sender B"
    assert not os.path.exists(os.path.join(out_dir, "second-b.txt")), "second-b.txt written by stale 'y\\n'"

    os.write(master_fd, b"n\n")
    send_b_rc, send_b_out, send_b_err = wait_process_exit(sender_b, timeout=10.0, desc="sender B decline")
    sender_b = None
    assert send_b_rc != 0, f"expected sender B non-zero on decline, got {{send_b_rc}}; out={{send_b_out!r}} err={{send_b_err!r}}"
    assert os.listdir(out_dir) == [], f"expected empty out_dir, got {{os.listdir(out_dir)!r}}"

    os.kill(proc.pid, signal.SIGINT)
    exit_deadline = time.monotonic() + 5.0
    while proc.poll() is None:
        if time.monotonic() >= exit_deadline:
            proc.kill()
            proc.wait()
            raise AssertionError("receiver hung past 5s after SIGINT")
        pump(0.05)

    drain_end = time.monotonic() + 0.15
    while time.monotonic() < drain_end:
        pump(0.05)

    raw_stdout = bytes(stdout_buf)
    assert b"\x1b" not in raw_stdout, f"ANSI escape leaked into --json stdout: {{raw_stdout!r}}"
    parsed = []
    for line in raw_stdout.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parsed.append(json.loads(stripped))
    assert parsed and parsed[0].get("event") == "ready", f"expected ready event on stdout, got {{parsed!r}}"
finally:
    for p_child in (sender_a, sender_b):
        if p_child is not None and p_child.poll() is None:
            p_child.kill()
            p_child.wait()
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    for fd in (slave_fd, master_fd):
        try:
            os.close(fd)
        except OSError:
            pass
    if proc.stdout is not None:
        try:
            proc.stdout.close()
        except OSError:
            pass
"#
    );

    let output = run_pty_script(&script, &[out_str, file_a_str, file_b_str])?;
    assert_pty_ok(
        "pty_p0a_line_cancel_stale_partial_yes_cannot_approve_next_sender",
        &output,
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p0b_mixed_aja_and_delayed_double_a_blocked_by_barrier(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload_a = b"one-a-approved-by-first-key".to_vec();
    let payload_b = b"one-b-blocked-by-barrier".to_vec();
    let file_a = src_tmp.path().join("one-a.txt");
    let file_b = src_tmp.path().join("one-b.txt");
    std::fs::write(&file_a, &payload_a)?;
    std::fs::write(&file_b, &payload_b)?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let file_a_str = file_a.to_str().ok_or("non-UTF-8 file_a path")?;
    let file_b_str = file_b.to_str().ok_or("non-UTF-8 file_b path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, file_a, file_b = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-p0b-c"], rows=36, cols=120)
sender_a = None
sender_b = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-p0b-c" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    addr, fp = extract_direct_connect(p)

    sender_a = subprocess.Popen(
        [bin_path, "send", file_a, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )
    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "one-a.txt" in strip_ansi(b),
        timeout=10.0,
        desc="sender A approval UI",
    )

    mark_queue = len(p.buf)
    sender_b = subprocess.Popen(
        [bin_path, "send", file_b, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )
    p.wait_for(
        lambda b: "1 of 2 pending" in strip_ansi(b[mark_queue:]),
        timeout=10.0,
        desc="sender B queued behind sender A",
    )

    # Wait past APPROVAL_ARM_DELAY so A is armed, then send 'aja' in one write.
    p.pump_sleep(0.45)
    mark_aja = len(p.buf)
    p.write(b"aja")

    send_a_rc, send_a_out, send_a_err = wait_process_exit(
        sender_a, timeout=10.0, desc="sender A accept", pty_proc=p
    )
    sender_a = None
    assert send_a_rc == 0, f"expected sender A rc=0, got {{send_a_rc}}; out={{send_a_out!r}} err={{send_a_err!r}}"
    assert os.path.exists(os.path.join(out_dir, "one-a.txt")), "one-a.txt missing after sender A exit 0"

    p.wait_for(
        lambda b: "Enter" in strip_ansi(b[mark_aja:]) and "Next Request Ready" in strip_ansi(b[mark_aja:]),
        timeout=5.0,
        desc="NextQueued barrier after 'aja'",
    )
    assert sender_b.poll() is None, "'aja' accepted sender B despite NextQueued barrier"
    assert not os.path.exists(os.path.join(out_dir, "one-b.txt")), "one-b.txt written by 'aja'"

    # Wait longer than APPROVAL_ARM_DELAY and send another 'a'; barrier must still block it.
    p.pump_sleep(0.5)
    p.write(b"a")
    p.pump_sleep(0.3)
    assert sender_b.poll() is None, "delayed 'a' accepted sender B while on NextQueued barrier"
    assert not os.path.exists(os.path.join(out_dir, "one-b.txt")), "one-b.txt written by delayed 'a'"

    mark_enter = len(p.buf)
    p.write(b"\r")
    p.wait_for(
        lambda b: "one-b.txt" in strip_ansi(b[mark_enter:]),
        timeout=5.0,
        desc="sender B focused after Enter",
    )
    p.write(b"n")
    send_b_rc, _out, _err = wait_process_exit(
        sender_b, timeout=10.0, desc="sender B decline", pty_proc=p
    )
    sender_b = None
    assert send_b_rc != 0, f"expected sender B non-zero on decline, got {{send_b_rc}}"
    assert not os.path.exists(os.path.join(out_dir, "one-b.txt")), "one-b.txt written after decline"

    p.write(b"q")
    rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    assert rc == 0, f"expected receiver rc=0, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"
finally:
    for proc in (sender_a, sender_b):
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, file_a_str, file_b_str])?;
    assert_pty_ok(
        "pty_p0b_mixed_aja_and_delayed_double_a_blocked_by_barrier",
        &output,
    );
    assert_eq!(std::fs::read(out_tmp.path().join("one-a.txt"))?, payload_a);
    assert!(!out_tmp.path().join("one-b.txt").exists());
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p0b_empty_queue_disconnect_during_filter_blocks_late_sender(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let payload_a = b"early-sender-a-disconnects".to_vec();
    let payload_b = b"late-sender-b-after-empty-disconnect".to_vec();
    let file_a = src_tmp.path().join("early-a.txt");
    let file_b = src_tmp.path().join("late-b.txt");
    std::fs::write(&file_a, &payload_a)?;
    std::fs::write(&file_b, &payload_b)?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let file_a_str = file_a.to_str().ok_or("non-UTF-8 file_a path")?;
    let file_b_str = file_b.to_str().ok_or("non-UTF-8 file_b path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, file_a, file_b = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-p0b-d"], rows=36, cols=120)
sender_a = None
sender_b = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-p0b-d" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    addr, fp = extract_direct_connect(p)

    sender_a = subprocess.Popen(
        [bin_path, "send", file_a, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )
    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "early-a.txt" in strip_ansi(b),
        timeout=10.0,
        desc="sender A approval UI",
    )

    mark_filter = len(p.buf)
    p.write(b"/")
    p.wait_for(
        lambda b: "Filter: _" in strip_ansi(b[mark_filter:]),
        timeout=5.0,
        desc="filter input mode active on sender A",
    )

    mark_disc = len(p.buf)
    sender_a.send_signal(signal.SIGINT)
    sender_a.wait(timeout=5)
    sender_a = None
    p.wait_for(
        lambda b: "disconnected" in strip_ansi(b[mark_disc:]).lower() and "Enter" in strip_ansi(b[mark_disc:]),
        timeout=10.0,
        desc="disconnect barrier on empty queue",
    )

    # Connect late sender B while the disconnect barrier is active.
    mark_late = len(p.buf)
    sender_b = subprocess.Popen(
        [bin_path, "send", file_b, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
        start_new_session=True,
    )
    p.wait_for(
        lambda b: "1 pending request" in strip_ansi(b[mark_late:]) or "1 waiting" in strip_ansi(b[mark_late:]),
        timeout=10.0,
        desc="late sender B queued behind disconnect barrier",
    )

    # Wait longer than APPROVAL_ARM_DELAY and send 'a'; barrier must block acceptance.
    p.pump_sleep(0.5)
    p.write(b"a")
    p.pump_sleep(0.35)
    assert sender_b.poll() is None, "late sender B accepted while behind disconnect barrier"
    assert not os.path.exists(os.path.join(out_dir, "late-b.txt")), "late-b.txt written behind disconnect barrier"

    # Explicitly press Enter to inspect B, wait past arm delay, and accept B.
    mark_enter = len(p.buf)
    p.write(b"\r")
    p.wait_for(
        lambda b: "late-b.txt" in strip_ansi(b[mark_enter:]),
        timeout=5.0,
        desc="late sender B focused after Enter",
    )
    p.pump_sleep(0.45)
    p.write(b"a")

    send_b_rc, send_b_out, send_b_err = wait_process_exit(
        sender_b, timeout=10.0, desc="late sender B accept", pty_proc=p
    )
    sender_b = None
    assert send_b_rc == 0, f"expected late sender B rc=0, got {{send_b_rc}}; out={{send_b_out!r}} err={{send_b_err!r}}"

    p.write(b"q")
    rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    assert rc == 0, f"expected receiver rc=0, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"
finally:
    for proc in (sender_a, sender_b):
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, file_a_str, file_b_str])?;
    assert_pty_ok(
        "pty_p0b_empty_queue_disconnect_during_filter_blocks_late_sender",
        &output,
    );
    assert!(!out_tmp.path().join("early-a.txt").exists());
    assert_eq!(std::fs::read(out_tmp.path().join("late-b.txt"))?, payload_b);
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p1b_double_quit_during_approval_never_reports_no_transfers(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let src_file = src_tmp.path().join("double-q.txt");
    std::fs::write(&src_file, b"double-quit-must-not-write")?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_root, src_file = sys.argv[1], sys.argv[2], sys.argv[3]
for iteration in range(3):
    iter_out = os.path.join(out_root, f"iter-{{iteration}}")
    os.makedirs(iter_out, exist_ok=True)
    name = f"pty-qq-{{iteration}}"
    p = PtyProcess([bin_path, "receive", "--once", "--bind", "127.0.0.1", "--output", iter_out, "--name", name], rows=36, cols=120)
    sender = None
    try:
        p.wait_for(
            lambda b: b"\x1b[?1049h" in b and name in strip_ansi(b) and "Listening" in strip_ansi(b),
            timeout=10.0,
            desc=f"iter {{iteration}} ready cockpit",
        )
        addr, fp = extract_direct_connect(p)
        sender = subprocess.Popen(
            [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--plain"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(),
        )
        p.wait_for(
            lambda b: "Incoming transfer" in strip_ansi(b) and "double-q.txt" in strip_ansi(b),
            timeout=10.0,
            desc=f"iter {{iteration}} approval UI",
        )

        p.write(b"qq")
        _recv_rc, raw, _err, final_flags = p.wait_exit(timeout=5.0)
        send_rc, _send_out, _send_err = wait_process_exit(sender, timeout=5.0, desc=f"iter {{iteration}} sender")
        sender = None

        assert send_rc != 0, f"iter {{iteration}}: expected sender non-zero after 'qq', got {{send_rc}}"
        assert b"\x1b[?1049l" in raw, f"iter {{iteration}}: missing alt-screen leave"
        assert b"\x1b[?25h" in raw, f"iter {{iteration}}: missing cursor show"
        assert final_flags["icanon"], f"iter {{iteration}}: ICANON not restored: {{final_flags}}"
        assert final_flags["echo"], f"iter {{iteration}}: ECHO not restored: {{final_flags}}"
        assert os.listdir(iter_out) == [], f"iter {{iteration}}: unexpected files saved: {{os.listdir(iter_out)!r}}"

        after_alt = strip_ansi(raw.split(b"\x1b[?1049l")[-1])
        assert "Receiver stopped (no transfers)." not in after_alt, (
            f"iter {{iteration}}: post-exit receipt falsely reported no transfers: {{after_alt!r}}"
        )
    finally:
        if sender is not None and sender.poll() is None:
            sender.kill()
            sender.wait()
        p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, src_str])?;
    assert_pty_ok(
        "pty_p1b_double_quit_during_approval_never_reports_no_transfers",
        &output,
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p1c_narrow_20x7_blocks_accept_and_p_modal_scrolls_long_path(
) -> Result<(), Box<dyn std::error::Error>> {
    let src_tmp = tempfile::tempdir()?;
    let out_tmp = tempfile::tempdir()?;
    let long_name = format!(
        "prefix-{}-HIDDEN-MIDDLE-{}.txt",
        "x".repeat(100),
        "z".repeat(96)
    );
    let src_file = src_tmp.path().join(&long_name);
    std::fs::write(&src_file, b"narrow-modal-must-decline")?;

    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 out path")?;
    let src_str = src_file.to_str().ok_or("non-UTF-8 src path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir, src_file = sys.argv[1], sys.argv[2], sys.argv[3]

class MiniScreen:
    def __init__(self, rows, cols):
        self.rows = rows
        self.cols = cols
        self.grid = [[" "] * cols for _ in range(rows)]
        self.r = 0
        self.c = 0

    def clear_all(self):
        self.grid = [[" "] * self.cols for _ in range(self.rows)]

    def feed(self, data):
        i = 0
        n = len(data)
        while i < n:
            ch = data[i]
            if ch == 0x1b and i + 1 < n:
                nxt = data[i + 1]
                if nxt == ord("["):
                    j = i + 2
                    while j < n and not (0x40 <= data[j] <= 0x7e):
                        j += 1
                    if j >= n:
                        break
                    params = data[i + 2 : j].decode("ascii", errors="ignore")
                    final = chr(data[j])
                    self._csi(params, final)
                    i = j + 1
                    continue
                if nxt == ord("]"):
                    j = i + 2
                    while j < n:
                        if data[j] == 0x07:
                            j += 1
                            break
                        if data[j] == 0x1b and j + 1 < n and data[j + 1] == ord("\\"):
                            j += 2
                            break
                        j += 1
                    i = j
                    continue
                i += 2
                continue
            if ch == 0x0d:
                self.c = 0
            elif ch == 0x0a:
                self.r = min(self.rows - 1, self.r + 1)
            elif ch >= 0x20 and ch != 0x7f:
                if 0 <= self.r < self.rows and 0 <= self.c < self.cols:
                    self.grid[self.r][self.c] = chr(ch)
                    self.c = min(self.cols - 1, self.c + 1)
            i += 1

    def _csi(self, params, final):
        if params.startswith(("?", ">", "!")):
            return
        parts = [int(x) if x.isdigit() else 0 for x in params.split(";")] if params else []
        p0 = parts[0] if parts else 0
        if final in ("H", "f"):
            row = (parts[0] if len(parts) >= 1 and parts[0] > 0 else 1) - 1
            col = (parts[1] if len(parts) >= 2 and parts[1] > 0 else 1) - 1
            self.r = max(0, min(self.rows - 1, row))
            self.c = max(0, min(self.cols - 1, col))
        elif final == "A":
            self.r = max(0, self.r - (p0 or 1))
        elif final == "B":
            self.r = min(self.rows - 1, self.r + (p0 or 1))
        elif final == "C":
            self.c = min(self.cols - 1, self.c + (p0 or 1))
        elif final == "D":
            self.c = max(0, self.c - (p0 or 1))
        elif final == "G":
            self.c = max(0, min(self.cols - 1, (p0 or 1) - 1))
        elif final == "d":
            self.r = max(0, min(self.rows - 1, (p0 or 1) - 1))
        elif final == "J":
            if p0 == 2:
                self.clear_all()
            elif p0 == 0:
                for col in range(self.c, self.cols):
                    self.grid[self.r][col] = " "
                for row in range(self.r + 1, self.rows):
                    self.grid[row] = [" "] * self.cols
        elif final == "K":
            if p0 == 0:
                for col in range(self.c, self.cols):
                    self.grid[self.r][col] = " "
            elif p0 == 1:
                for col in range(0, self.c + 1):
                    self.grid[self.r][col] = " "
            elif p0 == 2:
                self.grid[self.r] = [" "] * self.cols

    def joined_rows(self, end_row=None):
        subset = self.grid if end_row is None else self.grid[:end_row]
        return "".join("".join(row) for row in subset)

p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-p1c"], rows=36, cols=120)
sender = None
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-p1c" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="ready cockpit",
    )
    addr, fp = extract_direct_connect(p)

    sender = subprocess.Popen(
        [bin_path, "send", src_file, "--addr", addr, "--fingerprint", fp, "--plain"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(),
    )
    p.wait_for(
        lambda b: "Incoming transfer" in strip_ansi(b) and "prefix-" in strip_ansi(b),
        timeout=10.0,
        desc="approval UI with long filename",
    )

    mark_resize = len(p.buf)
    p.resize(7, 20)
    p.wait_for(
        lambda b: "30x10" in strip_ansi(b[mark_resize:]),
        timeout=5.0,
        desc="resize >= 30x10 notice at 20x7",
    )

    # Accept must be blocked below 30x10 even after APPROVAL_ARM_DELAY.
    p.pump_sleep(0.45)
    p.write(b"a")
    p.pump_sleep(0.35)
    assert sender.poll() is None, "accept key 'a' succeeded at 20x7 below 30x10 guard"
    assert os.listdir(out_dir) == [], f"unexpected files saved at 20x7: {{os.listdir(out_dir)!r}}"

    # Open the scrollable full-path modal and step down until both middle and extension appear.
    screen = MiniScreen(7, 20)
    mark_modal = len(p.buf)
    p.write(b"p")
    p.wait_for(
        lambda b: "prefix-" in strip_ansi(b[mark_modal:]) or "L 1-" in strip_ansi(b[mark_modal:]),
        timeout=5.0,
        desc="expanded full-path modal opened at 20x7",
    )

    seen_middle = False
    seen_ext = False
    cursor = mark_modal
    for step in range(25):
        screen.feed(bytes(p.buf[cursor:]))
        cursor = len(p.buf)
        body_text = screen.joined_rows(end_row=6)
        if "-HIDDEN-MIDDLE-" in body_text:
            seen_middle = True
        if ".txt" in body_text:
            seen_ext = True
        if seen_middle and seen_ext:
            break
        p.write(b"j" if step % 3 != 2 else b"\x1b[6~")
        p.pump_sleep(0.12)

    screen.feed(bytes(p.buf[cursor:]))
    final_body = screen.joined_rows(end_row=6)
    if "-HIDDEN-MIDDLE-" in final_body:
        seen_middle = True
    if ".txt" in final_body:
        seen_ext = True
    assert seen_middle, f"never saw -HIDDEN-MIDDLE- while scrolling 20x7 p modal; final_body={{final_body!r}}"
    assert seen_ext, f"never saw .txt while scrolling 20x7 p modal; final_body={{final_body!r}}"

    # Close modal with Esc, then decline with 'n' (must still work at 20x7).
    p.write(b"\x1b")
    p.pump_sleep(0.15)
    p.write(b"n")
    send_rc, _out, _err = wait_process_exit(
        sender, timeout=10.0, desc="sender decline at 20x7", pty_proc=p
    )
    sender = None
    assert send_rc != 0, f"expected sender non-zero on decline at 20x7, got {{send_rc}}"

    p.write(b"q")
    rc, raw, _err, final_flags = p.wait_exit(timeout=10.0)
    assert rc == 0, f"expected receiver rc=0, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence"
    assert final_flags["icanon"], f"ICANON not restored: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored: {{final_flags}}"
finally:
    if sender is not None and sender.poll() is None:
        sender.kill()
        sender.wait()
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str, src_str])?;
    assert_pty_ok(
        "pty_p1c_narrow_20x7_blocks_accept_and_p_modal_scrolls_long_path",
        &output,
    );
    assert!(collect_all_files(out_tmp.path())?.is_empty());
    assert_no_part_files(out_tmp.path())?;
    Ok(())
}

#[test]
fn pty_p2d_receive_external_sigterm_restores_terminal_cleanly(
) -> Result<(), Box<dyn std::error::Error>> {
    let out_tmp = tempfile::tempdir()?;
    let out_str = out_tmp.path().to_str().ok_or("non-UTF-8 temp path")?;
    let script = format!(
        r#"{PTY_PRELUDE}
bin_path, out_dir = sys.argv[1], sys.argv[2]
p = PtyProcess([bin_path, "receive", "--bind", "127.0.0.1", "--output", out_dir, "--name", "pty-sigterm"], rows=24, cols=80)
try:
    p.wait_for(
        lambda b: b"\x1b[?1049h" in b and "pty-sigterm" in strip_ansi(b) and "Listening" in strip_ansi(b),
        timeout=10.0,
        desc="initial fullscreen render before external SIGTERM",
    )
    active_flags = p.termios_flags()
    assert not active_flags["icanon"], f"expected raw mode before SIGTERM, got {{active_flags}}"
    assert not active_flags["echo"], f"expected ECHO off before SIGTERM, got {{active_flags}}"

    os.kill(p.proc.pid, signal.SIGTERM)
    rc, raw, _err, final_flags = p.wait_exit(timeout=5.0)
    assert rc == 0, f"expected clean exit 0 on external SIGTERM, got {{rc}}; screen={{strip_ansi(raw)!r}}"
    assert b"\x1b[?1049l" in raw, "missing alternate screen leave sequence after external SIGTERM"
    assert b"\x1b[?25h" in raw, "missing cursor show sequence after external SIGTERM"
    assert final_flags["icanon"], f"ICANON not restored after external SIGTERM: {{final_flags}}"
    assert final_flags["echo"], f"ECHO not restored after external SIGTERM: {{final_flags}}"
finally:
    p.close()
"#
    );

    let output = run_pty_script(&script, &[out_str])?;
    assert_pty_ok(
        "pty_p2d_receive_external_sigterm_restores_terminal_cleanly",
        &output,
    );
    Ok(())
}
