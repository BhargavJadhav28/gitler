use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};

use clap::{
    builder::styling::{AnsiColor, Effects, Styles},
    ArgAction, Parser, Subcommand,
};

use crate::{
    discovery::MAX_BROWSE_DURATION,
    transfer::{DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_TOTAL_SIZE},
};

const MAX_TIMEOUT_SECS: u64 = MAX_BROWSE_DURATION.as_secs();

#[derive(Debug, Parser)]
#[command(
    name = "gitler",
    version,
    about = "Fast, private file drops on your local network",
    after_help = "Examples:\n  gitler receive --output ./Downloads\n  gitler send ./report.pdf --to workstation\n  gitler send ./report.pdf --addr 192.168.1.20:4242 --fingerprint <64-hex>\n  gitler peers\n  gitler doctor\n\nTransfers use encrypted QUIC. Review receiver identity before sending sensitive files.",
    styles = Styles::styled()
        .header(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .usage(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .literal(AnsiColor::Green.on_default())
        .placeholder(AnsiColor::Yellow.on_default())
)]
pub(crate) struct Cli {
    /// Increase diagnostic logging. Repeat for debug output.
    #[arg(short, long, action = ArgAction::Count, global = true)]
    pub(crate) verbose: u8,

    /// Force static plain-text output without dynamic TUI rendering.
    #[arg(long, global = true)]
    pub(crate) plain: bool,

    /// Use pure ASCII glyphs instead of Unicode box-drawing and icons.
    #[arg(long, global = true)]
    pub(crate) ascii: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Discover receivers on the local network.
    Peers {
        /// Number of seconds to scan (0..=86400).
        #[arg(short, long, default_value_t = 3, value_parser = clap::value_parser!(u64).range(0..=MAX_TIMEOUT_SECS))]
        timeout: u64,

        /// Watch local network receivers continuously in a fullscreen monitor.
        #[arg(short, long, conflicts_with = "json")]
        watch: bool,

        /// Emit discovered peers as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Advertise this device and receive file drops.
    Receive {
        /// Directory where received files are created.
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Friendly device name advertised to senders.
        #[arg(short, long)]
        name: Option<String>,

        /// Stop after one connection is handled.
        #[arg(long)]
        once: bool,

        /// Reject files larger than this size (e.g. `10GiB`, `500MB`, or raw bytes).
        #[arg(long, default_value_t = DEFAULT_MAX_FILE_SIZE, value_parser = parse_byte_size)]
        max_size: u64,

        /// Reject transfers whose combined size exceeds this limit (e.g. `50GiB`, `10GB`, or bytes).
        #[arg(long, default_value_t = DEFAULT_MAX_TOTAL_SIZE, value_parser = parse_byte_size)]
        max_total_size: u64,

        /// Accept valid transfers without confirmation. Use only on a trusted network.
        #[arg(long)]
        accept_all: bool,

        /// Local IPv4 address used by the QUIC listener.
        #[arg(long, default_value = "0.0.0.0")]
        bind: Ipv4Addr,

        /// QUIC UDP port. Zero asks the OS for an available port.
        #[arg(long, default_value_t = 0)]
        port: u16,

        /// Emit lifecycle events as JSON lines to stdout.
        #[arg(long, conflicts_with = "quiet")]
        json: bool,

        /// Suppress progress bars and non-error stdout messages.
        #[arg(short, long)]
        quiet: bool,
    },

    /// Send files and directories to a discovered or directly addressed receiver.
    Send {
        /// Files or directories to send.
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,

        /// Receiver name or peer ID. Prompts when omitted and several peers exist.
        #[arg(short, long)]
        to: Option<String>,

        /// Number of seconds to scan for receivers (0..=86400).
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u64).range(0..=MAX_TIMEOUT_SECS))]
        timeout: u64,

        /// Validate inputs and print the manifest summary without connecting or using mDNS.
        #[arg(long)]
        dry_run: bool,

        /// Connect directly to this receiver UDP address (requires --fingerprint).
        #[arg(long, requires = "fingerprint")]
        addr: Option<SocketAddr>,

        /// Expected receiver SHA-256 certificate fingerprint as 64 hex chars (requires --addr).
        #[arg(long, requires = "addr", value_parser = parse_fingerprint)]
        fingerprint: Option<[u8; 32]>,

        /// Emit transfer summary as JSON to stdout.
        #[arg(long, conflicts_with = "quiet")]
        json: bool,

        /// Suppress progress bars and non-error stdout messages.
        #[arg(short, long)]
        quiet: bool,
    },

    /// Run read-only local diagnostics for UDP buffers, mDNS, addresses, and firewall setup.
    Doctor {
        /// Emit diagnostics report as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Parses a human-readable byte size string supporting raw integers, IEC (`KiB`/`MiB`/`GiB`/`TiB`),
/// and SI (`KB`/`MB`/`GB`/`TB`) suffixes (case-insensitive) with checked integer overflow.
pub(crate) fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("byte size must not be empty".to_owned());
    }
    if trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err(format!("byte size `{raw}` must be a non-negative number"));
    }

    let split_at = trimmed
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(trimmed.len());
    let number_part = &trimmed[..split_at];
    let unit_part = trimmed[split_at..].trim().to_ascii_lowercase();

    if number_part.is_empty() {
        return Err(format!("invalid byte size `{raw}`: missing numeric value"));
    }

    let multiplier: u128 = match unit_part.as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1_024,
        "m" | "mib" => 1_024 * 1_024,
        "g" | "gib" => 1_024 * 1_024 * 1_024,
        "t" | "tib" => 1_024_u128 * 1_024 * 1_024 * 1_024,
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "tb" => 1_000_000_000_000,
        other => {
            return Err(format!(
                "invalid byte size unit `{other}` in `{raw}` (expected B, KB/KiB, MB/MiB, GB/GiB, or TB/TiB)"
            ));
        }
    };

    let bytes_u128 = if let Some((int_str, frac_str)) = number_part.split_once('.') {
        if frac_str.contains('.') || (int_str.is_empty() && frac_str.is_empty()) {
            return Err(format!("invalid numeric value `{number_part}` in `{raw}`"));
        }
        if frac_str.is_empty() {
            return Err(format!("invalid numeric value `{number_part}` in `{raw}`"));
        }
        let int_val: u128 = if int_str.is_empty() {
            0
        } else {
            int_str
                .parse()
                .map_err(|_| format!("invalid byte size `{raw}`: number overflow"))?
        };
        let frac_val: u128 = frac_str
            .parse()
            .map_err(|_| format!("invalid byte size `{raw}`: invalid fractional part"))?;
        let scale = 10_u128
            .checked_pow(
                u32::try_from(frac_str.len()).map_err(|_| format!("invalid byte size `{raw}`"))?,
            )
            .ok_or_else(|| format!("invalid byte size `{raw}`: too many decimal places"))?;
        let whole = int_val
            .checked_mul(multiplier)
            .ok_or_else(|| format!("byte size `{raw}` overflows u64"))?;
        let frac = frac_val
            .checked_mul(multiplier)
            .ok_or_else(|| format!("byte size `{raw}` overflows u64"))?
            / scale;
        whole
            .checked_add(frac)
            .ok_or_else(|| format!("byte size `{raw}` overflows u64"))?
    } else {
        let int_val: u128 = number_part
            .parse()
            .map_err(|_| format!("invalid byte size `{raw}`: number overflow"))?;
        int_val
            .checked_mul(multiplier)
            .ok_or_else(|| format!("byte size `{raw}` overflows u64"))?
    };

    u64::try_from(bytes_u128).map_err(|_| format!("byte size `{raw}` overflows u64"))
}

/// Parses an exact 64-character hexadecimal SHA-256 certificate fingerprint.
pub(crate) fn parse_fingerprint(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("fingerprint must be exactly 64 hexadecimal characters".to_owned());
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|error| format!("invalid hex fingerprint: {error}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, path::PathBuf};

    use clap::Parser;

    use super::{
        parse_byte_size, parse_fingerprint, Cli, Command, DEFAULT_MAX_FILE_SIZE,
        DEFAULT_MAX_TOTAL_SIZE,
    };

    #[test]
    fn cli_should_parse_peers_with_default_timeout() {
        let cli = Cli::try_parse_from(["gitler", "peers"]).unwrap();
        assert_eq!(cli.verbose, 0);
        assert!(!cli.plain);
        assert!(!cli.ascii);
        assert!(matches!(
            cli.command,
            Command::Peers {
                timeout: 3,
                watch: false,
                json: false
            }
        ));
    }

    #[test]
    fn cli_should_parse_peers_with_custom_timeout_and_verbosity() {
        let cli =
            Cli::try_parse_from(["gitler", "-vv", "peers", "--timeout", "10", "--json"]).unwrap();
        assert_eq!(cli.verbose, 2);
        assert!(matches!(
            cli.command,
            Command::Peers {
                timeout: 10,
                watch: false,
                json: true
            }
        ));
    }

    #[test]
    fn cli_should_parse_global_plain_ascii_and_peers_watch() {
        let cli =
            Cli::try_parse_from(["gitler", "--plain", "--ascii", "peers", "--watch"]).unwrap();
        assert!(cli.plain);
        assert!(cli.ascii);
        assert!(matches!(
            cli.command,
            Command::Peers {
                timeout: 3,
                watch: true,
                json: false
            }
        ));

        let short = Cli::try_parse_from(["gitler", "peers", "-w"]).unwrap();
        assert!(matches!(
            short.command,
            Command::Peers {
                timeout: 3,
                watch: true,
                json: false
            }
        ));

        let after_subcmd = Cli::try_parse_from(["gitler", "doctor", "--plain", "--ascii"]).unwrap();
        assert!(after_subcmd.plain);
        assert!(after_subcmd.ascii);

        assert!(Cli::try_parse_from(["gitler", "peers", "--watch", "--json"]).is_err());
    }

    #[test]
    fn cli_should_parse_receive_defaults() {
        let cli = Cli::try_parse_from(["gitler", "receive"]).unwrap();
        match cli.command {
            Command::Receive {
                output,
                name,
                once,
                max_size,
                max_total_size,
                accept_all,
                bind,
                port,
                json,
                quiet,
            } => {
                assert_eq!(output, PathBuf::from("."));
                assert_eq!(name, None);
                assert!(!once);
                assert_eq!(max_size, DEFAULT_MAX_FILE_SIZE);
                assert_eq!(max_total_size, DEFAULT_MAX_TOTAL_SIZE);
                assert!(!accept_all);
                assert_eq!(bind, Ipv4Addr::UNSPECIFIED);
                assert_eq!(port, 0);
                assert!(!json);
                assert!(!quiet);
            }
            other => panic!("expected Receive command, got {other:?}"),
        }
    }

    #[test]
    fn cli_should_parse_receive_flags() {
        let cli = Cli::try_parse_from([
            "gitler",
            "receive",
            "--output",
            "/tmp/out",
            "--name",
            "desk",
            "--once",
            "--max-size",
            "1024",
            "--max-total-size",
            "2GiB",
            "--accept-all",
            "--bind",
            "127.0.0.1",
            "--port",
            "4242",
            "--quiet",
        ])
        .unwrap();
        match cli.command {
            Command::Receive {
                output,
                name,
                once,
                max_size,
                max_total_size,
                accept_all,
                bind,
                port,
                json,
                quiet,
            } => {
                assert_eq!(output, PathBuf::from("/tmp/out"));
                assert_eq!(name.as_deref(), Some("desk"));
                assert!(once);
                assert_eq!(max_size, 1024);
                assert_eq!(max_total_size, 2 * 1024 * 1024 * 1024);
                assert!(accept_all);
                assert_eq!(bind, Ipv4Addr::LOCALHOST);
                assert_eq!(port, 4242);
                assert!(!json);
                assert!(quiet);
            }
            other => panic!("expected Receive command, got {other:?}"),
        }
    }

    #[test]
    fn cli_should_parse_send_with_multiple_paths_and_selector() {
        let cli = Cli::try_parse_from([
            "gitler",
            "send",
            "a.txt",
            "dir/b.bin",
            "--to",
            "workstation",
            "--timeout",
            "5",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Send {
                paths,
                to,
                timeout,
                dry_run,
                addr,
                fingerprint,
                json,
                quiet,
            } => {
                assert_eq!(
                    paths,
                    vec![PathBuf::from("a.txt"), PathBuf::from("dir/b.bin")]
                );
                assert_eq!(to.as_deref(), Some("workstation"));
                assert_eq!(timeout, 5);
                assert!(dry_run);
                assert!(addr.is_none());
                assert!(fingerprint.is_none());
                assert!(json);
                assert!(!quiet);
            }
            other => panic!("expected Send command, got {other:?}"),
        }
    }

    #[test]
    fn cli_should_require_addr_and_fingerprint_together() {
        assert!(
            Cli::try_parse_from(["gitler", "send", "a.txt", "--addr", "127.0.0.1:4242"]).is_err()
        );
        let fp = "ab".repeat(32);
        assert!(Cli::try_parse_from(["gitler", "send", "a.txt", "--fingerprint", &fp]).is_err());
        assert!(Cli::try_parse_from([
            "gitler",
            "send",
            "a.txt",
            "--addr",
            "127.0.0.1:4242",
            "--fingerprint",
            &fp,
        ])
        .is_ok());
    }

    #[test]
    fn cli_should_parse_doctor_command() {
        let cli = Cli::try_parse_from(["gitler", "doctor", "--json"]).unwrap();
        assert!(matches!(cli.command, Command::Doctor { json: true }));
    }

    #[test]
    fn parse_byte_size_should_handle_raw_iec_and_si_units() {
        assert_eq!(parse_byte_size("1048576").unwrap(), 1_048_576);
        assert_eq!(parse_byte_size("512KiB").unwrap(), 512 * 1024);
        assert_eq!(parse_byte_size("2gib").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("1.5MiB").unwrap(), 1_572_864);
        assert_eq!(parse_byte_size("500MB").unwrap(), 500_000_000);
        assert_eq!(parse_byte_size("10GB").unwrap(), 10_000_000_000);
        assert_eq!(parse_byte_size("1KB").unwrap(), 1_000);
        assert!(parse_byte_size("").is_err());
        assert!(parse_byte_size("-5MB").is_err());
        assert!(parse_byte_size("100000000TiB").is_err());
        assert!(parse_byte_size("12XB").is_err());
    }

    #[test]
    fn parse_fingerprint_should_require_exact_64_hex_chars() {
        assert!(parse_fingerprint(&"a".repeat(63)).is_err());
        assert!(parse_fingerprint(&"z".repeat(64)).is_err());
        assert_eq!(parse_fingerprint(&"0a".repeat(32)).unwrap(), [0x0a; 32]);
    }

    #[test]
    fn cli_should_reject_send_without_paths() {
        assert!(Cli::try_parse_from(["gitler", "send"]).is_err());
    }

    #[test]
    fn cli_should_accept_timeout_bounds_and_reject_overflow() {
        let peers_zero = Cli::try_parse_from(["gitler", "peers", "--timeout", "0"]).unwrap();
        assert!(matches!(
            peers_zero.command,
            Command::Peers { timeout: 0, .. }
        ));
        let peers_max = Cli::try_parse_from(["gitler", "peers", "--timeout", "86400"]).unwrap();
        assert!(matches!(
            peers_max.command,
            Command::Peers {
                timeout: 86_400,
                ..
            }
        ));
        assert!(Cli::try_parse_from(["gitler", "peers", "--timeout", "86401"]).is_err());
        assert!(
            Cli::try_parse_from(["gitler", "peers", "--timeout", "18446744073709551615"]).is_err()
        );

        let send_zero = Cli::try_parse_from(["gitler", "send", "a.txt", "--timeout", "0"]).unwrap();
        assert!(matches!(
            send_zero.command,
            Command::Send { timeout: 0, .. }
        ));
        let send_max =
            Cli::try_parse_from(["gitler", "send", "a.txt", "--timeout", "86400"]).unwrap();
        assert!(matches!(
            send_max.command,
            Command::Send {
                timeout: 86_400,
                ..
            }
        ));
        assert!(Cli::try_parse_from(["gitler", "send", "a.txt", "--timeout", "86401"]).is_err());
        assert!(Cli::try_parse_from([
            "gitler",
            "send",
            "a.txt",
            "--timeout",
            "18446744073709551615"
        ])
        .is_err());
    }
}
