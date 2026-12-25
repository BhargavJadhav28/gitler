//! Static borderless terminal views for `doctor`, `--dry-run`, `peers`, and sanitized errors.
//!
//! Every untrusted or externally sourced string (hostnames, peer names, file paths, OS/mDNS error
//! messages, and peer rejection chains) passes through [`sanitize_plain`] before rendering.

use unicode_width::UnicodeWidthStr;

use crate::{discovery::Peer, path::SendFile, transfer::SMALL_FILE_THRESHOLD};

use super::{
    identity::{callsign, short_id},
    sanitize::{sanitize_plain, truncate_cells, truncate_path_preserve_ext},
    telemetry::format_bytes,
    theme::{AnsiRole, Theme},
};

const DRY_RUN_PREVIEW_LIMIT: usize = 20;
const DRY_RUN_PATH_MAX_COLS: usize = 48;
const PEER_NAME_MAX_COLS: usize = 24;
const HEADER_COL_WIDTH: usize = 42;

/// Borrowed snapshot of local diagnostics rendered by [`format_doctor_card`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoctorDisplay<'a> {
    /// Package version string.
    pub version: &'a str,
    /// Protocol label (for example `"v3 (gitler/3)"`).
    pub protocol: &'a str,
    /// Operating system identifier.
    pub os: &'a str,
    /// CPU architecture identifier.
    pub arch: &'a str,
    /// Local machine hostname (untrusted; sanitized before rendering).
    pub hostname: &'a str,
    /// Granted UDP receive buffer size (`SO_RCVBUF`), if probe succeeded.
    pub udp_recv_buffer: Option<usize>,
    /// Granted UDP send buffer size (`SO_SNDBUF`), if probe succeeded.
    pub udp_send_buffer: Option<usize>,
    /// UDP probe error message, if probe failed.
    pub udp_error: Option<&'a str>,
    /// Whether starting and stopping the local mDNS daemon succeeded.
    pub mdns_ok: bool,
    /// mDNS daemon probe error message, if probe failed.
    pub mdns_error: Option<&'a str>,
    /// Route-based candidate local IPv4 addresses.
    pub local_ipv4: &'a [String],
    /// Firewall checklist items to display.
    pub firewall_checklist: &'a [&'static str],
}

/// Formats the `gitler doctor` diagnostics report as a clean borderless view.
///
/// Explicitly states that LAN peer discovery was not tested and reports granted UDP socket buffer
/// sizes without recommending sysctl edits.
pub fn format_doctor_card(report: &DoctorDisplay<'_>, theme: &Theme) -> String {
    let glyphs = theme.glyphs();
    let sep = glyphs.sep;
    let mut lines = Vec::new();

    let title = "gitler doctor";
    let meta = format!(
        "{} {sep} {}",
        sanitize_plain(report.version),
        sanitize_plain(report.protocol),
    );
    let pad = HEADER_COL_WIDTH.saturating_sub(title.len());
    lines.push(format!(
        "{}{}{}",
        theme.paint(title, AnsiRole::Primary),
        " ".repeat(pad.max(2)),
        theme.paint(&meta, AnsiRole::Secondary),
    ));
    lines.push(String::new());

    match (report.udp_recv_buffer, report.udp_send_buffer) {
        (Some(recv), Some(send)) => {
            lines.push(doctor_row(
                Some((glyphs.ok, AnsiRole::Success)),
                "UDP buffers",
                &format!(
                    "Receive {} {sep} Send {}",
                    format_bytes(recv as u64),
                    format_bytes(send as u64),
                ),
                theme,
            ));
        }
        _ => {
            let reason = sanitize_plain(report.udp_error.unwrap_or("unknown error"));
            lines.push(doctor_row(
                Some((glyphs.err, AnsiRole::Error)),
                "UDP buffers",
                &format!("Error: {reason}"),
                theme,
            ));
        }
    }

    if report.mdns_ok {
        lines.push(doctor_row(
            Some((glyphs.ok, AnsiRole::Success)),
            "mDNS daemon",
            "Started and stopped",
            theme,
        ));
    } else {
        let reason = sanitize_plain(report.mdns_error.unwrap_or("unknown error"));
        lines.push(doctor_row(
            Some((glyphs.err, AnsiRole::Error)),
            "mDNS daemon",
            &format!("Error: {reason}"),
            theme,
        ));
    }

    let ipv4_value = if report.local_ipv4.is_empty() {
        "None detected".to_owned()
    } else {
        report
            .local_ipv4
            .iter()
            .map(|ip| sanitize_plain(ip))
            .collect::<Vec<_>>()
            .join(", ")
    };
    lines.push(doctor_row(None, "Local IPv4", &ipv4_value, theme));

    let platform_value = format!(
        "{} {sep} {} {sep} {}",
        sanitize_plain(report.os),
        sanitize_plain(report.arch),
        sanitize_plain(report.hostname),
    );
    lines.push(doctor_row(None, "Platform", &platform_value, theme));

    if !report.firewall_checklist.is_empty() {
        lines.push(String::new());
        lines.push(format!("  {}", theme.paint("Firewall", AnsiRole::Primary)));
        let bullet = if theme.unicode() { "•" } else { "-" };
        for item in report.firewall_checklist {
            lines.push(format!("    {bullet} {}", sanitize_plain(item)));
        }
    }

    lines.push(String::new());
    lines.push(theme.paint("  LAN peer discovery was not tested.", AnsiRole::Secondary));
    lines.join("\n")
}

/// Formats the `gitler send --dry-run` manifest summary with streamed-vs-batched breakdown.
pub fn format_dry_run_card(files: &[SendFile], theme: &Theme) -> String {
    let glyphs = theme.glyphs();
    let sep = glyphs.sep;

    let mut total_bytes: u64 = 0;
    let mut streamed_count: usize = 0;
    let mut streamed_bytes: u64 = 0;
    let mut batched_count: usize = 0;
    let mut batched_bytes: u64 = 0;

    for file in files {
        total_bytes = total_bytes.saturating_add(file.size);
        if file.size >= SMALL_FILE_THRESHOLD {
            streamed_count += 1;
            streamed_bytes = streamed_bytes.saturating_add(file.size);
        } else {
            batched_count += 1;
            batched_bytes = batched_bytes.saturating_add(file.size);
        }
    }

    let threshold = format_bytes(SMALL_FILE_THRESHOLD);
    let mut lines = Vec::new();
    lines.push(format!(
        "{} {}",
        theme.paint(glyphs.up, AnsiRole::Send),
        theme.paint("Transfer preview", AnsiRole::Primary),
    ));
    lines.push(String::new());
    lines.push(format!(
        "  {} file{} {sep} {}",
        files.len(),
        plural_suffix(files.len()),
        format_bytes(total_bytes),
    ));
    let breakdown = format!(
        "  {streamed_count} streamed (>= {threshold}, {}) {sep} {batched_count} batched (< {threshold}, {})",
        format_bytes(streamed_bytes),
        format_bytes(batched_bytes),
    );
    lines.push(theme.paint(&breakdown, AnsiRole::Secondary));

    let shown: Vec<(String, String)> = files
        .iter()
        .take(DRY_RUN_PREVIEW_LIMIT)
        .map(|file| {
            let safe = sanitize_plain(&file.relative_path);
            let truncated =
                truncate_path_preserve_ext(&safe, DRY_RUN_PATH_MAX_COLS, glyphs.ellipsis);
            (truncated, format_bytes(file.size))
        })
        .collect();

    if !shown.is_empty() {
        lines.push(String::new());
        let path_col = shown
            .iter()
            .map(|(path, _)| path.width())
            .max()
            .unwrap_or(0)
            .max(24);
        let size_col = shown
            .iter()
            .map(|(_, size)| size.len())
            .max()
            .unwrap_or(0)
            .max(8);

        for (path, size) in &shown {
            let pad = path_col.saturating_sub(path.width());
            lines.push(format!(
                "  {path}{}  {}",
                " ".repeat(pad),
                theme.paint(&format!("{size:>size_col$}"), AnsiRole::Secondary),
            ));
        }
        if files.len() > DRY_RUN_PREVIEW_LIMIT {
            let remaining = files.len() - DRY_RUN_PREVIEW_LIMIT;
            lines.push(theme.paint(&format!("  + {remaining} more"), AnsiRole::Secondary));
        }
    }

    lines.push(String::new());
    lines.push(theme.paint(
        &format!("  Dry run {sep} No files sent"),
        AnsiRole::Secondary,
    ));
    lines.join("\n")
}

/// Formats the borderless discovered receivers table for `gitler peers`.
///
/// Labels receivers truthfully as `"discovered"` rather than `"online"`, and uses the first real
/// discovered peer's short ID in the example command hint.
pub fn format_peers_table(peers: &[Peer], theme: &Theme) -> String {
    let glyphs = theme.glyphs();

    if peers.is_empty() {
        let heading = theme.paint("No receivers discovered.", AnsiRole::Primary);
        let hint = theme.paint(
            "Start a receiver with 'gitler receive' on the destination device, or run 'gitler doctor'.",
            AnsiRole::Secondary,
        );
        return format!("{heading}\n{hint}");
    }

    let rows: Vec<(String, String, String, String)> = peers
        .iter()
        .map(|peer| {
            let name = truncate_cells(
                &sanitize_plain(&peer.name),
                PEER_NAME_MAX_COLS,
                glyphs.ellipsis,
            );
            let tag = callsign(&peer.fingerprint);
            let id = short_id(&peer.fingerprint);
            let addr = peer.address.to_string();
            (name, tag, id, addr)
        })
        .collect();

    let name_w = rows
        .iter()
        .map(|(n, _, _, _)| n.width())
        .max()
        .unwrap_or(0)
        .max("Receiver".len());
    let call_w = rows
        .iter()
        .map(|(_, c, _, _)| c.len())
        .max()
        .unwrap_or(0)
        .max("Callsign".len());
    let id_w = rows
        .iter()
        .map(|(_, _, i, _)| i.len())
        .max()
        .unwrap_or(0)
        .max("ID".len());

    let mut lines = Vec::with_capacity(rows.len() + 5);
    lines.push(theme.paint(
        &format!(
            "{} receiver{} discovered",
            peers.len(),
            plural_suffix(peers.len()),
        ),
        AnsiRole::Receive,
    ));
    lines.push(String::new());

    let header = format!(
        "  {:<name_w$}  {:<call_w$}  {:<id_w$}  Address",
        "Receiver", "Callsign", "ID"
    );
    lines.push(theme.paint(&header, AnsiRole::Secondary));

    for (name, tag, id, addr) in &rows {
        let name_pad = name_w.saturating_sub(name.width());
        let call_pad = call_w.saturating_sub(tag.len());
        let id_pad = id_w.saturating_sub(id.len());
        lines.push(format!(
            "  {}{}  {}{}  {}{}  {addr}",
            theme.paint(name, AnsiRole::Primary),
            " ".repeat(name_pad),
            theme.paint(tag, AnsiRole::Receive),
            " ".repeat(call_pad),
            theme.paint(id, AnsiRole::Secondary),
            " ".repeat(id_pad),
        ));
    }

    if let Some((_, _, first_id, _)) = rows.first() {
        lines.push(String::new());
        lines.push(theme.paint(
            &format!("Send with: gitler send --to {first_id} -- "),
            AnsiRole::Secondary,
        ));
    }
    lines.join("\n")
}

/// Formats an `anyhow::Error` chain with full presentation sanitization and a contextual hint.
pub fn format_error_block(error: &anyhow::Error, theme: &Theme) -> String {
    let glyphs = theme.glyphs();
    let chain = super::machine::format_deduped_error_chain(error);

    let mut lines = Vec::with_capacity(2);
    lines.push(format!(
        "{} {} {chain}",
        theme.paint(glyphs.err, AnsiRole::Error),
        theme.paint("Error:", AnsiRole::Error),
    ));

    if let Some(hint) = contextual_error_hint(&chain) {
        lines.push(theme.paint(&format!("  Hint: {hint}"), AnsiRole::Secondary));
    }
    lines.join("\n")
}

fn contextual_error_hint(sanitized_chain: &str) -> Option<&'static str> {
    let lower = sanitized_chain.to_ascii_lowercase();
    if lower.contains("no receivers found") || lower.contains("no receiver matches") {
        Some(
            "Confirm 'gitler receive' is running on the destination, run 'gitler doctor', or pass --addr <ip:port> --fingerprint <64-hex>.",
        )
    } else if lower.contains("ambiguous") {
        Some("Specify the exact 12-hex receiver ID with --to <id>.")
    } else if lower.contains("non-interactive") || lower.contains("not a terminal") {
        Some("Re-run in an interactive terminal, or use --accept-all only on a trusted LAN.")
    } else if lower.contains("fingerprint")
        || lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("tls")
        || lower.contains("handshake")
    {
        Some(
            "Verify the 64-hex --fingerprint matches the running receiver (fingerprints regenerate on restart).",
        )
    } else if lower.contains("declined") || lower.contains("rejected") {
        Some("Ask the receiver operator to confirm the transfer manifest when prompted.")
    } else if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("failed to connect")
        || lower.contains("connection lost")
    {
        Some("Check that both devices share the same subnet and allow inbound UDP on the receiver port.")
    } else {
        None
    }
}

fn doctor_row(icon: Option<(&str, AnsiRole)>, label: &str, value: &str, theme: &Theme) -> String {
    let marker = match icon {
        Some((glyph, role)) => format!("{} ", theme.paint(glyph, role)),
        None => "  ".to_owned(),
    };
    let styled_label = theme.paint(&format!("{label:<14}"), AnsiRole::Secondary);
    format!("  {marker}{styled_label} {value}")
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
    use std::{net::SocketAddr, path::PathBuf};

    use anyhow::anyhow;

    use crate::{
        discovery::Peer,
        path::SendFile,
        transfer::SMALL_FILE_THRESHOLD,
        ui::{policy::ColorMode, theme::Theme},
    };

    use super::{
        format_doctor_card, format_dry_run_card, format_error_block, format_peers_table,
        DoctorDisplay,
    };

    fn make_peer(name: &str, fp_byte: u8, addr: &str) -> Peer {
        let fingerprint = [fp_byte; 32];
        Peer {
            id: hex::encode(&fingerprint[..6]),
            name: name.to_owned(),
            address: addr
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| unreachable!("valid static address")),
            fingerprint,
        }
    }

    #[test]
    fn doctor_card_should_be_borderless_truthful_and_sanitize_hostile_strings() {
        let ips = vec!["192.168.1.10".to_owned()];
        let checklist = ["Allow inbound UDP 5353"];
        let display = DoctorDisplay {
            version: "0.3.0",
            protocol: "v3 (gitler/3)",
            os: "linux",
            arch: "x86_64",
            hostname: "lab\x1b[31m\u{202E}box",
            udp_recv_buffer: Some(4 * 1024 * 1024),
            udp_send_buffer: Some(2 * 1024 * 1024),
            udp_error: None,
            mdns_ok: true,
            mdns_error: None,
            local_ipv4: &ips,
            firewall_checklist: &checklist,
        };
        let rendered = format_doctor_card(&display, &Theme::new(ColorMode::Plain, true));
        assert!(!rendered.contains('╭'));
        assert!(!rendered.contains('╰'));
        assert!(rendered.contains("Started and stopped"));
        assert!(rendered.contains("LAN peer discovery was not tested."));
        assert!(rendered.contains("Receive 4.0 MiB · Send 2.0 MiB"));
        assert!(rendered.contains("labbox"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.to_ascii_lowercase().contains("lan healthy"));
        assert!(!rendered.to_ascii_lowercase().contains("sysctl"));

        let err_display = DoctorDisplay {
            mdns_ok: false,
            mdns_error: Some("bad\x1b]0;evil\x07daemon"),
            udp_recv_buffer: None,
            udp_send_buffer: None,
            udp_error: Some("perm\x1b[31mdenied"),
            ..display
        };
        let err_rendered = format_doctor_card(&err_display, &Theme::new(ColorMode::Plain, false));
        assert!(err_rendered.contains("baddaemon"));
        assert!(err_rendered.contains("permdenied"));
        assert!(err_rendered.is_ascii());
    }

    #[test]
    fn dry_run_card_should_be_borderless_report_pipeline_and_sanitize_paths() {
        let mut files = vec![
            SendFile {
                source_path: PathBuf::from("big.iso"),
                relative_path: "images/big\x1b[31m\u{202E}.iso".to_owned(),
                size: SMALL_FILE_THRESHOLD,
            },
            SendFile {
                source_path: PathBuf::from("a.txt"),
                relative_path: "notes/a.txt".to_owned(),
                size: 128,
            },
        ];
        for idx in 0..22 {
            files.push(SendFile {
                source_path: PathBuf::from(format!("f{idx}.txt")),
                relative_path: format!("batch/f{idx}.txt"),
                size: 10,
            });
        }
        let rendered = format_dry_run_card(&files, &Theme::new(ColorMode::Plain, true));
        assert!(!rendered.contains('╭'));
        assert!(!rendered.contains('╰'));
        assert!(rendered.contains("Transfer preview"));
        assert!(rendered.contains("24 files"));
        assert!(rendered.contains("1 streamed (>="));
        assert!(rendered.contains("23 batched (<"));
        assert!(rendered.contains("images/big.iso"));
        assert!(rendered.contains("+ 4 more"));
        assert!(rendered.contains("Dry run · No files sent"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));

        let ascii = format_dry_run_card(&files, &Theme::new(ColorMode::Plain, false));
        assert!(ascii.is_ascii());
    }

    #[test]
    fn peers_table_should_use_real_first_id_and_honor_plain_ascii() {
        let plain_ascii = Theme::new(ColorMode::Plain, false);
        let empty = format_peers_table(&[], &plain_ascii);
        assert!(empty.contains("No receivers discovered."));
        assert!(empty.contains("gitler doctor"));
        assert!(empty.is_ascii());

        let peers = vec![
            make_peer("Studio\x1b[31m-Mac", 0xAA, "192.168.1.20:4242"),
            make_peer("日本語ノード", 0xBB, "192.168.1.21:4242"),
        ];
        let populated = format_peers_table(&peers, &plain_ascii);
        assert!(populated.contains("2 receivers discovered"));
        assert!(!populated.to_ascii_lowercase().contains("online"));
        assert!(populated.contains("Studio-Mac"));
        assert!(populated.contains("Receiver"));
        assert!(populated.contains("Callsign"));
        assert!(populated.contains("ID"));
        assert!(populated.contains("Address"));
        assert!(!populated.contains('\x1b'));
        assert!(populated.contains(&format!("gitler send --to {} -- ", "aa".repeat(6))));
        assert!(!populated.contains('<'));
        assert!(!populated.contains('>'));
    }

    #[test]
    fn error_block_should_strip_escape_and_bidi_sequences_and_add_hints() {
        let err = anyhow!("outer context")
            .context("receiver rejected: \x1b]52;c;ZXZpbA==\x07bad\u{202E}reason\x1b[31m!");
        let rendered = format_error_block(&err, &Theme::new(ColorMode::Plain, true));
        assert!(rendered.contains("badreason!"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains("ZXZpbA=="));
        assert!(rendered.contains("Hint:"));

        let no_peers = anyhow!("no receivers found");
        let no_peers_rendered = format_error_block(&no_peers, &Theme::new(ColorMode::Plain, false));
        assert!(no_peers_rendered.contains("--fingerprint"));
        assert!(no_peers_rendered.is_ascii());
    }
}
