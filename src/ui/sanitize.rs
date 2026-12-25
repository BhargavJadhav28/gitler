//! Presentation security boundary for untrusted peer names, paths, and log text.
//!
//! Strips ANSI/VT escape sequences, C0/C1 control characters, Unicode bidi overrides/isolates,
//! and invisible default-ignorable characters. Inspection rendering replaces stripped sequences
//! with explicit markers so two distinct malicious filenames cannot visually collide.

use std::fmt::Write as _;

#[cfg(feature = "tui")]
use unicode_segmentation::UnicodeSegmentation;
#[cfg(feature = "tui")]
use unicode_width::UnicodeWidthStr;

/// Result of sanitizing untrusted text for the approval inspector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedInspection {
    /// Display-safe text with stripped sequences replaced by visible markers.
    pub display: String,
    /// `true` when any escape sequence, bidi control, control char, or invisible char was found.
    pub had_suspicious: bool,
    /// `true` when an ANSI or VT escape sequence was stripped.
    pub stripped_ansi: bool,
    /// `true` when a Unicode bidirectional control character was stripped.
    pub stripped_bidi: bool,
    /// `true` when a C0/C1 control character outside an escape sequence was stripped.
    pub stripped_control: bool,
    /// `true` when an invisible or default-ignorable format character was stripped.
    pub stripped_invisible: bool,
}

/// Strips ANSI/VT escape sequences, C0/C1 controls, bidi controls, and invisible format chars.
pub fn sanitize_plain(input: &str) -> String {
    sanitize_inner(input, false).display
}

/// Sanitizes untrusted text while substituting exact visible markers so spoofed names stay distinct.
///
/// Replaced sequence markers:
/// - ANSI/VT escape sequences: `[ESC]`
/// - Bidi, control, and invisible/default-ignorable characters: `[U+XXXX]`
///
/// Literal `"[U+"` and `"[ESC]"` substrings in the input are escaped with a leading backslash
/// (`"\\[U+"`, `"\\[ESC]"`) so untrusted filenames can never impersonate inspection markers.
pub fn sanitize_for_inspection(input: &str) -> SanitizedInspection {
    sanitize_inner(input, true)
}

/// Returns `true` when `ch` is an escape introducer, control char, bidi control, or invisible char.
pub fn is_suspicious_char(ch: char) -> bool {
    ch == '\x1b' || ch.is_control() || is_bidi_control(ch) || is_invisible_control(ch)
}

/// Returns `true` if `input` contains any suspicious escape, control, bidi, or invisible char.
pub fn has_suspicious_chars(input: &str) -> bool {
    if input.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return false;
    }
    input.chars().any(is_suspicious_char)
}

fn sanitize_inner(input: &str, emit_markers: bool) -> SanitizedInspection {
    let mut display = String::with_capacity(input.len());
    let mut stripped_ansi = false;
    let mut stripped_bidi = false;
    let mut stripped_control = false;
    let mut stripped_invisible = false;

    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            stripped_ansi = true;
            consume_escape_sequence(&mut chars);
            if emit_markers {
                display.push_str("[ESC]");
            }
            continue;
        }

        // 8-bit C1 CSI introducer.
        if ch == '\u{9B}' {
            stripped_ansi = true;
            consume_csi(&mut chars);
            if emit_markers {
                display.push_str("[ESC]");
            }
            continue;
        }

        // 8-bit C1 string-sequence introducers (DCS, SOS, OSC, PM, APC).
        if matches!(ch, '\u{90}' | '\u{98}' | '\u{9D}' | '\u{9E}' | '\u{9F}') {
            stripped_ansi = true;
            consume_string_sequence(&mut chars, ch == '\u{9D}');
            if emit_markers {
                display.push_str("[ESC]");
            }
            continue;
        }

        if is_bidi_control(ch) {
            stripped_bidi = true;
            if emit_markers {
                let _ = write!(&mut display, "[U+{:04X}]", ch as u32);
            }
            continue;
        }

        if is_invisible_control(ch) {
            stripped_invisible = true;
            if emit_markers {
                let _ = write!(&mut display, "[U+{:04X}]", ch as u32);
            }
            continue;
        }

        if ch.is_control() {
            stripped_control = true;
            if emit_markers {
                let _ = write!(&mut display, "[U+{:04X}]", ch as u32);
            }
            continue;
        }

        if emit_markers && ch == '[' && starts_with_literal_marker(&chars) {
            display.push('\\');
        }

        display.push(ch);
    }

    let had_suspicious = stripped_ansi || stripped_bidi || stripped_control || stripped_invisible;
    SanitizedInspection {
        display,
        had_suspicious,
        stripped_ansi,
        stripped_bidi,
        stripped_control,
        stripped_invisible,
    }
}

fn starts_with_literal_marker(chars: &std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let mut look = chars.clone();
    match look.next() {
        Some('U') => look.next() == Some('+'),
        Some('E') => {
            look.next() == Some('S') && look.next() == Some('C') && look.next() == Some(']')
        }
        _ => false,
    }
}

fn consume_escape_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.peek().copied() {
        Some('[') => {
            chars.next();
            consume_csi(chars);
        }
        Some(']') => {
            chars.next();
            consume_string_sequence(chars, true);
        }
        Some('P' | '_' | '^' | 'X') => {
            chars.next();
            consume_string_sequence(chars, false);
        }
        Some(_) => {
            chars.next();
        }
        None => {}
    }
}

fn consume_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&next) = chars.peek() {
        // A nested ESC aborts an unterminated CSI and starts a fresh sequence in the outer loop.
        if next == '\x1b' {
            break;
        }
        chars.next();
        if ('@'..='~').contains(&next) {
            break;
        }
    }
}

fn consume_string_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    while let Some(next) = chars.next() {
        if (allow_bel && next == '\x07') || next == '\u{9C}' {
            break;
        }
        if next == '\x1b' {
            if chars.peek() == Some(&'\\') {
                chars.next();
            }
            // Also terminate cleanly on unexpected ESC inside malformed payloads.
            break;
        }
    }
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn is_invisible_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2065}'
            | '\u{206A}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Truncates `input` to at most `max_cols` terminal display cells without splitting graphemes.
///
/// Uses Unicode extended grapheme clusters and display cell widths. When `ellipsis` itself is
/// wider than `max_cols`, it is truncated to fit within `max_cols`.
#[cfg(feature = "tui")]
pub fn truncate_cells(input: &str, max_cols: usize, ellipsis: &str) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if input.width() <= max_cols {
        return input.to_owned();
    }

    let ellipsis_width = ellipsis.width();
    if ellipsis_width >= max_cols {
        return take_prefix_cells(ellipsis, max_cols);
    }

    let budget = max_cols - ellipsis_width;
    let mut out = take_prefix_cells(input, budget);
    out.push_str(ellipsis);
    out
}

/// Truncates a slash-separated path while preserving its filename and extension when space allows.
///
/// For paths with multiple directory components (e.g. `photos/2026/vacation/invoice.pdf`), this
/// prefers `photos/…/invoice.pdf`, then `…/invoice.pdf`, then `invoi….pdf`, falling back to
/// [`truncate_cells`] for ultra-narrow widths. Always returns a string of width `<= max_cols`.
#[cfg(feature = "tui")]
pub fn truncate_path_preserve_ext(path: &str, max_cols: usize, ellipsis: &str) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if path.width() <= max_cols {
        return path.to_owned();
    }

    let Some(sep_idx) = path.rfind('/') else {
        return truncate_filename_or_cells(path, max_cols, ellipsis);
    };

    let dir_prefix = &path[..sep_idx];
    let filename = &path[sep_idx + 1..];
    if filename.is_empty() {
        return truncate_cells(path, max_cols, ellipsis);
    }

    let ellipsis_width = ellipsis.width();
    let filename_width = filename.width();

    // Prefer "<first_dir>/<ellipsis>/<filename>" when the full leading segment fits.
    let full_tail_width = 1usize
        .saturating_add(ellipsis_width)
        .saturating_add(1)
        .saturating_add(filename_width);
    if full_tail_width <= max_cols {
        if let Some(first_sep) = dir_prefix.find('/') {
            let first_dir = &dir_prefix[..first_sep];
            if !first_dir.is_empty() && first_dir.width() <= max_cols - full_tail_width {
                return format!("{first_dir}/{ellipsis}/{filename}");
            }
        }
    }

    // Next prefer "<ellipsis>/<filename>".
    let short_tail_width = ellipsis_width
        .saturating_add(1)
        .saturating_add(filename_width);
    if short_tail_width <= max_cols {
        return format!("{ellipsis}/{filename}");
    }

    // Otherwise preserve the filename extension when possible.
    truncate_filename_or_cells(filename, max_cols, ellipsis)
}

#[cfg(feature = "tui")]
fn truncate_filename_or_cells(name: &str, max_cols: usize, ellipsis: &str) -> String {
    if name.width() <= max_cols {
        return name.to_owned();
    }
    if let Some(dot) = name.rfind('.') {
        if dot > 0 && dot < name.len() - 1 {
            let stem = &name[..dot];
            let ext = &name[dot..];
            let min_width = ellipsis.width().saturating_add(ext.width());
            if min_width <= max_cols {
                let stem_budget = max_cols - min_width;
                let mut out = take_prefix_cells(stem, stem_budget);
                out.push_str(ellipsis);
                out.push_str(ext);
                return out;
            }
        }
    }
    truncate_cells(name, max_cols, ellipsis)
}

#[cfg(feature = "tui")]
fn take_prefix_cells(input: &str, max_cols: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for grapheme in input.graphemes(true) {
        let width = grapheme.width();
        if used.saturating_add(width) > max_cols {
            break;
        }
        out.push_str(grapheme);
        used += width;
    }
    out
}

/// Wraps `input` into lines fitting within `max_cols` terminal display cells without splitting
/// extended grapheme clusters.
#[cfg(feature = "tui")]
pub(crate) fn wrap_display_cells(input: &str, max_cols: usize) -> Vec<String> {
    if max_cols == 0 {
        return Vec::new();
    }
    if input.is_empty() {
        return vec![String::new()];
    }

    let mut lines = Vec::new();
    let mut current = String::new();
    let mut used = 0usize;

    for grapheme in input.graphemes(true) {
        let width = grapheme.width();
        if used > 0 && used.saturating_add(width) > max_cols {
            lines.push(std::mem::take(&mut current));
            used = 0;
        }
        current.push_str(grapheme);
        used = used.saturating_add(width);
        // Keep a single grapheme wider than `max_cols` alone on its line so nothing drops.
        if used >= max_cols {
            lines.push(std::mem::take(&mut current));
            used = 0;
        }
    }

    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "tui")]
    use unicode_segmentation::UnicodeSegmentation;
    #[cfg(feature = "tui")]
    use unicode_width::UnicodeWidthStr;

    use super::{
        has_suspicious_chars, is_suspicious_char, sanitize_for_inspection, sanitize_plain,
    };
    #[cfg(feature = "tui")]
    use super::{truncate_cells, truncate_path_preserve_ext, wrap_display_cells};

    #[test]
    fn sanitize_plain_should_strip_csi_osc_dcs_apc_and_nested_escapes() {
        let input = concat!(
            "a",
            "\x1b[31;1m",
            "b",
            "\x1b]52;c;ZXZpbA==\x07",
            "c",
            "\x1b]0;title\x1b\\",
            "d",
            "\x1bP1$r0m\x1b\\",
            "e",
            "\x1b_Gpayload\x1b\\",
            "f",
            "\x1b^pm\x1b\\",
            "g",
            "\x1bXsos\x1b\\",
            "h",
            "\x1b[31\x1b[32mi",
            "\x1bc",
            "j",
            "\u{9B}31mk",
            "\u{9D}0;t\x07l",
            "\x1b"
        );
        assert_eq!(sanitize_plain(input), "abcdefghijkl");
    }

    #[test]
    fn sanitize_plain_should_strip_controls_bidi_and_invisibles() {
        let input = concat!(
            "ok",
            "\x00\x07\x08\t\n\r\x7f\u{0085}",
            "\u{061C}\u{200E}\u{200F}\u{202A}\u{202E}\u{2066}\u{2069}",
            "\u{00AD}\u{034F}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180E}",
            "\u{200B}\u{200C}\u{200D}\u{FEFF}\u{2060}\u{2064}\u{3164}\u{FE0F}",
            "\u{E0001}\u{E0041}\u{E007F}\u{E0100}\u{E01EF}",
            ".pdf"
        );
        assert_eq!(sanitize_plain(input), "ok.pdf");
    }

    #[test]
    fn sanitize_for_inspection_should_distinguish_spoofed_names() {
        let plain = sanitize_for_inspection("report.pdf");
        let rlo = sanitize_for_inspection("report\u{202E}fdp.exe");
        let lro = sanitize_for_inspection("report\u{202D}fdp.exe");
        let literal_u = sanitize_for_inspection("report[U+202E]fdp.exe");
        let zwsp = sanitize_for_inspection("report\u{200B}.pdf");
        let shy = sanitize_for_inspection("report\u{00AD}.pdf");
        let esc = sanitize_for_inspection("report\x1b[31m.pdf");
        let literal_esc = sanitize_for_inspection("report[ESC].pdf");
        let ctrl = sanitize_for_inspection("report\r.pdf");

        assert!(!plain.had_suspicious);
        assert_eq!(plain.display, "report.pdf");

        assert!(rlo.had_suspicious && rlo.stripped_bidi);
        assert_eq!(rlo.display, "report[U+202E]fdp.exe");
        assert!(lro.had_suspicious && lro.stripped_bidi);
        assert_eq!(lro.display, "report[U+202D]fdp.exe");
        assert!(!literal_u.had_suspicious);
        assert_eq!(literal_u.display, "report\\[U+202E]fdp.exe");
        assert_ne!(rlo.display, lro.display);
        assert_ne!(rlo.display, literal_u.display);

        assert!(zwsp.had_suspicious && zwsp.stripped_invisible);
        assert_eq!(zwsp.display, "report[U+200B].pdf");
        assert!(shy.had_suspicious && shy.stripped_invisible);
        assert_eq!(shy.display, "report[U+00AD].pdf");
        assert_ne!(zwsp.display, shy.display);

        assert!(esc.had_suspicious && esc.stripped_ansi);
        assert_eq!(esc.display, "report[ESC].pdf");
        assert!(!literal_esc.had_suspicious);
        assert_eq!(literal_esc.display, "report\\[ESC].pdf");
        assert_ne!(esc.display, literal_esc.display);

        assert!(ctrl.had_suspicious && ctrl.stripped_control);
        assert_eq!(ctrl.display, "report[U+000D].pdf");
    }

    #[test]
    fn is_suspicious_char_should_cover_extended_invisibles() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{0600}',
            '\u{0605}',
            '\u{06DD}',
            '\u{070F}',
            '\u{0890}',
            '\u{0891}',
            '\u{08E2}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180B}',
            '\u{180E}',
            '\u{2065}',
            '\u{206A}',
            '\u{206F}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{E0100}',
            '\u{E01EF}',
            '\u{202E}',
            '\x1b',
        ] {
            assert!(is_suspicious_char(ch), "expected suspicious for {ch:?}");
        }
        assert!(!is_suspicious_char('['));
        assert!(!is_suspicious_char('a'));

        let sym = sanitize_for_inspection("x\u{206A}.txt");
        assert!(sym.had_suspicious && sym.stripped_invisible);
        assert_eq!(sym.display, "x[U+206A].txt");
        assert_eq!(sanitize_plain("x\u{206A}.txt"), "x.txt");

        assert!(!has_suspicious_chars("report-2026_final.pdf"));
        assert!(has_suspicious_chars("x\u{206A}.txt"));
        assert!(has_suspicious_chars("a\u{206F}b"));
        assert!(has_suspicious_chars("a\u{FFF9}b"));
        assert!(has_suspicious_chars("a\u{1BCA0}b"));
        assert!(has_suspicious_chars("a\x1b[31mb"));
        assert!(has_suspicious_chars("a\u{202E}b"));
        assert!(!has_suspicious_chars("café.txt"));
    }

    #[cfg(feature = "tui")]
    #[test]
    fn wrap_display_cells_should_wrap_without_splitting_graphemes() {
        assert!(wrap_display_cells("abc", 0).is_empty());
        assert_eq!(wrap_display_cells("", 4), vec![""]);
        assert_eq!(
            wrap_display_cells("abcdefghij", 4),
            vec!["abcd", "efgh", "ij"]
        );
        assert_eq!(wrap_display_cells("日本語a", 5), vec!["日本", "語a"]);
        assert_eq!(wrap_display_cells("日a", 1), vec!["日", "a"]);
    }

    #[cfg(feature = "tui")]
    #[test]
    fn truncate_cells_should_respect_wide_cjk_and_compound_emoji_graphemes() {
        let cjk = "日本語テスト";
        for max_cols in 0..=14 {
            let out = truncate_cells(cjk, max_cols, "…");
            assert!(out.width() <= max_cols, "max_cols={max_cols}, out={out:?}");
        }
        assert_eq!(truncate_cells(cjk, 5, "…"), "日本…");
        assert_eq!(truncate_cells(cjk, 6, "…"), "日本…");
        assert_eq!(truncate_cells(cjk, 7, "…"), "日本語…");

        let family = "👨‍👩‍👧‍👦ok";
        assert_eq!(family.graphemes(true).count(), 3);
        for max_cols in 0..=6 {
            let out = truncate_cells(family, max_cols, "…");
            assert!(out.width() <= max_cols, "max_cols={max_cols}, out={out:?}");
            // Must never split the ZWJ family emoji sequence.
            assert!(!out.contains('👩') || out.contains("👨‍👩‍👧‍👦"));
        }
    }

    #[cfg(feature = "tui")]
    #[test]
    fn truncate_path_preserve_ext_should_never_exceed_budget_for_narrow_widths() {
        let path = "photos/2026/vacation/invoice.pdf";
        assert_eq!(
            truncate_path_preserve_ext(path, 20, "…"),
            "photos/…/invoice.pdf"
        );
        assert_eq!(truncate_path_preserve_ext(path, 16, "…"), "…/invoice.pdf");
        assert_eq!(truncate_path_preserve_ext(path, 10, "…"), "invoi….pdf");
        assert_eq!(truncate_path_preserve_ext(path, 5, "…"), "….pdf");
        assert_eq!(truncate_path_preserve_ext(path, 0, "…"), "");

        for max_cols in 0..=40 {
            let unicode_out = truncate_path_preserve_ext(path, max_cols, "…");
            assert!(
                unicode_out.width() <= max_cols,
                "unicode max_cols={max_cols}, out={unicode_out:?}"
            );
            let ascii_out = truncate_path_preserve_ext(path, max_cols, "...");
            assert!(
                ascii_out.width() <= max_cols,
                "ascii max_cols={max_cols}, out={ascii_out:?}"
            );
        }
    }
}
