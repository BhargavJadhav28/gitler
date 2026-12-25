//! Live streaming peer selection radar for interactive `gitler send`.
//!
//! Focus is keyed strictly by full 32-byte certificate fingerprint (never row index) so late
//! arrivals sorting above the highlighted receiver never shift selection, and disappearing peers
//! clear focus instead of silently arming `Enter` on another receiver.

use std::{
    collections::HashSet,
    io,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Clear, Padding, Paragraph, Wrap},
    Frame, Terminal,
};
use tokio::time::MissedTickBehavior;
use unicode_width::UnicodeWidthStr;

use crate::{
    discovery::{self, DiscoveryEvent, Peer},
    transfer::TransferError,
};

use super::{
    identity::{callsign, fingerprint_rows, short_id, sigil_rows, TrustCopy},
    policy::RuntimePolicy,
    sanitize::{sanitize_plain, truncate_cells, truncate_path_preserve_ext},
    telemetry::format_bytes,
    terminal::TerminalGuard,
    theme::Theme,
};

const MAX_FILTER_CHARS: usize = 128;
const DISAPPEARED_NOTICE: &str = "Focused receiver disappeared - select another";
const BROWSER_STOPPED_NOTICE: &str = "Discovery stream ended - press r to rescan";
const RESIZE_FINGERPRINT_HINT: &str = "Resize terminal to view full 64-hex fingerprint.";

/// Compact description of the files being sent, shown in the radar header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransferSummary {
    /// Total number of files in the outgoing selection.
    pub file_count: usize,
    /// Combined size of all selected files in bytes.
    pub total_bytes: u64,
    /// Filename displayed when sending a single file.
    pub single_file_name: Option<String>,
}

impl TransferSummary {
    fn format_label(&self, max_cols: usize, theme: &Theme) -> String {
        if max_cols == 0 || (self.file_count == 0 && self.total_bytes == 0) {
            return String::new();
        }
        let glyphs = theme.glyphs();
        let size = format_bytes(self.total_bytes);
        let sep = glyphs.sep;

        if self.file_count == 1 {
            if let Some(name) = &self.single_file_name {
                let suffix = format!(" {sep} {size}");
                let name_budget = max_cols.saturating_sub(suffix.width());
                if name_budget >= 4 {
                    let safe_name = sanitize_plain(name);
                    let fitted_name =
                        truncate_path_preserve_ext(&safe_name, name_budget, glyphs.ellipsis);
                    return format!("{fitted_name}{suffix}");
                }
            }
            let text = format!("1 file {sep} {size}");
            return truncate_cells(&text, max_cols, glyphs.ellipsis);
        }

        let text = format!("{} files {sep} {size}", self.file_count);
        truncate_cells(&text, max_cols, glyphs.ellipsis)
    }
}

/// Cached receiver entry avoiding repeated formatting and sanitization per frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadarPeer {
    /// Latest resolved metadata for this receiver.
    pub peer: Peer,
    /// Sanitized display name.
    pub safe_name: String,
    /// Lowercase sanitized display name used for sorting and filtering.
    pub name_lower: String,
    /// Deterministic 16-bit human recognition callsign.
    pub callsign: String,
    /// 12-character lowercase hexadecimal short ID.
    pub short_id: String,
    /// Pre-formatted socket address string.
    pub addr_str: String,
}

impl RadarPeer {
    fn from_peer(peer: Peer) -> Self {
        let safe_name = sanitize_plain(&peer.name);
        let name_lower = safe_name.to_lowercase();
        let tag = callsign(&peer.fingerprint);
        let id = short_id(&peer.fingerprint);
        let addr_str = peer.address.to_string();
        Self {
            peer,
            safe_name,
            name_lower,
            callsign: tag,
            short_id: id,
            addr_str,
        }
    }

    fn matches_filter(&self, query_lower: &str) -> bool {
        self.name_lower.contains(query_lower)
            || self.callsign.contains(query_lower)
            || self.short_id.contains(query_lower)
            || self.addr_str.to_lowercase().contains(query_lower)
    }
}

/// User action produced by handling a key event in [`PeerRadarState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadarAction {
    /// Keep running the radar view.
    Continue,
    /// User confirmed sending to the selected receiver.
    Select(Peer),
    /// User cancelled peer selection.
    Cancel,
    /// User requested restarting the mDNS discovery scan.
    Rescan,
}

/// Column visibility and display-cell budgets ensuring IP addresses are never clipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ReceiverColumns {
    pub name_w: usize,
    pub callsign_w: Option<usize>,
    pub id_w: Option<usize>,
    pub addr_w: Option<usize>,
    pub age_w: Option<usize>,
}

/// Computes explicit column widths for a borderless receiver table.
///
/// Drops optional columns (`Callsign`, then `ID`, then `Age`) before ever clipping `Address`.
pub(super) fn compute_receiver_columns(
    max_cols: usize,
    max_name_w: usize,
    max_callsign_w: usize,
    max_id_w: usize,
    max_addr_w: usize,
    max_age_w: Option<usize>,
) -> ReceiverColumns {
    const POINTER_W: usize = 2;
    const GAP: usize = 2;

    let addr_w = max_addr_w.max("Address".len());
    let call_w = max_callsign_w.max("Callsign".len());
    let id_w = max_id_w.max("ID".len());
    let age_w = max_age_w.map(|w| w.max("Age".len()));
    let content_budget = max_cols.saturating_sub(POINTER_W);

    let name_fit = |fixed: usize, min_name: usize| -> Option<usize> {
        let avail = content_budget.checked_sub(fixed)?;
        (avail >= min_name).then(|| max_name_w.clamp(min_name, avail))
    };

    // 1. All columns visible.
    let all_fixed = call_w + GAP + id_w + GAP + addr_w + age_w.map_or(0, |w| GAP + w) + GAP;
    if let Some(name_w) = name_fit(all_fixed, "Receiver".len().max(10)) {
        return ReceiverColumns {
            name_w,
            callsign_w: Some(call_w),
            id_w: Some(id_w),
            addr_w: Some(addr_w),
            age_w,
        };
    }

    // 2. Drop Callsign.
    let no_call_fixed = id_w + GAP + addr_w + age_w.map_or(0, |w| GAP + w) + GAP;
    if let Some(name_w) = name_fit(no_call_fixed, "Receiver".len()) {
        return ReceiverColumns {
            name_w,
            callsign_w: None,
            id_w: Some(id_w),
            addr_w: Some(addr_w),
            age_w,
        };
    }

    // 3. Drop ID.
    let no_id_fixed = addr_w + age_w.map_or(0, |w| GAP + w) + GAP;
    if let Some(name_w) = name_fit(no_id_fixed, 6) {
        return ReceiverColumns {
            name_w,
            callsign_w: None,
            id_w: None,
            addr_w: Some(addr_w),
            age_w,
        };
    }

    // 4. Drop Age (when present), still preserving full Address.
    if age_w.is_some() {
        let addr_only_fixed = addr_w + GAP;
        if let Some(name_w) = name_fit(addr_only_fixed, 6) {
            return ReceiverColumns {
                name_w,
                callsign_w: None,
                id_w: None,
                addr_w: Some(addr_w),
                age_w: None,
            };
        }
    }

    // 5. Ultra-narrow fallback: Receiver name only.
    ReceiverColumns {
        name_w: content_budget,
        callsign_w: None,
        id_w: None,
        addr_w: None,
        age_w: None,
    }
}

/// Pure, testable state machine backing the interactive `gitler send` peer radar.
#[derive(Debug, Clone)]
pub struct PeerRadarState {
    peers: Vec<RadarPeer>,
    seen_fingerprints: HashSet<[u8; 32]>,
    focused_fingerprint: Option<[u8; 32]>,
    focus_lost_to_departure: bool,
    filter: String,
    filter_focused: bool,
    user_interacted: bool,
    auto_select_armed: bool,
    scan_started: Instant,
    scan_timeout: Duration,
    scan_finished: bool,
    summary: TransferSummary,
    browser_notice: Option<String>,
    status_notice: Option<String>,
    fingerprint_modal: bool,
    last_viewport: Option<(u16, u16)>,
}

impl PeerRadarState {
    /// Creates a new peer radar state anchored at `scan_started` with `scan_timeout` and `summary`.
    pub fn new(scan_started: Instant, scan_timeout: Duration, summary: TransferSummary) -> Self {
        Self {
            peers: Vec::new(),
            seen_fingerprints: HashSet::new(),
            focused_fingerprint: None,
            focus_lost_to_departure: false,
            filter: String::new(),
            filter_focused: false,
            user_interacted: false,
            auto_select_armed: true,
            scan_started,
            scan_timeout,
            scan_finished: false,
            summary,
            browser_notice: None,
            status_notice: None,
            fingerprint_modal: false,
            last_viewport: None,
        }
    }

    /// Records the latest terminal viewport dimensions so auto-select never fires when the
    /// countdown row cannot be displayed.
    pub fn set_viewport_size(&mut self, width: u16, height: u16) {
        self.last_viewport = Some((width, height));
    }

    /// Returns all currently active cached receiver entries sorted stably by name and short ID.
    pub fn peers(&self) -> &[RadarPeer] {
        &self.peers
    }

    /// Returns the outgoing transfer summary shown in the radar header.
    pub const fn summary(&self) -> &TransferSummary {
        &self.summary
    }

    /// Returns the current filter query string.
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// Returns `true` when keyboard input is directed into the filter box.
    pub const fn is_filter_focused(&self) -> bool {
        self.filter_focused
    }

    /// Returns `true` once the user has interacted via keyboard or paste.
    #[cfg(test)]
    pub const fn user_interacted(&self) -> bool {
        self.user_interacted
    }

    /// Returns `true` while automatic single-peer selection remains armed before the deadline.
    #[cfg(test)]
    pub const fn is_auto_select_armed(&self) -> bool {
        self.auto_select_armed
    }

    /// Returns `true` when the initial scan timeout has elapsed or discovery stopped.
    pub const fn is_scan_finished(&self) -> bool {
        self.scan_finished
    }

    /// Returns the persistent browser disconnect or discovery error notice, if any.
    pub fn browser_notice(&self) -> Option<&str> {
        self.browser_notice.as_deref()
    }

    /// Returns the active status notice, preferring any persistent discovery error notice.
    pub fn status_notice(&self) -> Option<&str> {
        self.browser_notice
            .as_deref()
            .or(self.status_notice.as_deref())
    }

    /// Returns `true` when the full 64-hex fingerprint modal is open.
    pub const fn is_fingerprint_modal_open(&self) -> bool {
        self.fingerprint_modal
    }

    /// Returns the timestamp when the current scan started.
    pub const fn scan_started(&self) -> Instant {
        self.scan_started
    }

    /// Returns the configured scan timeout.
    pub const fn scan_timeout(&self) -> Duration {
        self.scan_timeout
    }

    /// Marks the active discovery scan window as finished and permanently disarms auto-selection.
    pub fn mark_scan_finished(&mut self) {
        self.scan_finished = true;
        self.auto_select_armed = false;
    }

    /// Records a persistent notice when the mDNS browser stream closes unexpectedly.
    pub fn mark_browser_disconnected(&mut self) {
        self.scan_finished = true;
        self.auto_select_armed = false;
        self.browser_notice = Some(BROWSER_STOPPED_NOTICE.to_owned());
    }

    /// Clears current peers and resets the scan timer while keeping auto-select permanently disabled.
    pub fn reset_for_rescan(&mut self, now: Instant) {
        self.peers.clear();
        self.focused_fingerprint = None;
        self.focus_lost_to_departure = false;
        self.fingerprint_modal = false;
        self.scan_started = now;
        self.scan_finished = false;
        self.user_interacted = true;
        self.auto_select_armed = false;
        self.browser_notice = None;
        self.status_notice = Some("Rescanning local network".to_owned());
    }

    /// Applies a streaming [`DiscoveryEvent`] while keeping focus pinned by full fingerprint.
    pub fn apply_discovery(&mut self, event: DiscoveryEvent) {
        match event {
            DiscoveryEvent::PeerUp(peer) => {
                let fp = peer.fingerprint;
                self.seen_fingerprints.insert(fp);
                if self.seen_fingerprints.len() >= 2 {
                    self.auto_select_armed = false;
                }
                self.upsert_peer(peer);
                if self.focused_fingerprint.is_none() && !self.focus_lost_to_departure {
                    self.focused_fingerprint = Some(fp);
                }
            }
            DiscoveryEvent::PeerUpdated(peer) => {
                self.seen_fingerprints.insert(peer.fingerprint);
                if self.seen_fingerprints.len() >= 2 {
                    self.auto_select_armed = false;
                }
                self.upsert_peer(peer);
            }
            DiscoveryEvent::PeerDown { fingerprint, .. } => {
                self.peers
                    .retain(|entry| entry.peer.fingerprint != fingerprint);
                if self.focused_fingerprint == Some(fingerprint) {
                    self.focused_fingerprint = None;
                    self.focus_lost_to_departure = true;
                    self.auto_select_armed = false;
                    self.fingerprint_modal = false;
                    self.status_notice = Some(DISAPPEARED_NOTICE.to_owned());
                }
            }
            DiscoveryEvent::Error(message) => {
                self.auto_select_armed = false;
                self.browser_notice =
                    Some(format!("Discovery notice: {}", sanitize_plain(&message)));
            }
        }
    }

    /// Returns visible cached entries matching the current filter.
    pub fn filtered_peers(&self) -> Vec<&RadarPeer> {
        if self.filter.is_empty() {
            return self.peers.iter().collect();
        }
        let query = self.filter.to_lowercase();
        self.peers
            .iter()
            .filter(|entry| entry.matches_filter(&query))
            .collect()
    }

    /// Returns the focused cached entry only if it is still visible in [`Self::filtered_peers`].
    pub fn focused_entry(&self) -> Option<&RadarPeer> {
        let target = self.focused_fingerprint?;
        self.filtered_peers()
            .into_iter()
            .find(|entry| entry.peer.fingerprint == target)
    }

    /// Returns the focused peer only if it is still present in [`Self::filtered_peers`].
    pub fn focused_peer(&self) -> Option<&Peer> {
        self.focused_entry().map(|entry| &entry.peer)
    }

    /// Evaluates the scan deadline once, permanently disarming auto-selection.
    ///
    /// Returns `Some(peer)` only on the single deadline crossing when auto-selection remained
    /// armed, the user never interacted, no discovery error or departure occurred, the filter is
    /// empty, exactly one distinct fingerprint was ever observed, and exactly one peer is active.
    /// Late peers arriving after the deadline never trigger auto-selection.
    pub fn evaluate_deadline(&mut self, now: Instant) -> Option<Peer> {
        if now.saturating_duration_since(self.scan_started) < self.scan_timeout {
            return None;
        }
        let was_armed = self.auto_select_armed && !self.scan_finished;
        self.scan_finished = true;
        self.auto_select_armed = false;
        // Never auto-select unseen when the viewport is too short to render the countdown row.
        if self.last_viewport.is_some_and(|(_, h)| h < 6) {
            return None;
        }
        if was_armed
            && !self.user_interacted
            && self.filter.is_empty()
            && self.seen_fingerprints.len() == 1
            && self.peers.len() == 1
        {
            return self.peers.first().map(|entry| entry.peer.clone());
        }
        None
    }

    /// Handles bracketed paste text without ever executing commands.
    ///
    /// Marks the session as user-interacted, disarms auto-selection, and appends sanitized text
    /// only when filter input is focused.
    pub fn handle_paste(&mut self, text: &str) {
        self.user_interacted = true;
        self.auto_select_armed = false;
        if !self.filter_focused || self.fingerprint_modal {
            return;
        }
        let clean = sanitize_plain(text);
        let remaining = MAX_FILTER_CHARS.saturating_sub(self.filter.chars().count());
        for ch in clean.chars().take(remaining) {
            self.filter.push(ch);
        }
    }

    /// Processes a keyboard event, ignoring releases and unsafe command repeats.
    pub fn handle_key(&mut self, key: KeyEvent) -> RadarAction {
        if key.kind == KeyEventKind::Release {
            return RadarAction::Continue;
        }
        let is_repeat = key.kind == KeyEventKind::Repeat;

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            if is_repeat {
                return RadarAction::Continue;
            }
            self.user_interacted = true;
            self.auto_select_armed = false;
            return RadarAction::Cancel;
        }

        // Ignore key repeat on non-navigation commands so held keys cannot accidentally trigger
        // sends, cancellations, rescans, or modal toggles.
        let is_nav_key = matches!(
            key.code,
            KeyCode::Up | KeyCode::Down | KeyCode::Backspace | KeyCode::Char('j' | 'k')
        );
        if is_repeat && !is_nav_key && !self.filter_focused {
            return RadarAction::Continue;
        }

        self.user_interacted = true;
        self.auto_select_armed = false;

        if self.fingerprint_modal {
            if !is_repeat
                && matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('f' | 'q')
                )
            {
                self.fingerprint_modal = false;
            }
            return RadarAction::Continue;
        }

        if self.filter_focused {
            return self.handle_filter_key(key, is_repeat);
        }

        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return RadarAction::Continue;
        }

        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_focus(-1);
                RadarAction::Continue
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_focus(1);
                RadarAction::Continue
            }
            KeyCode::Enter => match self.focused_peer().cloned() {
                Some(peer) => RadarAction::Select(peer),
                None => RadarAction::Continue,
            },
            KeyCode::Esc => {
                if !self.filter.is_empty() {
                    self.filter.clear();
                    RadarAction::Continue
                } else {
                    RadarAction::Cancel
                }
            }
            KeyCode::Char('q') => RadarAction::Cancel,
            KeyCode::Char('/') => {
                self.filter_focused = true;
                RadarAction::Continue
            }
            KeyCode::Char('f') => {
                if self.focused_peer().is_some() {
                    self.fingerprint_modal = true;
                }
                RadarAction::Continue
            }
            KeyCode::Char('r') => {
                self.reset_for_rescan(Instant::now());
                RadarAction::Rescan
            }
            _ => RadarAction::Continue,
        }
    }

    fn handle_filter_key(&mut self, key: KeyEvent, is_repeat: bool) -> RadarAction {
        match key.code {
            KeyCode::Esc => {
                if !is_repeat {
                    self.filter.clear();
                    self.filter_focused = false;
                }
            }
            KeyCode::Enter => {
                if !is_repeat {
                    self.filter_focused = false;
                }
            }
            KeyCode::Backspace => {
                self.filter.pop();
            }
            KeyCode::Up => self.move_focus(-1),
            KeyCode::Down => self.move_focus(1),
            KeyCode::Char(ch)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT)
                    && !ch.is_control()
                    && self.filter.chars().count() < MAX_FILTER_CHARS =>
            {
                self.filter.push(ch);
            }
            _ => {}
        }
        RadarAction::Continue
    }

    fn upsert_peer(&mut self, peer: Peer) {
        let entry = RadarPeer::from_peer(peer);
        if let Some(existing) = self
            .peers
            .iter_mut()
            .find(|item| item.peer.fingerprint == entry.peer.fingerprint)
        {
            *existing = entry;
        } else {
            self.peers.push(entry);
        }
        self.peers.sort_by(|a, b| {
            a.name_lower
                .cmp(&b.name_lower)
                .then_with(|| a.short_id.cmp(&b.short_id))
        });
    }

    fn move_focus(&mut self, delta: isize) {
        let visible = self.filtered_peers();
        if visible.is_empty() {
            return;
        }
        let current = self
            .focused_fingerprint
            .and_then(|target| visible.iter().position(|e| e.peer.fingerprint == target));
        let next_idx = match current {
            Some(idx) => {
                let max_idx = (visible.len() - 1) as isize;
                (idx as isize + delta).clamp(0, max_idx) as usize
            }
            None if delta < 0 => visible.len() - 1,
            None => 0,
        };
        self.focused_fingerprint = Some(visible[next_idx].peer.fingerprint);
        self.focus_lost_to_departure = false;
        if self.status_notice.as_deref() == Some(DISAPPEARED_NOTICE) {
            self.status_notice = None;
        }
    }

    fn auto_select_countdown(&self, now: Instant) -> Option<Duration> {
        if self.scan_finished
            || !self.auto_select_armed
            || self.user_interacted
            || !self.filter.is_empty()
            || self.seen_fingerprints.len() != 1
            || self.peers.len() != 1
            || self.last_viewport.is_some_and(|(_, h)| h < 6)
        {
            return None;
        }
        let elapsed = now.saturating_duration_since(self.scan_started);
        Some(self.scan_timeout.saturating_sub(elapsed))
    }
}

/// Renders the responsive borderless-with-hairlines peer radar onto a Ratatui [`Frame`].
///
/// Safe at narrow and tiny viewport sizes (including `30×10` and `20×8`) without panicking.
pub fn render_peer_radar(
    frame: &mut Frame<'_>,
    state: &PeerRadarState,
    theme: &Theme,
    now: Instant,
) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let pad_x: u16 = if area.width >= 72 {
        2
    } else if area.width >= 44 {
        1
    } else {
        0
    };
    let content = Rect::new(
        area.x.saturating_add(pad_x),
        area.y,
        area.width.saturating_sub(pad_x.saturating_mul(2)),
        area.height,
    );
    if content.width == 0 || content.height == 0 {
        return;
    }

    let header_h = if content.height >= 4 { 2 } else { 1 };
    let status_h = if content.height >= 6 { 1 } else { 0 };
    let notice_h = if state.browser_notice().is_some() && content.height >= 7 {
        1
    } else {
        0
    };
    let filter_h =
        if (state.is_filter_focused() || !state.filter().is_empty()) && content.height >= 8 {
            1
        } else {
            0
        };
    let preview_h = if content.height >= 14 { 4 } else { 0 };
    let keys_h = if content.height >= 5 { 1 } else { 0 };

    let [header_area, status_area, notice_area, filter_area, list_area, preview_area, keys_area] =
        Layout::vertical([
            Constraint::Length(header_h),
            Constraint::Length(status_h),
            Constraint::Length(notice_h),
            Constraint::Length(filter_h),
            Constraint::Min(1),
            Constraint::Length(preview_h),
            Constraint::Length(keys_h),
        ])
        .areas(content);

    render_header(frame, header_area, state, theme);
    if status_h > 0 {
        render_scan_status(frame, status_area, state, theme, now);
    }
    if notice_h > 0 {
        render_browser_notice(frame, notice_area, state, theme);
    }
    if filter_h > 0 {
        render_filter_bar(frame, filter_area, state, theme);
    }
    render_peer_list(frame, list_area, state, theme);
    if preview_h > 0 {
        render_preview(frame, preview_area, state, theme);
    }
    if keys_h > 0 {
        render_keybinds(frame, keys_area, state, theme);
    }
    if state.is_fingerprint_modal_open() {
        if let Some(entry) = state.focused_entry() {
            render_fingerprint_modal(
                frame,
                area,
                &entry.safe_name,
                &entry.callsign,
                &entry.peer.fingerprint,
                theme,
                theme.send(),
            );
        }
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &PeerRadarState, theme: &Theme) {
    let glyphs = theme.glyphs();
    let max_cols = usize::from(area.width);
    let left_brand = format!("{} gitler", glyphs.up);
    let left_sub = "  send";
    let left_plain_w = left_brand.width() + left_sub.width();

    let mut lines = Vec::with_capacity(usize::from(area.height));
    let right_budget = max_cols.saturating_sub(left_plain_w + 2);
    let summary_label = if right_budget >= 8 {
        state.summary().format_label(right_budget, theme)
    } else {
        String::new()
    };

    if summary_label.is_empty() {
        let mut spans = vec![Span::styled(
            truncate_cells(&left_brand, max_cols, glyphs.ellipsis),
            theme.send_bold(),
        )];
        let rem = max_cols.saturating_sub(left_brand.width());
        if rem >= left_sub.width() {
            spans.push(theme.secondary_span(left_sub));
        }
        lines.push(Line::from(spans));
    } else {
        let gap = max_cols.saturating_sub(left_plain_w + summary_label.width());
        lines.push(Line::from(vec![
            Span::styled(left_brand, theme.send_bold()),
            theme.secondary_span(left_sub),
            Span::styled(" ".repeat(gap), theme.base()),
            theme.secondary_span(summary_label),
        ]));
    }

    if area.height >= 2 {
        lines.push(theme.hairline_rule(max_cols));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), area);
}

fn render_scan_status(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &PeerRadarState,
    theme: &Theme,
    now: Instant,
) {
    let glyphs = theme.glyphs();
    let max_cols = usize::from(area.width);
    let count = state.peers().len();

    let (dot, dot_style, label) = if state.is_scan_finished() {
        (glyphs.idle, theme.secondary(), " Scan complete")
    } else {
        (glyphs.active, theme.send(), " Scanning local network")
    };

    let right = if let Some(rem) = state.auto_select_countdown(now) {
        let secs = rem.as_secs_f64();
        format!(
            "{count} discovered {} auto-select in {secs:.1}s",
            glyphs.sep
        )
    } else {
        format!("{count} discovered")
    };

    let left_w = dot.width() + label.width();
    let line = if left_w + 2 + right.width() <= max_cols {
        let gap = max_cols.saturating_sub(left_w + right.width());
        Line::from(vec![
            Span::styled(dot, dot_style),
            theme.secondary_span(label),
            Span::styled(" ".repeat(gap), theme.base()),
            theme.secondary_span(right),
        ])
    } else {
        let compact = if let Some(rem) = state.auto_select_countdown(now) {
            let secs = rem.as_secs_f64();
            format!("{dot} Auto {secs:.1}s ({count})")
        } else if state.is_scan_finished() {
            format!("{dot} {count} discovered")
        } else {
            format!("{dot} Scanning {} {count}", glyphs.sep)
        };
        Line::from(theme.secondary_span(truncate_cells(&compact, max_cols, glyphs.ellipsis)))
    };

    frame.render_widget(Paragraph::new(line).style(theme.base()), area);
}

fn render_browser_notice(frame: &mut Frame<'_>, area: Rect, state: &PeerRadarState, theme: &Theme) {
    let Some(notice) = state.browser_notice() else {
        return;
    };
    let glyphs = theme.glyphs();
    let max_cols = usize::from(area.width);
    let text = format!("{} {notice}", glyphs.warn);
    let fitted = truncate_cells(&text, max_cols, glyphs.ellipsis);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(fitted, theme.warning()))).style(theme.base()),
        area,
    );
}

fn render_filter_bar(frame: &mut Frame<'_>, area: Rect, state: &PeerRadarState, theme: &Theme) {
    let glyphs = theme.glyphs();
    let cursor = if state.is_filter_focused() { "_" } else { "" };
    let text = format!("Filter: {}{cursor}", sanitize_plain(state.filter()));
    let fitted = truncate_cells(&text, usize::from(area.width), glyphs.ellipsis);
    let style = if state.is_filter_focused() {
        theme.send()
    } else {
        theme.secondary()
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(fitted, style))).style(theme.base()),
        area,
    );
}

fn render_peer_list(frame: &mut Frame<'_>, area: Rect, state: &PeerRadarState, theme: &Theme) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let glyphs = theme.glyphs();
    let max_cols = usize::from(area.width);
    let visible = state.filtered_peers();

    if visible.is_empty() {
        let msg = if let Some(notice) = state.status_notice() {
            sanitize_plain(notice)
        } else if state.peers().is_empty() {
            format!("Waiting for receivers{}", glyphs.ellipsis)
        } else {
            "No receivers match filter.".to_owned()
        };
        let fitted = truncate_cells(&msg, max_cols, glyphs.ellipsis);
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span(fitted))).style(theme.base()),
            area,
        );
        return;
    }

    let max_name_w = visible
        .iter()
        .map(|entry| entry.safe_name.width())
        .max()
        .unwrap_or(0);
    let max_call_w = visible
        .iter()
        .map(|entry| entry.callsign.len())
        .max()
        .unwrap_or(0);
    let max_id_w = visible
        .iter()
        .map(|entry| entry.short_id.len())
        .max()
        .unwrap_or(12);
    let max_addr_w = visible
        .iter()
        .map(|entry| entry.addr_str.len())
        .max()
        .unwrap_or(0);
    let cols =
        compute_receiver_columns(max_cols, max_name_w, max_call_w, max_id_w, max_addr_w, None);

    let show_col_header = area.height >= 3;
    let mut lines = Vec::with_capacity(usize::from(area.height));
    if show_col_header {
        lines.push(format_column_header(&cols, theme));
    }

    let row_budget = usize::from(area.height.saturating_sub(u16::from(show_col_header)));
    let focused_idx = state.focused_entry().and_then(|fe| {
        visible
            .iter()
            .position(|entry| entry.peer.fingerprint == fe.peer.fingerprint)
    });
    let scroll = match focused_idx {
        Some(idx) if idx >= row_budget && row_budget > 0 => idx + 1 - row_budget,
        _ => 0,
    };

    let selected_style = theme.selected_send();
    let bg_patch = match selected_style.bg {
        Some(bg) => Style::default().bg(bg),
        None => Style::default(),
    };

    for (idx, entry) in visible.iter().enumerate().skip(scroll).take(row_budget) {
        let is_focused = focused_idx == Some(idx);
        let pointer = if is_focused { glyphs.pointer } else { " " };
        let name = truncate_cells(&entry.safe_name, cols.name_w, glyphs.ellipsis);
        let name_width = name.width();
        let name_pad = cols.name_w.saturating_sub(name_width);

        let (ptr_style, name_style, call_style, id_style, addr_style, fill_style) = if is_focused {
            (
                selected_style,
                selected_style,
                theme.receive().patch(bg_patch),
                theme.secondary().patch(bg_patch),
                theme.base().patch(bg_patch),
                bg_patch,
            )
        } else {
            (
                theme.base(),
                theme.primary(),
                theme.receive(),
                theme.secondary(),
                theme.base(),
                theme.base(),
            )
        };

        let mut spans = vec![
            Span::styled(format!("{pointer} "), ptr_style),
            Span::styled(name, name_style),
        ];
        let mut used = 2 + name_width;
        if name_pad > 0 {
            spans.push(Span::styled(" ".repeat(name_pad), fill_style));
            used += name_pad;
        }
        if let Some(call_w) = cols.callsign_w {
            let pad = call_w.saturating_sub(entry.callsign.len());
            spans.push(Span::styled("  ", fill_style));
            spans.push(Span::styled(entry.callsign.clone(), call_style));
            if pad > 0 {
                spans.push(Span::styled(" ".repeat(pad), fill_style));
            }
            used += 2 + call_w;
        }
        if let Some(id_w) = cols.id_w {
            let pad = id_w.saturating_sub(entry.short_id.len());
            spans.push(Span::styled("  ", fill_style));
            spans.push(Span::styled(entry.short_id.clone(), id_style));
            if pad > 0 {
                spans.push(Span::styled(" ".repeat(pad), fill_style));
            }
            used += 2 + id_w;
        }
        if let Some(addr_w) = cols.addr_w {
            let pad = addr_w.saturating_sub(entry.addr_str.len());
            spans.push(Span::styled("  ", fill_style));
            spans.push(Span::styled(entry.addr_str.clone(), addr_style));
            if pad > 0 {
                spans.push(Span::styled(" ".repeat(pad), fill_style));
            }
            used += 2 + addr_w;
        }
        if is_focused && used < max_cols {
            spans.push(Span::styled(" ".repeat(max_cols - used), fill_style));
        }

        lines.push(Line::from(spans));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), area);
}

fn format_column_header(cols: &ReceiverColumns, theme: &Theme) -> Line<'static> {
    let mut header = format!("  {:<width$}", "Receiver", width = cols.name_w);
    if let Some(call_w) = cols.callsign_w {
        header.push_str(&format!("  {:<width$}", "Callsign", width = call_w));
    }
    if let Some(id_w) = cols.id_w {
        header.push_str(&format!("  {:<width$}", "ID", width = id_w));
    }
    if let Some(addr_w) = cols.addr_w {
        header.push_str(&format!("  {:<width$}", "Address", width = addr_w));
    }
    Line::from(theme.secondary_span(header))
}

fn render_preview(frame: &mut Frame<'_>, area: Rect, state: &PeerRadarState, theme: &Theme) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let [rule_area, body_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
    frame.render_widget(
        Paragraph::new(theme.hairline_rule(usize::from(rule_area.width))).style(theme.base()),
        rule_area,
    );
    if body_area.width == 0 || body_area.height == 0 {
        return;
    }

    let glyphs = theme.glyphs();
    let max_cols = usize::from(body_area.width);

    let Some(entry) = state.focused_entry() else {
        let (notice, style) = match state.status_notice() {
            Some(msg) => (sanitize_plain(msg), theme.warning()),
            None => (
                format!(
                    "Select a receiver with {}/{} before sending.",
                    glyphs.up, glyphs.down
                ),
                theme.secondary(),
            ),
        };
        let fitted = truncate_cells(&notice, max_cols, glyphs.ellipsis);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(fitted, style))).style(theme.base()),
            body_area,
        );
        return;
    };

    let [sigil_area, info_area] =
        Layout::horizontal([Constraint::Length(8), Constraint::Min(1)]).areas(body_area);
    let crest_style = theme.sigil_style(&entry.peer.fingerprint);
    let sigil_lines: Vec<Line<'_>> = sigil_rows(&entry.peer.fingerprint, theme.unicode())
        .into_iter()
        .map(|row| Line::from(Span::styled(row, crest_style)))
        .collect();
    frame.render_widget(Paragraph::new(sigil_lines).style(theme.base()), sigil_area);

    let info_cols = usize::from(info_area.width);
    let name_sep = format!(" {} ", glyphs.sep);
    let heading_budget = info_cols.saturating_sub(name_sep.width() + entry.callsign.len());
    let heading_spans = if heading_budget >= 4 {
        vec![
            theme.primary_span(truncate_cells(
                &entry.safe_name,
                heading_budget,
                glyphs.ellipsis,
            )),
            theme.secondary_span(name_sep),
            Span::styled(entry.callsign.clone(), theme.receive()),
        ]
    } else {
        vec![theme.primary_span(truncate_cells(&entry.safe_name, info_cols, glyphs.ellipsis))]
    };

    let trust_line = format!(
        "{} {} {}",
        TrustCopy::DiscoveredMdns.label(theme.unicode()),
        glyphs.sep,
        entry.addr_str
    );
    let lines = vec![
        Line::from(heading_spans),
        Line::from(theme.secondary_span(truncate_cells(&trust_line, info_cols, glyphs.ellipsis))),
        Line::from(theme.secondary_span(truncate_cells(
            "Compare the fingerprint before sending sensitive files.",
            info_cols,
            glyphs.ellipsis,
        ))),
    ];
    frame.render_widget(Paragraph::new(lines).style(theme.base()), info_area);
}

fn render_keybinds(frame: &mut Frame<'_>, area: Rect, state: &PeerRadarState, theme: &Theme) {
    let items: &[(&str, &str)] = if state.is_filter_focused() {
        &[("Enter", "Done"), ("Esc", "Clear")]
    } else {
        &[
            ("Enter", "Send"),
            ("/", "Filter"),
            ("f", "Fingerprint"),
            ("r", "Rescan"),
            ("Esc", "Cancel"),
        ]
    };
    let line = theme.keycaps(items, usize::from(area.width));
    frame.render_widget(Paragraph::new(line).style(theme.base()), area);
}

/// Renders a non-clipping full 64-hex fingerprint modal shared by `send_ui` and `peers_ui`.
///
/// Always prioritizes displaying all fingerprint digits via [`fingerprint_rows`]; optional
/// sigil, callsign, and hint lines are dropped first. If the viewport is too small to show all
/// 64 hex digits without clipping, an explicit resize prompt is rendered instead.
pub(super) fn render_fingerprint_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    safe_name: &str,
    callsign: &str,
    fingerprint: &[u8; 32],
    theme: &Theme,
    accent_style: Style,
) {
    if area.width < 6 || area.height < 3 {
        return;
    }
    let use_h_padding = area.width >= 46;
    let modal_w = area.width.min(50);
    let modal_h = area.height.min(11);
    let x = area.x + area.width.saturating_sub(modal_w) / 2;
    let y = area.y + area.height.saturating_sub(modal_h) / 2;
    let modal = Rect::new(x, y, modal_w, modal_h);

    frame.render_widget(Clear, modal);
    let use_border = area.width >= 22 && area.height >= 10;
    let inner = if use_border {
        let title = if modal_w >= 24 {
            " Verify Fingerprint "
        } else {
            " Fingerprint "
        };
        let mut block = theme.block(title).border_style(accent_style);
        if use_h_padding {
            block = block.padding(Padding::horizontal(1));
        }
        let inner = block.inner(modal);
        frame.render_widget(block, modal);
        inner
    } else {
        modal
    };
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let inner_w = usize::from(inner.width);
    let inner_h = usize::from(inner.height);
    let glyphs = theme.glyphs();

    let Some(fp_rows) = fingerprint_rows(fingerprint, inner_w) else {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                RESIZE_FINGERPRINT_HINT,
                theme.warning(),
            )))
            .style(theme.base())
            .wrap(Wrap { trim: true }),
            inner,
        );
        return;
    };

    if fp_rows.len() > inner_h {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                RESIZE_FINGERPRINT_HINT,
                theme.warning(),
            )))
            .style(theme.base())
            .wrap(Wrap { trim: true }),
            inner,
        );
        return;
    }

    let mut remaining = inner_h - fp_rows.len();
    let show_header = remaining >= 1;
    if show_header {
        remaining -= 1;
    }
    let show_hint = remaining >= 1;
    if show_hint {
        remaining -= 1;
    }
    let show_sigil = remaining >= 3;
    if show_sigil {
        remaining -= 3;
    }
    let show_spacer = remaining >= 1;

    let mut lines = Vec::with_capacity(inner_h);
    if show_header {
        let heading = format!("{safe_name} {} {callsign}", glyphs.sep);
        lines.push(Line::from(theme.primary_span(truncate_cells(
            &heading,
            inner_w,
            glyphs.ellipsis,
        ))));
    }
    if show_sigil {
        let crest_style = theme.sigil_style(fingerprint);
        for row in sigil_rows(fingerprint, theme.unicode()) {
            lines.push(Line::from(Span::styled(row, crest_style)));
        }
    }
    if show_spacer {
        lines.push(Line::from(""));
    }
    // Render every fingerprint row verbatim using primary contrast without truncation or wrapping.
    for row in fp_rows {
        lines.push(Line::from(Span::styled(row, theme.primary())));
    }
    if show_hint {
        let hint = if inner_w >= 40 {
            "Compare full 64-hex fingerprint. Esc or f to close."
        } else {
            "Esc/f to close"
        };
        lines.push(Line::from(theme.secondary_span(truncate_cells(
            hint,
            inner_w,
            glyphs.ellipsis,
        ))));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), inner);
}

/// Runs the fullscreen live streaming peer radar until the user selects a peer, cancels, or
/// safe auto-selection triggers at `timeout`.
///
/// Always restores the terminal before returning, even on error or Ctrl+C.
///
/// # Errors
///
/// Returns an error if terminal setup fails, terminal restoration fails on a successful selection,
/// mDNS discovery cannot be started, or the user cancels selection.
pub async fn select_peer_radar(
    timeout: Duration,
    summary: TransferSummary,
    policy: &RuntimePolicy,
) -> Result<Peer> {
    let mut guard = TerminalGuard::enter().context("failed to enter fullscreen terminal")?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).context("failed to initialize terminal backend")?;

    let result = run_peer_radar_loop(&mut terminal, timeout, summary, policy).await;
    drop(terminal);
    let restore_res = guard.restore();
    match (result, restore_res) {
        (Ok(peer), Ok(())) => Ok(peer),
        (Ok(_), Err(err)) => Err(err).context("failed to restore terminal"),
        (Err(err), Ok(())) => Err(err),
        (Err(err), Err(restore_err)) => {
            tracing::warn!(error = %restore_err, "failed to restore terminal after radar exit");
            Err(err)
        }
    }
}

async fn run_peer_radar_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    timeout: Duration,
    summary: TransferSummary,
    policy: &RuntimePolicy,
) -> Result<Peer> {
    let theme = Theme::from_policy(policy);
    let mut state = PeerRadarState::new(Instant::now(), timeout, summary);
    let mut browser = discovery::browse_peers().context("failed to start mDNS discovery")?;
    let mut browser_open = true;
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut dirty = true;

    let outcome = loop {
        if dirty {
            let now = Instant::now();
            let mut drawn_viewport: Option<(u16, u16)> = None;
            terminal.draw(|frame| {
                let area = frame.area();
                drawn_viewport = Some((area.width, area.height));
                render_peer_radar(frame, &state, &theme, now);
            })?;
            if let Some((w, h)) = drawn_viewport {
                state.set_viewport_size(w, h);
            }
            dirty = false;
        }

        tokio::select! {
            biased;
            _ = crate::transfer::wait_for_termination_signal() => {
                break Err(anyhow::Error::new(TransferError::Cancelled));
            }
            maybe_event = events.next() => {
                match maybe_event {
                    Some(Ok(Event::Key(key))) => match state.handle_key(key) {
                        RadarAction::Continue => dirty = true,
                        RadarAction::Select(peer) => break Ok(peer),
                        RadarAction::Cancel => {
                            break Err(anyhow::Error::new(TransferError::Cancelled));
                        }
                        RadarAction::Rescan => {
                            browser.shutdown();
                            match discovery::browse_peers() {
                                Ok(next_browser) => {
                                    browser = next_browser;
                                    browser_open = true;
                                }
                                Err(err) => {
                                    browser_open = false;
                                    state.mark_scan_finished();
                                    state.apply_discovery(DiscoveryEvent::Error(err.to_string()));
                                }
                            }
                            dirty = true;
                        }
                    },
                    Some(Ok(Event::Paste(text))) => {
                        state.handle_paste(&text);
                        dirty = true;
                    }
                    Some(Ok(Event::Resize(width, height))) => {
                        state.set_viewport_size(width, height);
                        dirty = true;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        break Err(anyhow::Error::new(err).context("terminal input error"));
                    }
                    None => {
                        break Err(anyhow::Error::new(TransferError::Cancelled));
                    }
                }
            }
            maybe_discovery = browser.recv(), if browser_open => {
                match maybe_discovery {
                    Some(event) => {
                        let now = Instant::now();
                        // Disarm before applying any peer that arrives at or after the deadline.
                        if !state.is_scan_finished()
                            && now.saturating_duration_since(state.scan_started())
                                >= state.scan_timeout()
                        {
                            state.mark_scan_finished();
                        }
                        state.apply_discovery(event);
                        dirty = true;
                    }
                    None => {
                        browser_open = false;
                        state.mark_browser_disconnected();
                        dirty = true;
                    }
                }
            }
            _ = tick.tick(), if !state.is_scan_finished() => {
                let now = Instant::now();
                if let Some(peer) = state.evaluate_deadline(now) {
                    break Ok(peer);
                }
                dirty = true;
            }
        }
    };

    browser.shutdown();
    outcome
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        time::{Duration, Instant},
    };

    use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
    use ratatui::{backend::TestBackend, Terminal};

    use crate::{
        discovery::{DiscoveryEvent, Peer},
        ui::{policy::ColorMode, theme::Theme},
    };

    use super::{
        compute_receiver_columns, render_peer_radar, PeerRadarState, RadarAction, TransferSummary,
    };

    fn peer(name: &str, byte: u8, port: u16) -> Peer {
        let fingerprint = [byte; 32];
        Peer {
            id: hex::encode(&fingerprint[..6]),
            name: name.to_owned(),
            address: format!("192.168.1.10:{port}")
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| unreachable!("valid static address")),
            fingerprint,
        }
    }

    fn summary() -> TransferSummary {
        TransferSummary {
            file_count: 12,
            total_bytes: 846 * 1024 * 1024,
            single_file_name: None,
        }
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Press)
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buffer = terminal.backend().buffer();
        let area = buffer.area;
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                if let Some(cell) = buffer.cell((x, y)) {
                    out.push_str(cell.symbol());
                }
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn focus_should_stay_pinned_by_fingerprint_when_earlier_peer_arrives() {
        let start = Instant::now();
        let mut state = PeerRadarState::new(start, Duration::from_secs(3), summary());
        let peer_b = peer("Bravo", 0xBB, 4002);
        let peer_a = peer("Alpha", 0xAA, 4001);

        state.apply_discovery(DiscoveryEvent::PeerUp(peer_b.clone()));
        assert_eq!(state.focused_peer(), Some(&peer_b));

        state.apply_discovery(DiscoveryEvent::PeerUp(peer_a));
        assert_eq!(state.focused_peer(), Some(&peer_b));
        assert_eq!(state.peers()[0].peer.name, "Alpha");
        assert_eq!(state.peers()[1].peer.name, "Bravo");
    }

    #[test]
    fn disappearance_should_clear_focus_disarm_auto_select_and_block_enter() {
        let start = Instant::now();
        let mut state = PeerRadarState::new(start, Duration::from_secs(3), summary());
        let peer_a = peer("Alpha", 0xAA, 4001);
        let peer_b = peer("Bravo", 0xBB, 4002);

        state.apply_discovery(DiscoveryEvent::PeerUp(peer_a.clone()));
        state.apply_discovery(DiscoveryEvent::PeerUp(peer_b.clone()));
        assert_eq!(state.focused_peer(), Some(&peer_a));

        state.apply_discovery(DiscoveryEvent::PeerDown {
            fingerprint: peer_a.fingerprint,
            id: peer_a.id,
        });
        assert_eq!(state.focused_peer(), None);
        assert!(!state.is_auto_select_armed());
        assert_eq!(state.handle_key(key(KeyCode::Enter)), RadarAction::Continue);

        // Moving selection explicitly picks the surviving peer.
        assert_eq!(state.handle_key(key(KeyCode::Down)), RadarAction::Continue);
        assert_eq!(state.focused_peer(), Some(&peer_b));
    }

    #[test]
    fn late_peer_after_empty_timeout_should_never_auto_select() {
        let start = Instant::now();
        let timeout = Duration::from_secs(3);
        let mut state = PeerRadarState::new(start, timeout, summary());

        // Timeout fires while no peers exist.
        assert_eq!(state.evaluate_deadline(start + timeout), None);
        assert!(state.is_scan_finished());
        assert!(!state.is_auto_select_armed());

        // Late peer arriving after empty timeout must never trigger auto-select.
        let late = peer("LateReceiver", 0x77, 4007);
        state.apply_discovery(DiscoveryEvent::PeerUp(late));
        assert_eq!(state.peers().len(), 1);
        assert_eq!(
            state.evaluate_deadline(start + timeout + Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn auto_select_should_enforce_all_safety_invariants() {
        let start = Instant::now();
        let timeout = Duration::from_secs(3);
        let solo = peer("Solo", 0x11, 4001);

        // Untouched single peer auto-selects only on the single deadline crossing.
        let mut ok_state = PeerRadarState::new(start, timeout, summary());
        ok_state.apply_discovery(DiscoveryEvent::PeerUp(solo.clone()));
        assert_eq!(
            ok_state.evaluate_deadline(start + Duration::from_secs(2)),
            None
        );
        assert_eq!(
            ok_state.evaluate_deadline(start + timeout),
            Some(solo.clone())
        );
        assert_eq!(
            ok_state.evaluate_deadline(start + timeout + Duration::from_secs(1)),
            None
        );

        // Any keypress disables auto-select permanently.
        let mut interacted = PeerRadarState::new(start, timeout, summary());
        interacted.apply_discovery(DiscoveryEvent::PeerUp(solo.clone()));
        let _ = interacted.handle_key(key(KeyCode::Char('x')));
        assert!(!interacted.is_auto_select_armed());
        assert_eq!(interacted.evaluate_deadline(start + timeout), None);

        // Discovery errors permanently disarm auto-select.
        let mut errored = PeerRadarState::new(start, timeout, summary());
        errored.apply_discovery(DiscoveryEvent::PeerUp(solo.clone()));
        errored.apply_discovery(DiscoveryEvent::Error("socket hiccup".to_owned()));
        assert!(!errored.is_auto_select_armed());
        assert_eq!(errored.evaluate_deadline(start + timeout), None);

        // Seeing two distinct peers disables auto-select even after one disappears.
        let mut seen_two = PeerRadarState::new(start, timeout, summary());
        let other = peer("Other", 0x22, 4002);
        seen_two.apply_discovery(DiscoveryEvent::PeerUp(solo.clone()));
        seen_two.apply_discovery(DiscoveryEvent::PeerUp(other.clone()));
        assert!(!seen_two.is_auto_select_armed());
        seen_two.apply_discovery(DiscoveryEvent::PeerDown {
            fingerprint: other.fingerprint,
            id: other.id,
        });
        assert_eq!(seen_two.peers().len(), 1);
        assert_eq!(seen_two.evaluate_deadline(start + timeout), None);

        // Non-empty filter narrowing to one peer never auto-selects.
        let mut filtered = PeerRadarState::new(start, timeout, summary());
        filtered.apply_discovery(DiscoveryEvent::PeerUp(solo));
        let _ = filtered.handle_key(key(KeyCode::Char('/')));
        let _ = filtered.handle_key(key(KeyCode::Char('s')));
        assert_eq!(filtered.evaluate_deadline(start + timeout), None);
    }

    #[test]
    fn key_handling_should_ignore_releases_repeats_and_filter_command_keys() {
        let start = Instant::now();
        let mut state = PeerRadarState::new(start, Duration::from_secs(3), summary());
        let target = peer("Quiet", 0x33, 4003);
        state.apply_discovery(DiscoveryEvent::PeerUp(target.clone()));

        // Release and Repeat on Enter must be ignored.
        let release_enter =
            KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, KeyEventKind::Release);
        let repeat_enter =
            KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, KeyEventKind::Repeat);
        assert_eq!(state.handle_key(release_enter), RadarAction::Continue);
        assert_eq!(state.handle_key(repeat_enter), RadarAction::Continue);
        assert!(!state.user_interacted());
        assert!(state.is_auto_select_armed());

        // Inside filter mode, q/f/r append to filter instead of firing commands.
        assert_eq!(
            state.handle_key(key(KeyCode::Char('/'))),
            RadarAction::Continue
        );
        for ch in ['q', 'f', 'r'] {
            assert_eq!(
                state.handle_key(key(KeyCode::Char(ch))),
                RadarAction::Continue
            );
        }
        assert_eq!(state.filter(), "qfr");
        assert!(!state.is_fingerprint_modal_open());

        // Focused peer is hidden by filter -> Enter does not select it.
        assert_eq!(state.handle_key(key(KeyCode::Enter)), RadarAction::Continue);
        assert_eq!(state.handle_key(key(KeyCode::Enter)), RadarAction::Continue);

        // Clearing filter restores selection; fresh Enter press selects.
        assert_eq!(state.handle_key(key(KeyCode::Esc)), RadarAction::Continue);
        assert_eq!(state.filter(), "");
        assert_eq!(
            state.handle_key(key(KeyCode::Enter)),
            RadarAction::Select(target)
        );
    }

    #[test]
    fn paste_should_never_execute_commands_and_only_append_when_filtering() {
        let start = Instant::now();
        let mut state = PeerRadarState::new(start, Duration::from_secs(3), summary());
        state.apply_discovery(DiscoveryEvent::PeerUp(peer("Host", 0x44, 4004)));

        state.handle_paste("q\r\n");
        assert_eq!(state.filter(), "");
        assert!(state.user_interacted());
        assert!(!state.is_auto_select_armed());

        let _ = state.handle_key(key(KeyCode::Char('/')));
        state.handle_paste("ho\x1b[31mst\n");
        assert_eq!(state.filter(), "host");
    }

    #[test]
    fn column_budget_should_drop_optional_columns_before_clipping_address() {
        let full = compute_receiver_columns(80, 14, 15, 12, 21, None);
        assert!(full.callsign_w.is_some());
        assert!(full.id_w.is_some());
        assert_eq!(full.addr_w, Some(21));

        let mid = compute_receiver_columns(58, 14, 15, 12, 21, None);
        assert!(mid.callsign_w.is_none());
        assert!(mid.id_w.is_some());
        assert_eq!(mid.addr_w, Some(21));

        let tight = compute_receiver_columns(36, 14, 15, 12, 21, None);
        assert!(tight.callsign_w.is_none());
        assert!(tight.id_w.is_none());
        assert_eq!(tight.addr_w, Some(21));
    }

    #[test]
    fn browser_disconnect_notice_should_persist_across_focus_moves() {
        let start = Instant::now();
        let mut state = PeerRadarState::new(start, Duration::from_secs(3), summary());
        state.apply_discovery(DiscoveryEvent::PeerUp(peer("Alpha", 0xAA, 4001)));
        state.apply_discovery(DiscoveryEvent::PeerUp(peer("Bravo", 0xBB, 4002)));
        state.mark_browser_disconnected();

        assert!(state.is_scan_finished());
        assert!(!state.is_auto_select_armed());
        let _ = state.handle_key(key(KeyCode::Down));
        assert!(state.browser_notice().is_some());
    }

    #[test]
    fn render_peer_radar_should_use_honest_trust_copy_and_unclipped_fingerprint_at_30x10() {
        let start = Instant::now();
        let mut state = PeerRadarState::new(start, Duration::from_secs(3), summary());
        let fp: [u8; 32] = std::array::from_fn(|i| i as u8);
        let target = Peer {
            id: hex::encode(&fp[..6]),
            name: "Evil\x1b[31m\u{202E}日本語🚀".to_owned(),
            address: "192.168.1.10:4005"
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| unreachable!("valid static address")),
            fingerprint: fp,
        };
        state.apply_discovery(DiscoveryEvent::PeerUp(target));
        let theme = Theme::new(ColorMode::Ansi, true);

        for (w, h) in [(120u16, 40u16), (80, 24), (30, 10), (20, 8)] {
            let mut terminal =
                Terminal::new(TestBackend::new(w, h)).unwrap_or_else(|_| unreachable!());
            let _ = terminal.draw(|frame| render_peer_radar(frame, &state, &theme, start));
            let text = buffer_text(&terminal);
            assert!(!text.contains('\x1b'), "ESC leaked at {w}x{h}");
            assert!(!text.contains('\u{202E}'), "bidi leaked at {w}x{h}");
            assert!(
                !text.contains("Discovery fingerprint matched"),
                "premature trust copy leaked at {w}x{h}"
            );
            if h >= 14 {
                assert!(text.contains("Discovered via mDNS"));
                assert!(text.contains("12 files"));
            }
        }

        // Open fingerprint modal and assert ALL 64 hex chars are unclipped at 30x10.
        let _ = state.handle_key(key(KeyCode::Char('f')));
        assert!(state.is_fingerprint_modal_open());
        let expected_hex = hex::encode(fp);

        for (w, h) in [(120u16, 40u16), (80, 24), (30, 10), (20, 8), (14, 6)] {
            let mut terminal =
                Terminal::new(TestBackend::new(w, h)).unwrap_or_else(|_| unreachable!());
            let _ = terminal.draw(|frame| render_peer_radar(frame, &state, &theme, start));
            let text = buffer_text(&terminal);
            assert!(!text.contains('\x1b'), "ESC leaked in modal at {w}x{h}");
            if (w, h) == (20, 8) || (w, h) == (30, 10) || w >= 54 {
                let hex_only: String = text
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                    .collect();
                assert!(
                    hex_only.contains(&expected_hex),
                    "expected full 64-hex fingerprint at {w}x{h}, got:\n{text}"
                );
            }
            if (w, h) == (14, 6) {
                assert!(
                    text.contains("Resize"),
                    "expected explicit resize prompt at 14x6, got:\n{text}"
                );
            }
        }
    }

    #[test]
    fn narrow_status_should_show_auto_select_countdown_and_short_viewport_disarms() {
        let start = Instant::now();
        let timeout = Duration::from_secs(3);
        let mut state = PeerRadarState::new(start, timeout, summary());
        state.apply_discovery(DiscoveryEvent::PeerUp(peer("Solo", 0x55, 4005)));
        state.set_viewport_size(24, 10);

        let theme = Theme::new(ColorMode::Ansi, true);
        let mut terminal =
            Terminal::new(TestBackend::new(24, 10)).unwrap_or_else(|_| unreachable!());
        let _ = terminal.draw(|frame| {
            render_peer_radar(frame, &state, &theme, start + Duration::from_secs(1));
        });
        let text = buffer_text(&terminal);
        assert!(
            text.contains("Auto 2.0s (1)"),
            "expected compact countdown on narrow viewport, got:\n{text}"
        );

        // When height < 6 hides the status row, deadline crossing suppresses & disarms auto-select.
        state.set_viewport_size(80, 5);
        assert_eq!(
            state.auto_select_countdown(start + Duration::from_secs(1)),
            None
        );
        assert_eq!(state.evaluate_deadline(start + timeout), None);
        assert!(state.is_scan_finished());
        assert!(!state.is_auto_select_armed());
        state.set_viewport_size(80, 24);
        assert_eq!(
            state.evaluate_deadline(start + timeout + Duration::from_secs(1)),
            None
        );
    }
}
