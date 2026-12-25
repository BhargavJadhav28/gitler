//! Live inline `peers` scan counter and fullscreen `peers --watch` mesh monitor.
//!
//! Discovered receivers are labeled `"discovered"` rather than `"online"`, focus is keyed strictly
//! by full 32-byte certificate fingerprint, and all peer-advertised names pass through
//! [`sanitize_plain`] before display.

use std::{
    collections::HashMap,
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
    widgets::Paragraph,
    Frame, Terminal,
};
use tokio::time::MissedTickBehavior;
use unicode_width::UnicodeWidthStr;

use crate::{
    discovery::{self, DiscoveryEvent, Peer},
    transfer::TransferError,
};

use super::{
    identity::{callsign, short_id, sigil_rows},
    inline::{SingleLineProgress, INLINE_TICK},
    policy::{OutputContract, Presentation, RuntimePolicy},
    sanitize::{sanitize_plain, truncate_cells},
    send_ui::{compute_receiver_columns, render_fingerprint_modal, ReceiverColumns},
    telemetry::format_duration,
    terminal::TerminalGuard,
    theme::{AnsiRole, Theme},
};

const MAX_FILTER_CHARS: usize = 128;
const DISAPPEARED_NOTICE: &str = "Focused receiver disappeared";
const BROWSER_STOPPED_NOTICE: &str = "Discovery stream ended";

/// Peer entry tracked by [`PeersWatchState`] along with discovery timestamps and cached labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchEntry {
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
    /// When this fingerprint was first observed in the current watch session.
    pub first_seen: Instant,
    /// When this fingerprint last emitted `PeerUp` or `PeerUpdated`.
    pub last_updated: Instant,
}

impl WatchEntry {
    fn new(peer: Peer, first_seen: Instant, last_updated: Instant) -> Self {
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
            first_seen,
            last_updated,
        }
    }

    fn matches_filter(&self, query_lower: &str) -> bool {
        self.name_lower.contains(query_lower)
            || self.callsign.contains(query_lower)
            || self.short_id.contains(query_lower)
            || self.addr_str.to_lowercase().contains(query_lower)
    }
}

/// User action returned by [`PeersWatchState::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchAction {
    /// Continue monitoring peers.
    Continue,
    /// Exit the watch dashboard.
    Quit,
}

/// Pure, testable state machine backing `gitler peers --watch`.
#[derive(Debug, Clone)]
pub struct PeersWatchState {
    entries: Vec<WatchEntry>,
    focused_fingerprint: Option<[u8; 32]>,
    focus_lost_to_departure: bool,
    filter: String,
    filter_focused: bool,
    fingerprint_modal: bool,
    browser_notice: Option<String>,
    status_notice: Option<String>,
    started_at: Instant,
}

impl PeersWatchState {
    /// Creates a new watch monitor state anchored at `started_at`.
    pub fn new(started_at: Instant) -> Self {
        Self {
            entries: Vec::new(),
            focused_fingerprint: None,
            focus_lost_to_departure: false,
            filter: String::new(),
            filter_focused: false,
            fingerprint_modal: false,
            browser_notice: None,
            status_notice: None,
            started_at,
        }
    }

    /// Returns all currently discovered entries sorted stably by lowercase name and ID.
    pub fn entries(&self) -> &[WatchEntry] {
        &self.entries
    }

    /// Returns the active filter string.
    pub fn filter(&self) -> &str {
        &self.filter
    }

    /// Returns `true` when keyboard input is directed into the filter box.
    pub const fn is_filter_focused(&self) -> bool {
        self.filter_focused
    }

    /// Returns `true` when the grouped 64-hex fingerprint modal is open.
    pub const fn is_fingerprint_modal_open(&self) -> bool {
        self.fingerprint_modal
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

    /// Returns the timestamp when watching started.
    pub const fn started_at(&self) -> Instant {
        self.started_at
    }

    /// Records a persistent notice when the mDNS browser stream closes unexpectedly.
    pub fn mark_browser_disconnected(&mut self) {
        self.browser_notice = Some(BROWSER_STOPPED_NOTICE.to_owned());
    }

    /// Applies a streaming [`DiscoveryEvent`] recorded at `now`.
    pub fn apply_discovery(&mut self, event: DiscoveryEvent, now: Instant) {
        match event {
            DiscoveryEvent::PeerUp(peer) => {
                let fp = peer.fingerprint;
                self.upsert_entry(peer, now, true);
                if self.focused_fingerprint.is_none() && !self.focus_lost_to_departure {
                    self.focused_fingerprint = Some(fp);
                }
            }
            DiscoveryEvent::PeerUpdated(peer) => {
                self.upsert_entry(peer, now, false);
            }
            DiscoveryEvent::PeerDown { fingerprint, .. } => {
                self.entries
                    .retain(|entry| entry.peer.fingerprint != fingerprint);
                if self.focused_fingerprint == Some(fingerprint) {
                    self.focused_fingerprint = None;
                    self.focus_lost_to_departure = true;
                    self.fingerprint_modal = false;
                    self.status_notice = Some(DISAPPEARED_NOTICE.to_owned());
                }
            }
            DiscoveryEvent::Error(message) => {
                self.browser_notice =
                    Some(format!("Discovery notice: {}", sanitize_plain(&message)));
            }
        }
    }

    /// Returns entries matching the current filter across name, callsign, short ID, and address.
    pub fn filtered_entries(&self) -> Vec<&WatchEntry> {
        if self.filter.is_empty() {
            return self.entries.iter().collect();
        }
        let query = self.filter.to_lowercase();
        self.entries
            .iter()
            .filter(|entry| entry.matches_filter(&query))
            .collect()
    }

    /// Returns the focused entry only if it is currently visible in [`Self::filtered_entries`].
    pub fn focused_entry(&self) -> Option<&WatchEntry> {
        let target = self.focused_fingerprint?;
        self.filtered_entries()
            .into_iter()
            .find(|entry| entry.peer.fingerprint == target)
    }

    /// Handles bracketed paste text, appending sanitized characters only when filtering.
    pub fn handle_paste(&mut self, text: &str) {
        if !self.filter_focused || self.fingerprint_modal {
            return;
        }
        let clean = sanitize_plain(text);
        let remaining = MAX_FILTER_CHARS.saturating_sub(self.filter.chars().count());
        for ch in clean.chars().take(remaining) {
            self.filter.push(ch);
        }
    }

    /// Handles a keyboard event, ignoring releases and unsafe command repeats.
    pub fn handle_key(&mut self, key: KeyEvent) -> WatchAction {
        if key.kind == KeyEventKind::Release {
            return WatchAction::Continue;
        }
        let is_repeat = key.kind == KeyEventKind::Repeat;

        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            return if is_repeat {
                WatchAction::Continue
            } else {
                WatchAction::Quit
            };
        }

        let is_nav_key = matches!(
            key.code,
            KeyCode::Up | KeyCode::Down | KeyCode::Backspace | KeyCode::Char('j' | 'k')
        );
        if is_repeat && !is_nav_key && !self.filter_focused {
            return WatchAction::Continue;
        }

        if self.fingerprint_modal {
            if !is_repeat
                && matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('f' | 'q')
                )
            {
                self.fingerprint_modal = false;
            }
            return WatchAction::Continue;
        }

        if self.filter_focused {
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
            return WatchAction::Continue;
        }

        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return WatchAction::Continue;
        }

        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_focus(-1);
                WatchAction::Continue
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_focus(1);
                WatchAction::Continue
            }
            KeyCode::Char('/') => {
                self.filter_focused = true;
                WatchAction::Continue
            }
            KeyCode::Char('f') => {
                if self.focused_entry().is_some() {
                    self.fingerprint_modal = true;
                }
                WatchAction::Continue
            }
            KeyCode::Esc => {
                if !self.filter.is_empty() {
                    self.filter.clear();
                    WatchAction::Continue
                } else {
                    WatchAction::Quit
                }
            }
            KeyCode::Char('q') => WatchAction::Quit,
            _ => WatchAction::Continue,
        }
    }

    fn upsert_entry(&mut self, peer: Peer, now: Instant, reset_first_seen: bool) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|entry| entry.peer.fingerprint == peer.fingerprint)
        {
            let first_seen = if reset_first_seen {
                now
            } else {
                existing.first_seen
            };
            *existing = WatchEntry::new(peer, first_seen, now);
        } else {
            self.entries.push(WatchEntry::new(peer, now, now));
        }
        self.entries.sort_by(|a, b| {
            a.name_lower
                .cmp(&b.name_lower)
                .then_with(|| a.short_id.cmp(&b.short_id))
        });
    }

    fn move_focus(&mut self, delta: isize) {
        let visible = self.filtered_entries();
        if visible.is_empty() {
            return;
        }
        let current = self.focused_fingerprint.and_then(|target| {
            visible
                .iter()
                .position(|entry| entry.peer.fingerprint == target)
        });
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
}

/// Renders the responsive borderless-with-hairlines `peers --watch` mesh monitor.
///
/// Safe at narrow and tiny viewport sizes (including `30×10` and `20×8`) without panicking.
pub fn render_peers_watch(
    frame: &mut Frame<'_>,
    state: &PeersWatchState,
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
    let notice_h = if state.browser_notice().is_some() && content.height >= 6 {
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
    let detail_h = if content.height >= 14 { 4 } else { 0 };
    let keys_h = if content.height >= 5 { 1 } else { 0 };

    let [header_area, notice_area, filter_area, list_area, detail_area, keys_area] =
        Layout::vertical([
            Constraint::Length(header_h),
            Constraint::Length(notice_h),
            Constraint::Length(filter_h),
            Constraint::Min(1),
            Constraint::Length(detail_h),
            Constraint::Length(keys_h),
        ])
        .areas(content);

    render_header(frame, header_area, state, theme, now);
    if notice_h > 0 {
        render_browser_notice(frame, notice_area, state, theme);
    }
    if filter_h > 0 {
        render_filter_bar(frame, filter_area, state, theme);
    }
    render_entries(frame, list_area, state, theme, now);
    if detail_h > 0 {
        render_detail_pane(frame, detail_area, state, theme);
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
                theme.receive(),
            );
        }
    }
}

fn render_header(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &PeersWatchState,
    theme: &Theme,
    now: Instant,
) {
    let glyphs = theme.glyphs();
    let max_cols = usize::from(area.width);
    let elapsed = format_duration(now.saturating_duration_since(state.started_at()));
    let count = state.entries().len();

    let brand = "gitler";
    let sub = "  peers";
    let status = format!(
        "{} {count} discovered {} {elapsed}",
        glyphs.active, glyphs.sep
    );

    let mut lines = Vec::with_capacity(usize::from(area.height));
    let left_w = brand.width() + sub.width();
    if left_w + 2 + status.width() <= max_cols {
        let gap = max_cols.saturating_sub(left_w + status.width());
        lines.push(Line::from(vec![
            Span::styled(brand, theme.receive_bold()),
            theme.secondary_span(sub),
            Span::styled(" ".repeat(gap), theme.base()),
            theme.secondary_span(status),
        ]));
    } else {
        let compact = if max_cols >= 22 {
            format!("peers {} {count} discovered", glyphs.sep)
        } else {
            format!("{count} discovered")
        };
        lines.push(Line::from(Span::styled(
            truncate_cells(&compact, max_cols, glyphs.ellipsis),
            theme.receive_bold(),
        )));
    }

    if area.height >= 2 {
        lines.push(theme.hairline_rule(max_cols));
    }

    frame.render_widget(Paragraph::new(lines).style(theme.base()), area);
}

fn render_browser_notice(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &PeersWatchState,
    theme: &Theme,
) {
    let Some(notice) = state.browser_notice() else {
        return;
    };
    let glyphs = theme.glyphs();
    let max_cols = usize::from(area.width);
    let fitted = truncate_cells(
        &format!("{} {notice}", glyphs.warn),
        max_cols,
        glyphs.ellipsis,
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(fitted, theme.warning()))).style(theme.base()),
        area,
    );
}

fn render_filter_bar(frame: &mut Frame<'_>, area: Rect, state: &PeersWatchState, theme: &Theme) {
    let glyphs = theme.glyphs();
    let cursor = if state.is_filter_focused() { "_" } else { "" };
    let text = format!("Filter: {}{cursor}", sanitize_plain(state.filter()));
    let fitted = truncate_cells(&text, usize::from(area.width), glyphs.ellipsis);
    let style = if state.is_filter_focused() {
        theme.receive()
    } else {
        theme.secondary()
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(fitted, style))).style(theme.base()),
        area,
    );
}

fn render_entries(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &PeersWatchState,
    theme: &Theme,
    now: Instant,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let glyphs = theme.glyphs();
    let max_cols = usize::from(area.width);
    let visible = state.filtered_entries();

    if visible.is_empty() {
        let msg = if let Some(notice) = state.status_notice() {
            sanitize_plain(notice)
        } else if state.entries().is_empty() {
            format!("No receivers discovered yet{}", glyphs.ellipsis)
        } else {
            "No receivers match filter.".to_owned()
        };
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span(truncate_cells(
                &msg,
                max_cols,
                glyphs.ellipsis,
            ))))
            .style(theme.base()),
            area,
        );
        return;
    }

    let ages: Vec<String> = visible
        .iter()
        .map(|entry| format_duration(now.saturating_duration_since(entry.first_seen)))
        .collect();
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
    let max_age_w = ages.iter().map(String::len).max().unwrap_or(3);
    let cols = compute_receiver_columns(
        max_cols,
        max_name_w,
        max_call_w,
        max_id_w,
        max_addr_w,
        Some(max_age_w),
    );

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

    let selected_style = theme.selected_receive();
    let bg_patch = match selected_style.bg {
        Some(bg) => Style::default().bg(bg),
        None => Style::default(),
    };

    for (idx, (entry, age)) in visible
        .iter()
        .zip(ages.iter())
        .enumerate()
        .skip(scroll)
        .take(row_budget)
    {
        let is_focused = focused_idx == Some(idx);
        let pointer = if is_focused { glyphs.pointer } else { " " };
        let name = truncate_cells(&entry.safe_name, cols.name_w, glyphs.ellipsis);
        let name_width = name.width();
        let name_pad = cols.name_w.saturating_sub(name_width);

        let (ptr_style, name_style, call_style, id_style, addr_style, age_style, fill_style) =
            if is_focused {
                (
                    selected_style,
                    selected_style,
                    theme.receive().patch(bg_patch),
                    theme.secondary().patch(bg_patch),
                    theme.base().patch(bg_patch),
                    theme.secondary().patch(bg_patch),
                    bg_patch,
                )
            } else {
                (
                    theme.base(),
                    theme.primary(),
                    theme.receive(),
                    theme.secondary(),
                    theme.base(),
                    theme.secondary(),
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
        if let Some(age_w) = cols.age_w {
            let pad = age_w.saturating_sub(age.len());
            spans.push(Span::styled("  ", fill_style));
            if pad > 0 {
                spans.push(Span::styled(" ".repeat(pad), fill_style));
            }
            spans.push(Span::styled(age.clone(), age_style));
            used += 2 + age_w;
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
    if let Some(age_w) = cols.age_w {
        header.push_str(&format!("  {:>width$}", "Age", width = age_w));
    }
    Line::from(theme.secondary_span(header))
}

fn render_detail_pane(frame: &mut Frame<'_>, area: Rect, state: &PeersWatchState, theme: &Theme) {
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
        let notice = state
            .status_notice()
            .map(sanitize_plain)
            .unwrap_or_else(|| "Discovered receivers appear automatically.".to_owned());
        frame.render_widget(
            Paragraph::new(Line::from(theme.secondary_span(truncate_cells(
                &notice,
                max_cols,
                glyphs.ellipsis,
            ))))
            .style(theme.base()),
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
    let sep = format!(" {} ", glyphs.sep);
    let heading_budget = info_cols.saturating_sub(sep.width() + entry.callsign.len());
    let heading_spans = if heading_budget >= 4 {
        vec![
            theme.primary_span(truncate_cells(
                &entry.safe_name,
                heading_budget,
                glyphs.ellipsis,
            )),
            theme.secondary_span(sep),
            Span::styled(entry.callsign.clone(), theme.receive()),
        ]
    } else {
        vec![theme.primary_span(truncate_cells(&entry.safe_name, info_cols, glyphs.ellipsis))]
    };

    let lines = vec![
        Line::from(heading_spans),
        Line::from(theme.secondary_span(truncate_cells(
            &format!("ID {} {} {}", entry.short_id, glyphs.sep, entry.addr_str),
            info_cols,
            glyphs.ellipsis,
        ))),
        Line::from(theme.secondary_span(truncate_cells(
            &format!("Send: gitler send --to {} -- ", entry.short_id),
            info_cols,
            glyphs.ellipsis,
        ))),
    ];
    frame.render_widget(Paragraph::new(lines).style(theme.base()), info_area);
}

fn render_keybinds(frame: &mut Frame<'_>, area: Rect, state: &PeersWatchState, theme: &Theme) {
    let items: &[(&str, &str)] = if state.is_filter_focused() {
        &[("Enter", "Done"), ("Esc", "Clear")]
    } else {
        &[("f", "Fingerprint"), ("/", "Filter"), ("q", "Quit")]
    };
    let line = theme.keycaps(items, usize::from(area.width));
    frame.render_widget(Paragraph::new(line).style(theme.base()), area);
}

/// Runs the fullscreen live `gitler peers --watch` mesh monitor until quit or Ctrl+C.
///
/// Always restores the terminal before returning.
///
/// # Errors
///
/// Returns an error if terminal setup, terminal restoration on normal exit, mDNS discovery
/// startup, or terminal drawing/input fails.
pub async fn run_peers_watch(policy: &RuntimePolicy) -> Result<()> {
    let mut guard = TerminalGuard::enter().context("failed to enter fullscreen terminal")?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).context("failed to initialize terminal backend")?;

    let result = run_peers_watch_loop(&mut terminal, policy).await;
    drop(terminal);
    let restore_res = guard.restore();
    match (result, restore_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(err)) => Err(err).context("failed to restore terminal"),
        (Err(err), Ok(())) => Err(err),
        (Err(err), Err(restore_err)) => {
            tracing::warn!(error = %restore_err, "failed to restore terminal after peers watch exit");
            Err(err)
        }
    }
}

async fn run_peers_watch_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    policy: &RuntimePolicy,
) -> Result<()> {
    let theme = Theme::from_policy(policy);
    let mut state = PeersWatchState::new(Instant::now());
    let mut browser = discovery::browse_peers().context("failed to start mDNS discovery")?;
    let mut browser_open = true;
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut dirty = true;

    let outcome = loop {
        if dirty {
            let now = Instant::now();
            terminal.draw(|frame| render_peers_watch(frame, &state, &theme, now))?;
            dirty = false;
        }

        tokio::select! {
            _ = crate::transfer::wait_for_termination_signal() => break Ok(()),
            maybe_discovery = browser.recv(), if browser_open => {
                match maybe_discovery {
                    Some(event) => {
                        state.apply_discovery(event, Instant::now());
                        dirty = true;
                    }
                    None => {
                        browser_open = false;
                        state.mark_browser_disconnected();
                        dirty = true;
                    }
                }
            }
            maybe_event = events.next() => {
                match maybe_event {
                    Some(Ok(Event::Key(key))) => match state.handle_key(key) {
                        WatchAction::Continue => dirty = true,
                        WatchAction::Quit => break Ok(()),
                    },
                    Some(Ok(Event::Paste(text))) => {
                        state.handle_paste(&text);
                        dirty = true;
                    }
                    Some(Ok(Event::Resize(_, _))) => {
                        dirty = true;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        break Err(anyhow::Error::new(err).context("terminal input error"));
                    }
                    None => break Ok(()),
                }
            }
            _ = tick.tick() => {
                // 1 Hz refresh updates elapsed watch duration and peer age columns.
                dirty = true;
            }
        }
    };

    browser.shutdown();
    outcome
}

/// Scans for receivers using a styled single-line inline counter on TTYs, clearing when finished.
///
/// Falls back cleanly to [`discovery::discover_peers`] under [`Presentation::Static`] or
/// non-human output contracts (`--json`, `--quiet`).
///
/// # Errors
///
/// Returns an error if mDNS discovery fails or the user cancels with Ctrl+C.
pub async fn run_peers_inline_scan(
    duration: Duration,
    policy: &RuntimePolicy,
    width: usize,
) -> Result<Vec<Peer>> {
    if policy.output != OutputContract::Human || policy.presentation == Presentation::Static {
        return discovery::discover_peers(duration)
            .await
            .context("mDNS discovery failed");
    }

    let theme = Theme::from_policy(policy);
    let fallback_width = if width == 0 { 80 } else { width };
    let started = Instant::now();
    let mut browser = discovery::browse_peers().context("failed to start mDNS discovery")?;
    let mut peers: HashMap<[u8; 32], Peer> = HashMap::new();
    let mut progress = SingleLineProgress::new(io::stdout(), theme, started);
    let mut tick = tokio::time::interval(INLINE_TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let outcome = loop {
        let elapsed = Instant::now().saturating_duration_since(started);
        if elapsed >= duration {
            break Ok(());
        }
        let remaining = duration.saturating_sub(elapsed);

        tokio::select! {
            _ = crate::transfer::wait_for_termination_signal() => {
                break Err(anyhow::Error::new(TransferError::Cancelled));
            }
            _ = tokio::time::sleep(remaining) => {
                break Ok(());
            }
            maybe_discovery = browser.recv() => {
                match maybe_discovery {
                    Some(DiscoveryEvent::PeerUp(peer)) | Some(DiscoveryEvent::PeerUpdated(peer)) => {
                        peers.insert(peer.fingerprint, peer);
                    }
                    Some(DiscoveryEvent::PeerDown { fingerprint, .. }) => {
                        peers.remove(&fingerprint);
                    }
                    Some(DiscoveryEvent::Error(_)) => {}
                    None => break Ok(()),
                }
            }
            _ = tick.tick() => {
                let secs = Instant::now().saturating_duration_since(started).as_secs_f64();
                let current_width = crossterm::terminal::size()
                    .ok()
                    .map(|(cols, _)| usize::from(cols))
                    .filter(|&cols| cols > 0)
                    .unwrap_or(fallback_width);
                let label = format!(" Scanning local network{} ", theme.glyphs().ellipsis);
                let meta = format!(
                    "{} discovered {} {secs:.1}s",
                    peers.len(),
                    theme.glyphs().sep,
                );
                let _ = progress.render_styled_status(
                    &[
                        (theme.glyphs().active, Some(AnsiRole::Receive)),
                        (&label, Some(AnsiRole::Primary)),
                        (&meta, Some(AnsiRole::Secondary)),
                    ],
                    current_width,
                );
            }
        }
    };

    browser.shutdown();
    let _ = progress.clear();
    outcome?;

    let mut list: Vec<Peer> = peers.into_values().collect();
    list.sort_by_cached_key(|peer| (peer.name.to_lowercase(), peer.id.clone()));
    Ok(list)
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

    use super::{render_peers_watch, PeersWatchState, WatchAction};

    fn peer(name: &str, byte: u8, port: u16) -> Peer {
        let fingerprint = [byte; 32];
        Peer {
            id: hex::encode(&fingerprint[..6]),
            name: name.to_owned(),
            address: format!("192.168.1.50:{port}")
                .parse::<SocketAddr>()
                .unwrap_or_else(|_| unreachable!("valid static address")),
            fingerprint,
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
    fn watch_state_should_track_up_update_down_and_preserve_focus() {
        let start = Instant::now();
        let mut state = PeersWatchState::new(start);
        let beta = peer("Beta", 0xBB, 4002);
        let mut beta_moved = beta.clone();
        beta_moved.address = "192.168.1.60:4002"
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| unreachable!());
        let alpha = peer("Alpha", 0xAA, 4001);

        state.apply_discovery(DiscoveryEvent::PeerUp(beta.clone()), start);
        assert_eq!(state.focused_entry().map(|e| &e.peer), Some(&beta));

        // Alpha sorts before Beta, yet Beta remains focused by fingerprint.
        state.apply_discovery(
            DiscoveryEvent::PeerUp(alpha.clone()),
            start + Duration::from_secs(1),
        );
        assert_eq!(state.focused_entry().map(|e| &e.peer), Some(&beta));

        // Updating Beta refreshes address and last_updated without losing first_seen.
        state.apply_discovery(
            DiscoveryEvent::PeerUpdated(beta_moved.clone()),
            start + Duration::from_secs(5),
        );
        let focused = state.focused_entry().unwrap_or_else(|| unreachable!());
        assert_eq!(focused.peer.address, beta_moved.address);
        assert_eq!(focused.addr_str, "192.168.1.60:4002");
        assert_eq!(focused.first_seen, start);
        assert_eq!(focused.last_updated, start + Duration::from_secs(5));

        // Focused peer departure clears focus rather than jumping silently.
        state.apply_discovery(
            DiscoveryEvent::PeerDown {
                fingerprint: beta.fingerprint,
                id: beta.id,
            },
            start + Duration::from_secs(6),
        );
        assert!(state.focused_entry().is_none());
        assert_eq!(state.entries().len(), 1);
        assert_eq!(state.entries()[0].peer, alpha);
    }

    #[test]
    fn watch_state_should_filter_open_modal_and_ignore_releases() {
        let start = Instant::now();
        let mut state = PeersWatchState::new(start);
        state.apply_discovery(DiscoveryEvent::PeerUp(peer("Desk", 0x11, 4001)), start);

        let release_q = KeyEvent::new_with_kind(
            KeyCode::Char('q'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        );
        assert_eq!(state.handle_key(release_q), WatchAction::Continue);

        // Typing q/f inside filter appends instead of quitting or opening modal.
        assert_eq!(
            state.handle_key(key(KeyCode::Char('/'))),
            WatchAction::Continue
        );
        assert_eq!(
            state.handle_key(key(KeyCode::Char('d'))),
            WatchAction::Continue
        );
        assert_eq!(
            state.handle_key(key(KeyCode::Char('e'))),
            WatchAction::Continue
        );
        assert_eq!(state.filter(), "de");
        assert_eq!(state.handle_key(key(KeyCode::Enter)), WatchAction::Continue);
        assert!(!state.is_filter_focused());

        // Modal toggles on f when focused entry exists.
        assert_eq!(
            state.handle_key(key(KeyCode::Char('f'))),
            WatchAction::Continue
        );
        assert!(state.is_fingerprint_modal_open());
        assert_eq!(state.handle_key(key(KeyCode::Esc)), WatchAction::Continue);
        assert!(!state.is_fingerprint_modal_open());

        // First Esc clears filter; second Esc quits.
        assert_eq!(state.handle_key(key(KeyCode::Esc)), WatchAction::Continue);
        assert_eq!(state.filter(), "");
        assert_eq!(state.handle_key(key(KeyCode::Esc)), WatchAction::Quit);
    }

    #[test]
    fn render_peers_watch_should_label_discovered_and_keep_full_fingerprint_at_30x10() {
        let start = Instant::now();
        let mut state = PeersWatchState::new(start);
        let fp: [u8; 32] = std::array::from_fn(|i| (i * 3) as u8);
        state.apply_discovery(
            DiscoveryEvent::PeerUp(Peer {
                id: hex::encode(&fp[..6]),
                name: "Rogue\x1b[31m\u{202E}日本語".to_owned(),
                address: "192.168.1.50:4242"
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| unreachable!("valid static address")),
                fingerprint: fp,
            }),
            start,
        );
        let theme = Theme::new(ColorMode::Ansi, true);
        let now = start + Duration::from_secs(12);

        for (w, h) in [(120u16, 40u16), (80, 24), (30, 10), (20, 8)] {
            let mut terminal =
                Terminal::new(TestBackend::new(w, h)).unwrap_or_else(|_| unreachable!());
            let _ = terminal.draw(|frame| render_peers_watch(frame, &state, &theme, now));
            let text = buffer_text(&terminal);
            assert!(!text.contains('\x1b'), "ESC leaked at {w}x{h}");
            assert!(!text.contains('\u{202E}'), "bidi leaked at {w}x{h}");
            assert!(
                !text.to_ascii_lowercase().contains("online"),
                "must not say online"
            );
            assert!(
                text.contains("discovered"),
                "missing discovered label at {w}x{h}"
            );
        }

        // Verify browser disconnect notice persists across focus changes.
        state.apply_discovery(
            DiscoveryEvent::PeerUp(peer("Second", 0x99, 4243)),
            start + Duration::from_secs(2),
        );
        state.mark_browser_disconnected();
        let _ = state.handle_key(key(KeyCode::Down));
        assert!(state.browser_notice().is_some());

        // Render unclipped 64-hex fingerprint modal across sizes for the focused peer (`Second`).
        let _ = state.handle_key(key(KeyCode::Char('f')));
        let expected_hex = hex::encode([0x99; 32]);
        for (w, h) in [(120u16, 40u16), (80, 24), (30, 10), (20, 8), (14, 6)] {
            let mut terminal =
                Terminal::new(TestBackend::new(w, h)).unwrap_or_else(|_| unreachable!());
            let _ = terminal.draw(|frame| render_peers_watch(frame, &state, &theme, now));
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
                assert!(text.contains("Resize"));
            }
        }
    }
}
