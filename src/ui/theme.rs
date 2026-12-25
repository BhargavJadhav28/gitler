//! Adaptive semantic theme, Unicode/ASCII glyph sets, keycaps, hairlines, and ANSI styling.
//!
//! Uses `Color::Reset` backgrounds for regular text and adapts truecolor foregrounds (and
//! selection tints on known dark/light polarity) without hardcoding near-white text or
//! low-contrast `DarkGray` labels.

use std::borrow::Cow;

use ratatui::{
    style::{Color, Modifier, Style},
    symbols,
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Padding},
};
use unicode_width::UnicodeWidthStr;

use super::policy::{ColorDepth, ColorMode, RuntimePolicy, ThemePolarity};

const ASCII_BORDER_SET: symbols::border::Set<'static> = symbols::border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

const SECONDARY_DARK: (u8, u8, u8) = (0x94, 0xA3, 0xB8);
const SECONDARY_LIGHT: (u8, u8, u8) = (0x64, 0x74, 0x8B);

const HAIRLINE_DARK: (u8, u8, u8) = (0x3B, 0x4D, 0x5E);
const HAIRLINE_LIGHT: (u8, u8, u8) = (0xCB, 0xD5, 0xE1);
const HAIRLINE_AUTO: (u8, u8, u8) = (0x64, 0x74, 0x8B);

const RECEIVE_DARK: (u8, u8, u8) = (0x5E, 0xEA, 0xD4);
const RECEIVE_LIGHT: (u8, u8, u8) = (0x0F, 0x76, 0x6E);
const RECEIVE_AUTO: (u8, u8, u8) = (0x0D, 0x94, 0x88);

const SEND_DARK: (u8, u8, u8) = (0xA5, 0xB4, 0xFC);
const SEND_LIGHT: (u8, u8, u8) = (0x4F, 0x46, 0xE5);
const SEND_AUTO: (u8, u8, u8) = (0x63, 0x66, 0xF1);

const SUCCESS_DARK: (u8, u8, u8) = (0x6E, 0xE7, 0xB7);
const SUCCESS_LIGHT: (u8, u8, u8) = (0x15, 0x80, 0x3D);
const SUCCESS_AUTO: (u8, u8, u8) = (0x05, 0x96, 0x69);

const WARNING_DARK: (u8, u8, u8) = (0xFB, 0xBF, 0x24);
const WARNING_LIGHT: (u8, u8, u8) = (0xB4, 0x53, 0x09);
const WARNING_AUTO: (u8, u8, u8) = (0xC2, 0x69, 0x0A);

const ERROR_DARK: (u8, u8, u8) = (0xFB, 0x71, 0x85);
const ERROR_LIGHT: (u8, u8, u8) = (0xBE, 0x12, 0x3C);
const ERROR_AUTO: (u8, u8, u8) = (0xE1, 0x1D, 0x48);

const SKY_DARK: (u8, u8, u8) = (0x38, 0xBD, 0xF8);
const SKY_LIGHT: (u8, u8, u8) = (0x02, 0x84, 0xC7);
const SKY_AUTO: (u8, u8, u8) = (0x02, 0x84, 0xC7);

const SELECTED_RECEIVE_BG_DARK: (u8, u8, u8) = (0x1A, 0x33, 0x38);
const SELECTED_SEND_BG_DARK: (u8, u8, u8) = (0x25, 0x24, 0x42);
const SELECTED_RECEIVE_BG_LIGHT: (u8, u8, u8) = (0xE0, 0xF4, 0xF0);
const SELECTED_SEND_BG_LIGHT: (u8, u8, u8) = (0xEC, 0xEB, 0xFE);

/// Semantic roles shared between Ratatui widgets and ANSI SGR static/inline output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnsiRole {
    /// Emphasized primary foreground text.
    Primary,
    /// Secondary muted foreground text.
    Secondary,
    /// Hairline dividers, borders, and empty progress tracks.
    Hairline,
    /// Inbound receive accent (sea-glass teal).
    Receive,
    /// Outbound send accent (soft periwinkle/indigo).
    Send,
    /// Semantic success accent (soft emerald).
    Success,
    /// Semantic warning accent (warm amber).
    Warning,
    /// Semantic error accent (muted coral).
    Error,
}

#[derive(Debug, Clone, Copy)]
enum ResolvedColor {
    Plain,
    BoldReset,
    DimReset,
    Rgb(u8, u8, u8),
    Ansi16 { ratatui: Color, sgr: &'static str },
}

/// Box-drawing, status icon, progress block, and sparkline glyphs for a rendering mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlyphSet {
    /// Top-left box corner.
    pub top_left: &'static str,
    /// Top-right box corner.
    pub top_right: &'static str,
    /// Bottom-left box corner.
    pub bottom_left: &'static str,
    /// Bottom-right box corner.
    pub bottom_right: &'static str,
    /// Horizontal box edge.
    pub horizontal: &'static str,
    /// Vertical box edge.
    pub vertical: &'static str,
    /// Success status icon.
    pub ok: &'static str,
    /// Error status icon.
    pub err: &'static str,
    /// Warning status icon.
    pub warn: &'static str,
    /// Active indicator icon.
    pub active: &'static str,
    /// Idle indicator icon.
    pub idle: &'static str,
    /// Upload / outgoing direction icon.
    pub up: &'static str,
    /// Download / incoming direction icon.
    pub down: &'static str,
    /// Selection pointer icon.
    pub pointer: &'static str,
    /// Inline metadata separator.
    pub sep: &'static str,
    /// Ellipsis string for cell-accurate truncation.
    pub ellipsis: &'static str,
    /// Fractional progress bar blocks from empty (`[0]`) to full (`[8]`).
    pub bar_blocks: [char; 9],
    /// Vertical sparkline bars from lowest (`[0]`) to highest (`[7]`).
    pub spark_blocks: [char; 8],
}

impl GlyphSet {
    /// Rounded Unicode glyph set for UTF-8 terminals.
    pub const UNICODE: Self = Self {
        top_left: "╭",
        top_right: "╮",
        bottom_left: "╰",
        bottom_right: "╯",
        horizontal: "─",
        vertical: "│",
        ok: "✓",
        err: "✕",
        warn: "!",
        active: "◉",
        idle: "○",
        up: "↑",
        down: "↓",
        pointer: "▸",
        sep: "·",
        ellipsis: "…",
        bar_blocks: [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'],
        spark_blocks: ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'],
    };

    /// Pure ASCII fallback glyph set.
    pub const ASCII: Self = Self {
        top_left: "+",
        top_right: "+",
        bottom_left: "+",
        bottom_right: "+",
        horizontal: "-",
        vertical: "|",
        ok: "+",
        err: "x",
        warn: "!",
        active: "*",
        idle: "o",
        up: "^",
        down: "v",
        pointer: ">",
        sep: "|",
        ellipsis: "...",
        bar_blocks: [' ', '.', ':', '-', '-', '=', '=', '#', '#'],
        spark_blocks: [' ', '.', ':', '-', '=', '+', '*', '#'],
    };

    /// Selects [`Self::UNICODE`] or [`Self::ASCII`].
    pub const fn for_unicode(unicode: bool) -> Self {
        if unicode {
            Self::UNICODE
        } else {
            Self::ASCII
        }
    }
}

/// Adaptive theme honoring [`ColorDepth`], [`ThemePolarity`], and Unicode capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    color_depth: ColorDepth,
    polarity: ThemePolarity,
    unicode: bool,
    glyphs: GlyphSet,
}

impl Theme {
    /// Creates a theme for the given [`ColorMode`] and Unicode settings using `Ansi16` / `Auto`.
    pub const fn new(color: ColorMode, unicode: bool) -> Self {
        let color_depth = match color {
            ColorMode::Ansi => ColorDepth::Ansi16,
            ColorMode::Plain => ColorDepth::None,
        };
        Self {
            color_depth,
            polarity: ThemePolarity::Auto,
            unicode,
            glyphs: GlyphSet::for_unicode(unicode),
        }
    }

    /// Creates a theme from a resolved [`RuntimePolicy`] using full color depth and polarity.
    pub const fn from_policy(policy: &RuntimePolicy) -> Self {
        Self {
            color_depth: policy.color_depth,
            polarity: policy.polarity,
            unicode: policy.unicode,
            glyphs: GlyphSet::for_unicode(policy.unicode),
        }
    }

    /// Returns whether Unicode glyphs are enabled.
    pub const fn unicode(&self) -> bool {
        self.unicode
    }

    /// Returns the active glyph set.
    pub const fn glyphs(&self) -> &GlyphSet {
        &self.glyphs
    }

    /// Base container style with reset foreground and background.
    pub fn base(&self) -> Style {
        match self.color_depth {
            ColorDepth::None => Style::default(),
            ColorDepth::Ansi16 | ColorDepth::TrueColor => {
                Style::default().fg(Color::Reset).bg(Color::Reset)
            }
        }
    }

    /// Primary emphasized text style.
    pub fn primary(&self) -> Style {
        self.style_for(AnsiRole::Primary)
    }

    /// Secondary muted text style that remains legible on both dark and light backgrounds.
    pub fn secondary(&self) -> Style {
        self.style_for(AnsiRole::Secondary)
    }

    /// Muted hairline style for rules, borders, and empty progress tracks.
    pub fn hairline(&self) -> Style {
        self.style_for(AnsiRole::Hairline)
    }

    /// Inbound receive accent style (sea-glass teal).
    pub fn receive(&self) -> Style {
        self.style_for(AnsiRole::Receive)
    }

    /// Emphasized inbound receive accent style.
    pub fn receive_bold(&self) -> Style {
        match self.color_depth {
            ColorDepth::None => Style::default(),
            ColorDepth::Ansi16 | ColorDepth::TrueColor => {
                self.receive().add_modifier(Modifier::BOLD)
            }
        }
    }

    /// Outbound send accent style (soft periwinkle/indigo).
    pub fn send(&self) -> Style {
        self.style_for(AnsiRole::Send)
    }

    /// Emphasized outbound send accent style.
    pub fn send_bold(&self) -> Style {
        match self.color_depth {
            ColorDepth::None => Style::default(),
            ColorDepth::Ansi16 | ColorDepth::TrueColor => self.send().add_modifier(Modifier::BOLD),
        }
    }

    /// Primary accent style aliasing [`Self::receive_bold`].
    pub fn accent(&self) -> Style {
        self.receive_bold()
    }

    /// Semantic success style (soft emerald).
    pub fn success(&self) -> Style {
        self.style_for(AnsiRole::Success)
    }

    /// Semantic warning style (warm amber).
    pub fn warning(&self) -> Style {
        self.style_for(AnsiRole::Warning)
    }

    /// Semantic error style (muted coral).
    pub fn error(&self) -> Style {
        self.style_for(AnsiRole::Error)
    }

    /// Highlighted row style for receive surfaces.
    pub fn selected_receive(&self) -> Style {
        self.selected_style(
            SELECTED_RECEIVE_BG_DARK,
            SELECTED_RECEIVE_BG_LIGHT,
            AnsiRole::Receive,
        )
    }

    /// Highlighted row style for send surfaces.
    pub fn selected_send(&self) -> Style {
        self.selected_style(
            SELECTED_SEND_BG_DARK,
            SELECTED_SEND_BG_LIGHT,
            AnsiRole::Send,
        )
    }

    /// Highlighted row/selection style aliasing [`Self::selected_receive`].
    #[cfg(test)]
    pub fn selected(&self) -> Style {
        self.selected_receive()
    }

    /// Deterministic curated crest color derived from `fingerprint[12] % 6`.
    pub fn sigil_style(&self, fingerprint: &[u8; 32]) -> Style {
        match fingerprint[12] % 6 {
            0 => self.receive(),
            1 => self.send(),
            2 => self.success(),
            3 => self.warning(),
            4 => self.resolved_to_style(self.resolve_triplet(
                SKY_DARK,
                SKY_LIGHT,
                SKY_AUTO,
                Color::Blue,
                "34",
            )),
            _ => self.error(),
        }
    }

    /// High-contrast style for keycap bindings in footer/action bars.
    pub fn keycap_key(&self) -> Style {
        match (self.color_depth, self.polarity) {
            (ColorDepth::None, _) => Style::default(),
            (ColorDepth::TrueColor, ThemePolarity::Dark) => Style::default()
                .fg(Color::Rgb(RECEIVE_DARK.0, RECEIVE_DARK.1, RECEIVE_DARK.2))
                .bg(Color::Rgb(0x1E, 0x29, 0x3B))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::TrueColor, ThemePolarity::Light) => Style::default()
                .fg(Color::Rgb(
                    RECEIVE_LIGHT.0,
                    RECEIVE_LIGHT.1,
                    RECEIVE_LIGHT.2,
                ))
                .bg(Color::Rgb(0xE2, 0xE8, 0xF0))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::TrueColor, ThemePolarity::Auto) | (ColorDepth::Ansi16, _) => {
                self.primary()
            }
        }
    }

    /// Style for keycap action descriptions paired with [`Self::keycap_key`].
    pub fn keycap_label(&self) -> Style {
        self.secondary()
    }

    /// Renders priority-ordered keycap hints within `max_cols`, dropping tail items cleanly.
    pub fn keycaps(&self, items: &[(&str, &str)], max_cols: usize) -> Line<'static> {
        let mut spans = Vec::new();
        let mut used = 0_usize;

        for (key, label) in items {
            let sep_width = if spans.is_empty() { 0 } else { 3 };
            let item_width = key.width().saturating_add(1).saturating_add(label.width());
            let next_used = used.saturating_add(sep_width).saturating_add(item_width);
            if next_used > max_cols {
                break;
            }
            if sep_width > 0 {
                spans.push(Span::styled("   ", self.base()));
            }
            spans.push(Span::styled((*key).to_owned(), self.keycap_key()));
            spans.push(Span::styled(format!(" {label}"), self.keycap_label()));
            used = next_used;
        }

        Line::from(spans)
    }

    /// Builds a horizontal hairline rule of `width` cells in [`Self::hairline`] style.
    pub fn hairline_rule(&self, width: usize) -> Line<'static> {
        Line::from(Span::styled(
            self.glyphs.horizontal.repeat(width),
            self.hairline(),
        ))
    }

    /// Builds a styled [`Span`].
    pub fn span<'a>(&self, text: impl Into<Cow<'a, str>>, style: Style) -> Span<'a> {
        Span::styled(text, style)
    }

    /// Builds a primary emphasized [`Span`].
    pub fn primary_span<'a>(&self, text: impl Into<Cow<'a, str>>) -> Span<'a> {
        self.span(text, self.primary())
    }

    /// Builds a secondary muted [`Span`].
    pub fn secondary_span<'a>(&self, text: impl Into<Cow<'a, str>>) -> Span<'a> {
        self.span(text, self.secondary())
    }

    /// Returns the border style matching Unicode capability.
    #[cfg(test)]
    pub const fn border_type(&self) -> BorderType {
        if self.unicode {
            BorderType::Rounded
        } else {
            BorderType::Plain
        }
    }

    /// Builds a bordered [`Block`] using `Color::Reset` backgrounds and hairline borders.
    pub fn block<'a>(&self, title: impl Into<Cow<'a, str>>) -> Block<'a> {
        let block = Block::default()
            .borders(Borders::ALL)
            .style(self.base())
            .border_style(self.hairline())
            .title_style(self.accent());
        let block = if self.unicode {
            block.border_type(BorderType::Rounded)
        } else {
            block.border_set(ASCII_BORDER_SET)
        };
        let title: Cow<'a, str> = title.into();
        if title.is_empty() {
            block
        } else {
            block.title(title)
        }
    }

    /// Builds a hairline-bordered [`Block`] with horizontal breathing room (`Padding::horizontal(1)`).
    pub fn padded_block<'a>(&self, title: impl Into<Cow<'a, str>>) -> Block<'a> {
        self.block(title).padding(Padding::horizontal(1))
    }

    /// Renders a smooth fractional progress bar of exactly `width` single-cell characters.
    ///
    /// Non-finite or negative ratios clamp to `0.0`; ratios above `1.0` clamp to `1.0`.
    /// For Ratatui widgets that should display a muted remaining track, prefer
    /// [`Self::progress_spans`].
    #[cfg(test)]
    pub fn progress_bar(&self, ratio: f64, width: usize) -> String {
        if width == 0 {
            return String::new();
        }
        let (full, rem) = progress_eighths(ratio, width);
        let mut out = String::with_capacity(width * 4);
        for _ in 0..full {
            out.push(self.glyphs.bar_blocks[8]);
        }
        if full < width {
            out.push(self.glyphs.bar_blocks[rem]);
            for _ in (full + 1)..width {
                out.push(self.glyphs.bar_blocks[0]);
            }
        }
        out
    }

    /// Renders a tracked progress bar with filled fractional blocks and a muted remaining track.
    ///
    /// Empty cells use `─` in Unicode mode and `-` in ASCII mode styled with [`Self::hairline`].
    pub fn progress_spans(
        &self,
        ratio: f64,
        width: usize,
        fill_style: Style,
    ) -> Vec<Span<'static>> {
        if width == 0 {
            return Vec::new();
        }
        let (full, rem) = progress_eighths(ratio, width);
        let mut filled = String::with_capacity(width * 4);
        for _ in 0..full {
            filled.push(self.glyphs.bar_blocks[8]);
        }
        let mut filled_cells = full;
        if full < width && rem > 0 {
            filled.push(self.glyphs.bar_blocks[rem]);
            filled_cells += 1;
        }
        let empty_cells = width.saturating_sub(filled_cells);

        let mut spans = Vec::with_capacity(2);
        if !filled.is_empty() {
            spans.push(Span::styled(filled, fill_style));
        }
        if empty_cells > 0 {
            let track_glyph = if self.unicode { "─" } else { "-" };
            spans.push(Span::styled(
                track_glyph.repeat(empty_cells),
                self.hairline(),
            ));
        }
        spans
    }

    /// Paints `text` with ANSI SGR sequences matching the Ratatui [`Theme`] for `role`.
    ///
    /// Returns `text` unchanged when `text` is empty or [`Self::color_depth`] is
    /// [`ColorDepth::None`].
    pub fn paint(&self, text: &str, role: AnsiRole) -> String {
        if text.is_empty() {
            return String::new();
        }
        match self.resolve_role(role) {
            ResolvedColor::Plain => text.to_owned(),
            ResolvedColor::BoldReset => format!("\x1b[1m{text}\x1b[0m"),
            ResolvedColor::DimReset => format!("\x1b[2m{text}\x1b[0m"),
            ResolvedColor::Rgb(r, g, b) => format!("\x1b[38;2;{r};{g};{b}m{text}\x1b[0m"),
            ResolvedColor::Ansi16 { sgr, .. } => format!("\x1b[{sgr}m{text}\x1b[0m"),
        }
    }

    /// Maps a sample `value` against `max` to a single sparkline glyph.
    #[cfg(test)]
    pub fn sparkline_bar(&self, value: u64, max: u64) -> char {
        if max == 0 || value == 0 {
            return self.glyphs.spark_blocks[0];
        }
        let ratio = (value.min(max) as f64) / (max as f64);
        let idx = ((ratio * 7.0).round() as usize).min(7);
        self.glyphs.spark_blocks[idx]
    }

    fn style_for(&self, role: AnsiRole) -> Style {
        self.resolved_to_style(self.resolve_role(role))
    }

    fn selected_style(
        &self,
        dark_bg: (u8, u8, u8),
        light_bg: (u8, u8, u8),
        fallback_role: AnsiRole,
    ) -> Style {
        match (self.color_depth, self.polarity) {
            (ColorDepth::None, _) => Style::default(),
            (ColorDepth::TrueColor, ThemePolarity::Dark) => Style::default()
                .fg(Color::Reset)
                .bg(Color::Rgb(dark_bg.0, dark_bg.1, dark_bg.2))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::TrueColor, ThemePolarity::Light) => Style::default()
                .fg(Color::Reset)
                .bg(Color::Rgb(light_bg.0, light_bg.1, light_bg.2))
                .add_modifier(Modifier::BOLD),
            (ColorDepth::TrueColor, ThemePolarity::Auto) | (ColorDepth::Ansi16, _) => {
                self.style_for(fallback_role).add_modifier(Modifier::BOLD)
            }
        }
    }

    fn resolved_to_style(&self, resolved: ResolvedColor) -> Style {
        match resolved {
            ResolvedColor::Plain => Style::default(),
            ResolvedColor::BoldReset => Style::default()
                .fg(Color::Reset)
                .bg(Color::Reset)
                .add_modifier(Modifier::BOLD),
            ResolvedColor::DimReset => Style::default()
                .fg(Color::Reset)
                .bg(Color::Reset)
                .add_modifier(Modifier::DIM),
            ResolvedColor::Rgb(r, g, b) => {
                Style::default().fg(Color::Rgb(r, g, b)).bg(Color::Reset)
            }
            ResolvedColor::Ansi16 { ratatui, .. } => Style::default().fg(ratatui).bg(Color::Reset),
        }
    }

    fn resolve_role(&self, role: AnsiRole) -> ResolvedColor {
        match self.color_depth {
            ColorDepth::None => ResolvedColor::Plain,
            ColorDepth::Ansi16 | ColorDepth::TrueColor => match role {
                AnsiRole::Primary => ResolvedColor::BoldReset,
                AnsiRole::Secondary => match (self.color_depth, self.polarity) {
                    (ColorDepth::TrueColor, ThemePolarity::Dark) => {
                        ResolvedColor::Rgb(SECONDARY_DARK.0, SECONDARY_DARK.1, SECONDARY_DARK.2)
                    }
                    (ColorDepth::TrueColor, ThemePolarity::Light) => {
                        ResolvedColor::Rgb(SECONDARY_LIGHT.0, SECONDARY_LIGHT.1, SECONDARY_LIGHT.2)
                    }
                    _ => ResolvedColor::DimReset,
                },
                AnsiRole::Hairline => match (self.color_depth, self.polarity) {
                    (ColorDepth::TrueColor, ThemePolarity::Dark) => {
                        ResolvedColor::Rgb(HAIRLINE_DARK.0, HAIRLINE_DARK.1, HAIRLINE_DARK.2)
                    }
                    (ColorDepth::TrueColor, ThemePolarity::Light) => {
                        ResolvedColor::Rgb(HAIRLINE_LIGHT.0, HAIRLINE_LIGHT.1, HAIRLINE_LIGHT.2)
                    }
                    (ColorDepth::TrueColor, ThemePolarity::Auto) => {
                        ResolvedColor::Rgb(HAIRLINE_AUTO.0, HAIRLINE_AUTO.1, HAIRLINE_AUTO.2)
                    }
                    _ => ResolvedColor::DimReset,
                },
                AnsiRole::Receive => self.resolve_triplet(
                    RECEIVE_DARK,
                    RECEIVE_LIGHT,
                    RECEIVE_AUTO,
                    Color::Cyan,
                    "36",
                ),
                AnsiRole::Send => {
                    self.resolve_triplet(SEND_DARK, SEND_LIGHT, SEND_AUTO, Color::Magenta, "35")
                }
                AnsiRole::Success => self.resolve_triplet(
                    SUCCESS_DARK,
                    SUCCESS_LIGHT,
                    SUCCESS_AUTO,
                    Color::Green,
                    "32",
                ),
                AnsiRole::Warning => self.resolve_triplet(
                    WARNING_DARK,
                    WARNING_LIGHT,
                    WARNING_AUTO,
                    Color::Yellow,
                    "33",
                ),
                AnsiRole::Error => {
                    self.resolve_triplet(ERROR_DARK, ERROR_LIGHT, ERROR_AUTO, Color::Red, "31")
                }
            },
        }
    }

    fn resolve_triplet(
        &self,
        dark: (u8, u8, u8),
        light: (u8, u8, u8),
        auto: (u8, u8, u8),
        ansi16: Color,
        sgr16: &'static str,
    ) -> ResolvedColor {
        match (self.color_depth, self.polarity) {
            (ColorDepth::None, _) => ResolvedColor::Plain,
            (ColorDepth::TrueColor, ThemePolarity::Dark) => {
                ResolvedColor::Rgb(dark.0, dark.1, dark.2)
            }
            (ColorDepth::TrueColor, ThemePolarity::Light) => {
                ResolvedColor::Rgb(light.0, light.1, light.2)
            }
            (ColorDepth::TrueColor, ThemePolarity::Auto) => {
                ResolvedColor::Rgb(auto.0, auto.1, auto.2)
            }
            (ColorDepth::Ansi16, _) => ResolvedColor::Ansi16 {
                ratatui: ansi16,
                sgr: sgr16,
            },
        }
    }
}

fn progress_eighths(ratio: f64, width: usize) -> (usize, usize) {
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let max_eighths = width.saturating_mul(8);
    let filled_eighths = ((clamped * max_eighths as f64).round() as usize).min(max_eighths);
    (filled_eighths / 8, filled_eighths % 8)
}

#[cfg(test)]
mod tests {
    use ratatui::{
        style::{Color, Modifier, Style},
        widgets::BorderType,
    };
    use unicode_width::UnicodeWidthStr;

    use super::{AnsiRole, GlyphSet, Theme};
    use crate::ui::policy::{
        ColorDepth, ColorMode, Interaction, OutputContract, Presentation, RuntimePolicy,
        ThemePolarity,
    };

    fn policy_with(
        color_depth: ColorDepth,
        polarity: ThemePolarity,
        unicode: bool,
    ) -> RuntimePolicy {
        let color = if color_depth == ColorDepth::None {
            ColorMode::Plain
        } else {
            ColorMode::Ansi
        };
        RuntimePolicy {
            output: OutputContract::Human,
            presentation: Presentation::Fullscreen,
            interaction: Interaction::RawKeyboard,
            color,
            color_depth,
            polarity,
            prompt_on_stderr: false,
            unicode,
            osc52_allowed: false,
        }
    }

    #[test]
    fn ansi_theme_should_only_use_reset_background_and_avoid_dark_gray() {
        let theme = Theme::new(ColorMode::Ansi, true);
        let styles = [
            theme.base(),
            theme.primary(),
            theme.secondary(),
            theme.hairline(),
            theme.receive(),
            theme.send(),
            theme.accent(),
            theme.success(),
            theme.warning(),
            theme.error(),
            theme.selected(),
            theme.selected_send(),
            theme.keycap_key(),
        ];
        for style in styles {
            assert_eq!(style.bg, Some(Color::Reset));
            assert_ne!(style.fg, Some(Color::DarkGray));
        }
        assert!(theme.secondary().add_modifier.contains(Modifier::DIM));
        assert_eq!(theme.accent().fg, Some(Color::Cyan));
        assert_eq!(theme.send().fg, Some(Color::Magenta));
        assert_eq!(theme.border_type(), BorderType::Rounded);
    }

    #[test]
    fn truecolor_themes_should_match_dark_light_and_auto_palettes() {
        let dark = Theme::from_policy(&policy_with(
            ColorDepth::TrueColor,
            ThemePolarity::Dark,
            true,
        ));
        assert_eq!(dark.secondary().fg, Some(Color::Rgb(0x94, 0xA3, 0xB8)));
        assert_eq!(dark.hairline().fg, Some(Color::Rgb(0x3B, 0x4D, 0x5E)));
        assert_eq!(dark.receive().fg, Some(Color::Rgb(0x5E, 0xEA, 0xD4)));
        assert_eq!(dark.send().fg, Some(Color::Rgb(0xA5, 0xB4, 0xFC)));
        assert_eq!(
            dark.selected_receive().bg,
            Some(Color::Rgb(0x1A, 0x33, 0x38))
        );
        assert_eq!(dark.selected_send().bg, Some(Color::Rgb(0x25, 0x24, 0x42)));
        assert_eq!(dark.selected_receive().fg, Some(Color::Reset));

        let light = Theme::from_policy(&policy_with(
            ColorDepth::TrueColor,
            ThemePolarity::Light,
            true,
        ));
        assert_eq!(light.secondary().fg, Some(Color::Rgb(0x64, 0x74, 0x8B)));
        assert_eq!(light.hairline().fg, Some(Color::Rgb(0xCB, 0xD5, 0xE1)));
        assert_eq!(light.receive().fg, Some(Color::Rgb(0x0F, 0x76, 0x6E)));
        assert_eq!(light.send().fg, Some(Color::Rgb(0x4F, 0x46, 0xE5)));
        assert_eq!(
            light.selected_receive().bg,
            Some(Color::Rgb(0xE0, 0xF4, 0xF0))
        );
        assert_eq!(light.selected_send().bg, Some(Color::Rgb(0xEC, 0xEB, 0xFE)));

        let auto = Theme::from_policy(&policy_with(
            ColorDepth::TrueColor,
            ThemePolarity::Auto,
            true,
        ));
        assert_eq!(auto.secondary().fg, Some(Color::Reset));
        assert!(auto.secondary().add_modifier.contains(Modifier::DIM));
        assert_eq!(auto.selected_receive().bg, Some(Color::Reset));
        assert_eq!(auto.selected_send().bg, Some(Color::Reset));
        assert_eq!(auto.receive().fg, Some(Color::Rgb(0x0D, 0x94, 0x88)));
        assert_eq!(auto.send().fg, Some(Color::Rgb(0x63, 0x66, 0xF1)));
        assert_eq!(auto.success().fg, Some(Color::Rgb(0x05, 0x96, 0x69)));
        assert_eq!(auto.warning().fg, Some(Color::Rgb(0xC2, 0x69, 0x0A)));
        assert_eq!(auto.error().fg, Some(Color::Rgb(0xE1, 0x1D, 0x48)));
        let mut sky_fp = [0u8; 32];
        sky_fp[12] = 4;
        assert_eq!(
            auto.sigil_style(&sky_fp).fg,
            Some(Color::Rgb(0x02, 0x84, 0xC7))
        );
    }

    #[test]
    fn plain_theme_should_emit_unstyled_defaults() {
        let theme = Theme::new(ColorMode::Plain, false);
        let styles = [
            theme.base(),
            theme.primary(),
            theme.secondary(),
            theme.hairline(),
            theme.receive(),
            theme.send(),
            theme.accent(),
            theme.success(),
            theme.warning(),
            theme.error(),
            theme.selected(),
            theme.selected_send(),
            theme.keycap_key(),
            theme.keycap_label(),
        ];
        for style in styles {
            assert_eq!(style, Style::default());
        }
        assert_eq!(theme.border_type(), BorderType::Plain);
        assert_eq!(theme.glyphs(), &GlyphSet::ASCII);
        assert_eq!(theme.paint("ok", AnsiRole::Success), "ok");
    }

    #[test]
    fn sigil_style_should_cover_six_deterministic_colors() {
        let theme = Theme::from_policy(&policy_with(
            ColorDepth::TrueColor,
            ThemePolarity::Dark,
            true,
        ));
        let mut distinct = std::collections::HashSet::new();
        for bucket in 0..6u8 {
            let mut fp = [0u8; 32];
            fp[12] = bucket;
            let style = theme.sigil_style(&fp);
            assert_eq!(style, theme.sigil_style(&fp));
            distinct.insert(style.fg);
        }
        assert_eq!(distinct.len(), 6);
    }

    #[test]
    fn keycaps_should_drop_tail_items_without_abbreviating() {
        let theme = Theme::new(ColorMode::Ansi, true);
        let items = [
            ("c", "Copy command"),
            ("f", "Fingerprint"),
            ("?", "Help"),
            ("q", "Quit"),
        ];
        let wide = theme.keycaps(&items, 80);
        let wide_text: String = wide.spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(
            wide_text,
            "c Copy command   f Fingerprint   ? Help   q Quit"
        );

        let narrow = theme.keycaps(&items, 32);
        let narrow_text: String = narrow.spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(narrow_text, "c Copy command   f Fingerprint");
        assert!(narrow_text.width() <= 32);
        assert!(!narrow_text.contains('['));
    }

    #[test]
    fn progress_bar_should_render_exact_width_and_clamp_edge_values() {
        let unicode_theme = Theme::new(ColorMode::Ansi, true);
        assert_eq!(unicode_theme.progress_bar(0.0, 0), "");
        assert_eq!(unicode_theme.progress_bar(-1.0, 4), "    ");
        assert_eq!(unicode_theme.progress_bar(f64::NAN, 4), "    ");
        assert_eq!(unicode_theme.progress_bar(1.0, 4), "████");
        assert_eq!(unicode_theme.progress_bar(2.5, 4), "████");
        assert_eq!(unicode_theme.progress_bar(0.5, 5).chars().count(), 5);
        assert_eq!(unicode_theme.progress_bar(0.5, 5), "██▌  ");

        let ascii_theme = Theme::new(ColorMode::Plain, false);
        let bar = ascii_theme.progress_bar(0.5, 5);
        assert_eq!(bar.chars().count(), 5);
        assert!(bar.is_ascii());
    }

    #[test]
    fn progress_spans_should_render_visible_muted_track() {
        let unicode_theme = Theme::new(ColorMode::Ansi, true);
        assert!(unicode_theme
            .progress_spans(0.5, 0, unicode_theme.receive())
            .is_empty());

        let half = unicode_theme.progress_spans(0.5, 5, unicode_theme.receive());
        assert_eq!(half.len(), 2);
        assert_eq!(half[0].content, "██▌");
        assert_eq!(half[0].style, unicode_theme.receive());
        assert_eq!(half[1].content, "──");
        assert_eq!(half[1].style, unicode_theme.hairline());

        let empty = unicode_theme.progress_spans(f64::NAN, 4, unicode_theme.send());
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].content, "────");
        assert_eq!(empty[0].style, unicode_theme.hairline());

        let full = unicode_theme.progress_spans(1.5, 4, unicode_theme.send());
        assert_eq!(full.len(), 1);
        assert_eq!(full[0].content, "████");
        assert_eq!(full[0].style, unicode_theme.send());

        let ascii_theme = Theme::new(ColorMode::Ansi, false);
        let ascii_empty = ascii_theme.progress_spans(0.0, 4, ascii_theme.receive());
        assert_eq!(ascii_empty.len(), 1);
        assert_eq!(ascii_empty[0].content, "----");
    }

    #[test]
    fn paint_should_match_color_depth_and_polarity() {
        let tc_dark = Theme::from_policy(&policy_with(
            ColorDepth::TrueColor,
            ThemePolarity::Dark,
            true,
        ));
        assert_eq!(
            tc_dark.paint("hi", AnsiRole::Receive),
            "\x1b[38;2;94;234;212mhi\x1b[0m"
        );
        assert_eq!(tc_dark.paint("", AnsiRole::Receive), "");

        let ansi16 = Theme::new(ColorMode::Ansi, true);
        assert_eq!(ansi16.paint("hi", AnsiRole::Receive), "\x1b[36mhi\x1b[0m");
        assert_eq!(ansi16.paint("hi", AnsiRole::Send), "\x1b[35mhi\x1b[0m");
        assert_eq!(ansi16.paint("hi", AnsiRole::Hairline), "\x1b[2mhi\x1b[0m");
    }

    #[test]
    fn hairline_rule_and_padded_block_should_honor_glyph_mode() {
        let unicode_theme = Theme::new(ColorMode::Ansi, true);
        assert_eq!(unicode_theme.hairline_rule(3).spans[0].content, "───");
        let _ = unicode_theme.padded_block(" Title ");

        let ascii_theme = Theme::new(ColorMode::Plain, false);
        assert_eq!(ascii_theme.hairline_rule(3).spans[0].content, "---");
    }

    #[test]
    fn sparkline_bar_should_scale_from_min_to_max() {
        let theme = Theme::new(ColorMode::Ansi, true);
        assert_eq!(theme.sparkline_bar(0, 0), '▁');
        assert_eq!(theme.sparkline_bar(0, 100), '▁');
        assert_eq!(theme.sparkline_bar(100, 100), '█');
        assert_eq!(theme.sparkline_bar(200, 100), '█');
    }
}
