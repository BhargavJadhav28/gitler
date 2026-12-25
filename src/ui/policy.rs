//! Orthogonal three-axis runtime policy resolution for CLI and TUI surfaces.
//!
//! Separates *what* is emitted ([`OutputContract`]), *how* it is drawn ([`Presentation`]), and
//! *whether* interactive input is permitted ([`Interaction`]) so flags like `--json` or pipes
//! never accidentally enter fullscreen mode or emit stray ANSI sequences on stdout.

use std::io::{self, IsTerminal};

/// Machine/human contract for stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputContract {
    /// Human-readable output.
    Human,
    /// Structured JSON output on stdout; no decorative prose or ANSI escapes.
    Json,
    /// Minimal output; suppresses decorative progress chrome.
    Quiet,
}

/// Terminal rendering surface mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presentation {
    /// Append-only plain lines with no cursor manipulation or alternate screen.
    Static,
    /// Transient inline rendering in the main terminal buffer.
    Inline,
    /// Alternate-screen fullscreen dashboard.
    Fullscreen,
}

/// Interactive input strategy available to the active command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interaction {
    /// No interactive input is available or needed; prompts must not auto-accept.
    Unavailable,
    /// Line-oriented prompt on stdin (directed to stderr when stdout carries JSON/quiet output
    /// or is redirected).
    LineOriented,
    /// Raw keyboard event stream inside an active terminal view.
    RawKeyboard,
}

/// Terminal color capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    /// Emit ANSI SGR color and emphasis sequences.
    Ansi,
    /// Emit strictly unstyled text with no ANSI color codes.
    Plain,
}

/// Terminal color depth derived from [`ColorMode`] and terminal capability hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDepth {
    /// No ANSI color or emphasis sequences emitted.
    None,
    /// Classic 16-color ANSI palette with conservative modifiers.
    Ansi16,
    /// 24-bit RGB truecolor SGR escape sequences.
    TrueColor,
}

/// Hint for terminal background polarity without issuing blocking OSC queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemePolarity {
    /// Unknown polarity; choose colors that remain legible on both dark and light backgrounds.
    Auto,
    /// Dark terminal background.
    Dark,
    /// Light terminal background.
    Light,
}

/// Command shape driving policy resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandSurface {
    /// `gitler doctor` diagnostics report.
    Doctor,
    /// `gitler peers` discovery listing or live watch dashboard.
    Peers {
        /// Whether live watch mode was requested.
        watch: bool,
    },
    /// `gitler send` transfer or dry-run manifest summary.
    Send {
        /// Whether `--dry-run` was requested.
        dry_run: bool,
        /// Whether an explicit direct target (`--addr` + `--fingerprint`) bypassed peer selection.
        direct_target: bool,
    },
    /// `gitler receive` listener.
    Receive {
        /// Whether `--once` exits after a single transfer.
        once: bool,
        /// Whether `--accept-all` skips interactive approval.
        accept_all: bool,
    },
}

/// Snapshot of environment variables relevant to terminal presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvSnapshot {
    /// `NO_COLOR` is set and non-empty.
    pub no_color: bool,
    /// `CLICOLOR=0` is set.
    pub clicolor_zero: bool,
    /// `CLICOLOR_FORCE` is set to a non-empty value other than `"0"`.
    pub clicolor_force: bool,
    /// `TERM` is set to `"dumb"` (case-insensitive).
    pub term_dumb: bool,
    /// `GITLER_PLAIN` is set to a truthy value.
    pub gitler_plain: bool,
    /// Active locale indicates UTF-8 (or no locale variable is set).
    pub utf8_locale: bool,
    /// Running inside `tmux` or GNU `screen`.
    pub in_tmux_or_screen: bool,
    /// Terminal advertises 24-bit RGB truecolor support.
    pub colorterm_truecolor: bool,
    /// Background polarity hint resolved from `GITLER_THEME` or `COLORFGBG`.
    pub polarity: ThemePolarity,
}

impl EnvSnapshot {
    /// Reads terminal presentation environment variables from the current process.
    ///
    /// When none of `LC_ALL`, `LC_CTYPE`, or `LANG` are set, `utf8_locale` defaults to `true`
    /// so minimal container environments are not downgraded unexpectedly. Polarity detection
    /// reads only environment variables and never issues blocking terminal escape queries.
    pub fn from_env() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|val| !val.is_empty());
        let clicolor_zero = std::env::var("CLICOLOR").ok().as_deref() == Some("0");
        let clicolor_force = std::env::var("CLICOLOR_FORCE")
            .ok()
            .is_some_and(|val| !val.is_empty() && val != "0");
        let term = std::env::var("TERM").ok();
        let term_dumb = term
            .as_deref()
            .is_some_and(|val| val.eq_ignore_ascii_case("dumb"));
        let gitler_plain = std::env::var_os("GITLER_PLAIN").is_some_and(|val| {
            let text = val.to_string_lossy();
            !text.is_empty() && text != "0" && !text.eq_ignore_ascii_case("false")
        });
        let utf8_locale = detect_utf8_locale();
        let in_tmux = std::env::var_os("TMUX").is_some_and(|val| !val.is_empty());
        let term_multiplexer = term
            .as_deref()
            .is_some_and(|val| val.starts_with("tmux") || val.starts_with("screen"));
        let colorterm = std::env::var("COLORTERM").ok();
        let wt_session = std::env::var("WT_SESSION").ok();
        let term_program = std::env::var("TERM_PROGRAM").ok();
        let colorterm_truecolor = detect_truecolor(
            colorterm.as_deref(),
            wt_session.as_deref(),
            term_program.as_deref(),
        );
        let gitler_theme = std::env::var("GITLER_THEME").ok();
        let colorfgbg = std::env::var("COLORFGBG").ok();
        let polarity = detect_polarity(gitler_theme.as_deref(), colorfgbg.as_deref());

        Self {
            no_color,
            clicolor_zero,
            clicolor_force,
            term_dumb,
            gitler_plain,
            utf8_locale,
            in_tmux_or_screen: in_tmux || term_multiplexer,
            colorterm_truecolor,
            polarity,
        }
    }
}

fn detect_utf8_locale() -> bool {
    for key in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                let lower = value.to_ascii_lowercase();
                return lower.contains("utf-8") || lower.contains("utf8");
            }
        }
    }
    true
}

fn detect_truecolor(
    colorterm: Option<&str>,
    wt_session: Option<&str>,
    term_program: Option<&str>,
) -> bool {
    let colorterm_match = colorterm.is_some_and(|val| {
        let lower = val.to_ascii_lowercase();
        lower.contains("truecolor") || lower.contains("24bit")
    });
    let wt_match = wt_session.is_some_and(|val| !val.is_empty());
    let term_program_match = matches!(
        term_program,
        Some("WezTerm" | "Ghostty" | "iTerm.app" | "vscode")
    );
    colorterm_match || wt_match || term_program_match
}

fn detect_polarity(gitler_theme: Option<&str>, colorfgbg: Option<&str>) -> ThemePolarity {
    if let Some(value) = gitler_theme.map(str::trim) {
        if value.eq_ignore_ascii_case("dark") {
            return ThemePolarity::Dark;
        }
        if value.eq_ignore_ascii_case("light") {
            return ThemePolarity::Light;
        }
    }

    if let Some((_, bg_raw)) = colorfgbg.and_then(|val| val.rsplit_once(';')) {
        if let Ok(bg) = bg_raw.trim().parse::<u8>() {
            return if bg <= 6 || bg == 8 {
                ThemePolarity::Dark
            } else {
                ThemePolarity::Light
            };
        }
    }

    ThemePolarity::Auto
}

/// Snapshot of standard stream TTY status and terminal viewport dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtySnapshot {
    /// Whether stdin is connected to a terminal.
    pub stdin: bool,
    /// Whether stdout is connected to a terminal.
    pub stdout: bool,
    /// Whether stderr is connected to a terminal.
    pub stderr: bool,
    /// Terminal width in character columns (`0` when neither stdout nor stderr is a TTY).
    pub width: u16,
    /// Terminal height in character rows (`0` when neither stdout nor stderr is a TTY).
    pub height: u16,
}

impl TtySnapshot {
    /// Probes stdin, stdout, stderr, and terminal dimensions for the current process.
    pub fn detect() -> Self {
        let stdin = io::stdin().is_terminal();
        let stdout = io::stdout().is_terminal();
        let stderr = io::stderr().is_terminal();
        let (width, height) = if stdout || stderr {
            #[cfg(feature = "tui")]
            {
                crossterm::terminal::size().unwrap_or((80, 24))
            }
            #[cfg(not(feature = "tui"))]
            {
                (80, 24)
            }
        } else {
            (0, 0)
        };
        Self {
            stdin,
            stdout,
            stderr,
            width,
            height,
        }
    }
}

/// Resolved presentation, interaction, color, glyph, and clipboard policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimePolicy {
    /// Output contract for stdout.
    pub output: OutputContract,
    /// Rendering surface mode.
    pub presentation: Presentation,
    /// Interactive input mode.
    pub interaction: Interaction,
    /// ANSI vs plain styling.
    pub color: ColorMode,
    /// Effective color depth derived from `color` and terminal capabilities.
    pub color_depth: ColorDepth,
    /// Background polarity hint for adaptive color palettes.
    pub polarity: ThemePolarity,
    /// Whether line-oriented prompts must write to `stderr` instead of `stdout`.
    pub prompt_on_stderr: bool,
    /// Whether Unicode box drawing and icons are safe to emit.
    pub unicode: bool,
    /// Whether OSC 52 clipboard escape sequences are allowed.
    pub osc52_allowed: bool,
}

impl RuntimePolicy {
    /// Resolves the runtime policy purely from CLI flags, command surface, environment, and TTYs.
    ///
    /// Delegates to [`Self::resolve_with_tui_support`] using `cfg!(feature = "tui")`.
    pub fn resolve(
        surface: CommandSurface,
        json: bool,
        quiet: bool,
        plain_flag: bool,
        ascii_flag: bool,
        env: EnvSnapshot,
        tty: TtySnapshot,
    ) -> Self {
        Self::resolve_with_tui_support(
            surface,
            json,
            quiet,
            plain_flag,
            ascii_flag,
            env,
            tty,
            cfg!(feature = "tui"),
        )
    }

    /// Resolves the runtime policy with an explicit `tui_compiled` toggle for deterministic testing.
    ///
    /// `--json` takes precedence over `--quiet`, matching the CLI output contract. Unavailable
    /// interactive input always resolves to [`Interaction::Unavailable`] so callers never
    /// auto-accept untrusted incoming transfers or write prompts into redirected files.
    #[expect(
        clippy::too_many_arguments,
        reason = "policy resolution takes orthogonal CLI flags, environment, TTY, and feature snapshots directly without a single-use wrapper struct"
    )]
    pub fn resolve_with_tui_support(
        surface: CommandSurface,
        json: bool,
        quiet: bool,
        plain_flag: bool,
        ascii_flag: bool,
        env: EnvSnapshot,
        tty: TtySnapshot,
        tui_compiled: bool,
    ) -> Self {
        let output = if json {
            OutputContract::Json
        } else if quiet {
            OutputContract::Quiet
        } else {
            OutputContract::Human
        };

        let force_static =
            plain_flag || env.gitler_plain || env.term_dumb || !tty.stdout || !tui_compiled;
        let color = if output != OutputContract::Human
            || plain_flag
            || env.gitler_plain
            || env.no_color
            || env.clicolor_zero
            || env.term_dumb
            || (!tty.stdout && !env.clicolor_force)
        {
            ColorMode::Plain
        } else {
            ColorMode::Ansi
        };
        let color_depth = match color {
            ColorMode::Plain => ColorDepth::None,
            ColorMode::Ansi if env.colorterm_truecolor => ColorDepth::TrueColor,
            ColorMode::Ansi => ColorDepth::Ansi16,
        };
        let unicode = !(ascii_flag || env.term_dumb || !env.utf8_locale);
        let prompt_on_stderr = output != OutputContract::Human || !tty.stdout;

        let needs_line_prompt = matches!(
            surface,
            CommandSurface::Receive {
                accept_all: false,
                ..
            } | CommandSurface::Send {
                dry_run: false,
                direct_target: false,
            }
        );
        let visible_prompt_target = if output != OutputContract::Human {
            tty.stderr
        } else {
            tty.stdout || tty.stderr
        };
        let line_interaction = if needs_line_prompt && tty.stdin && visible_prompt_target {
            Interaction::LineOriented
        } else {
            Interaction::Unavailable
        };

        let (presentation, interaction) = if output != OutputContract::Human {
            (Presentation::Static, line_interaction)
        } else if matches!(
            surface,
            CommandSurface::Doctor | CommandSurface::Send { dry_run: true, .. }
        ) {
            (Presentation::Static, Interaction::Unavailable)
        } else if force_static {
            (Presentation::Static, line_interaction)
        } else {
            match surface {
                CommandSurface::Doctor | CommandSurface::Send { dry_run: true, .. } => {
                    (Presentation::Static, Interaction::Unavailable)
                }
                CommandSurface::Peers { watch: true } => {
                    if tty.stdin && tty.stdout {
                        (Presentation::Fullscreen, Interaction::RawKeyboard)
                    } else {
                        (Presentation::Static, Interaction::Unavailable)
                    }
                }
                CommandSurface::Peers { watch: false } => {
                    (Presentation::Inline, Interaction::Unavailable)
                }
                CommandSurface::Send { dry_run: false, .. } => {
                    let interaction = if tty.stdin && tty.stdout {
                        Interaction::RawKeyboard
                    } else {
                        Interaction::Unavailable
                    };
                    (Presentation::Inline, interaction)
                }
                CommandSurface::Receive {
                    once: true,
                    accept_all: true,
                } => (Presentation::Inline, Interaction::Unavailable),
                CommandSurface::Receive { once: false, .. }
                | CommandSurface::Receive {
                    once: true,
                    accept_all: false,
                } => {
                    if tty.stdin && tty.stdout {
                        (Presentation::Fullscreen, Interaction::RawKeyboard)
                    } else {
                        (Presentation::Static, line_interaction)
                    }
                }
            }
        };

        let osc52_allowed = output == OutputContract::Human
            && presentation == Presentation::Fullscreen
            && !env.term_dumb;

        Self {
            output,
            presentation,
            interaction,
            color,
            color_depth,
            polarity: env.polarity,
            prompt_on_stderr,
            unicode,
            osc52_allowed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        detect_polarity, detect_truecolor, ColorDepth, ColorMode, CommandSurface, EnvSnapshot,
        Interaction, OutputContract, Presentation, RuntimePolicy, ThemePolarity, TtySnapshot,
    };

    const ALL_SURFACES: [CommandSurface; 10] = [
        CommandSurface::Doctor,
        CommandSurface::Peers { watch: false },
        CommandSurface::Peers { watch: true },
        CommandSurface::Send {
            dry_run: true,
            direct_target: false,
        },
        CommandSurface::Send {
            dry_run: false,
            direct_target: false,
        },
        CommandSurface::Send {
            dry_run: false,
            direct_target: true,
        },
        CommandSurface::Receive {
            once: true,
            accept_all: true,
        },
        CommandSurface::Receive {
            once: true,
            accept_all: false,
        },
        CommandSurface::Receive {
            once: false,
            accept_all: true,
        },
        CommandSurface::Receive {
            once: false,
            accept_all: false,
        },
    ];

    fn rich_env() -> EnvSnapshot {
        EnvSnapshot {
            no_color: false,
            clicolor_zero: false,
            clicolor_force: false,
            term_dumb: false,
            gitler_plain: false,
            utf8_locale: true,
            in_tmux_or_screen: false,
            colorterm_truecolor: true,
            polarity: ThemePolarity::Auto,
        }
    }

    fn full_tty() -> TtySnapshot {
        TtySnapshot {
            stdin: true,
            stdout: true,
            stderr: true,
            width: 120,
            height: 40,
        }
    }

    fn needs_line_prompt(surface: CommandSurface) -> bool {
        matches!(
            surface,
            CommandSurface::Receive {
                accept_all: false,
                ..
            } | CommandSurface::Send {
                dry_run: false,
                direct_target: false,
            }
        )
    }

    #[test]
    fn resolve_should_hold_global_invariants_across_truth_table() {
        for tui_compiled in [false, true] {
            for surface in ALL_SURFACES {
                for json in [false, true] {
                    for quiet in [false, true] {
                        for plain in [false, true] {
                            for ascii in [false, true] {
                                for no_color in [false, true] {
                                    for term_dumb in [false, true] {
                                        for stdin in [false, true] {
                                            for stdout in [false, true] {
                                                for stderr in [false, true] {
                                                    let env = EnvSnapshot {
                                                        no_color,
                                                        term_dumb,
                                                        ..rich_env()
                                                    };
                                                    let tty = TtySnapshot {
                                                        stdin,
                                                        stdout,
                                                        stderr,
                                                        width: 80,
                                                        height: 24,
                                                    };
                                                    let policy =
                                                        RuntimePolicy::resolve_with_tui_support(
                                                            surface,
                                                            json,
                                                            quiet,
                                                            plain,
                                                            ascii,
                                                            env,
                                                            tty,
                                                            tui_compiled,
                                                        );

                                                    if json {
                                                        assert_eq!(
                                                            policy.output,
                                                            OutputContract::Json
                                                        );
                                                        assert_eq!(
                                                            policy.presentation,
                                                            Presentation::Static
                                                        );
                                                        assert_eq!(policy.color, ColorMode::Plain);
                                                        assert_eq!(
                                                            policy.color_depth,
                                                            ColorDepth::None
                                                        );
                                                        assert!(policy.prompt_on_stderr);
                                                        assert!(!policy.osc52_allowed);
                                                    } else if quiet {
                                                        assert_eq!(
                                                            policy.output,
                                                            OutputContract::Quiet
                                                        );
                                                        assert_eq!(
                                                            policy.presentation,
                                                            Presentation::Static
                                                        );
                                                        assert_eq!(policy.color, ColorMode::Plain);
                                                        assert_eq!(
                                                            policy.color_depth,
                                                            ColorDepth::None
                                                        );
                                                        assert!(policy.prompt_on_stderr);
                                                        assert!(!policy.osc52_allowed);
                                                    } else {
                                                        assert_eq!(
                                                            policy.output,
                                                            OutputContract::Human
                                                        );
                                                        assert_eq!(
                                                            policy.prompt_on_stderr,
                                                            !stdout
                                                        );
                                                    }

                                                    if !tui_compiled {
                                                        assert_eq!(
                                                            policy.presentation,
                                                            Presentation::Static
                                                        );
                                                        assert!(!policy.osc52_allowed);
                                                    }

                                                    if (json || quiet)
                                                        && needs_line_prompt(surface)
                                                        && stdin
                                                        && stderr
                                                    {
                                                        assert_eq!(
                                                            policy.interaction,
                                                            Interaction::LineOriented
                                                        );
                                                    } else if json || quiet {
                                                        assert_eq!(
                                                            policy.interaction,
                                                            Interaction::Unavailable
                                                        );
                                                    }

                                                    if !stdin || (!stdout && !stderr) {
                                                        assert_eq!(
                                                            policy.interaction,
                                                            Interaction::Unavailable
                                                        );
                                                    }

                                                    if plain || term_dumb || !stdout {
                                                        assert_eq!(
                                                            policy.presentation,
                                                            Presentation::Static
                                                        );
                                                        assert!(!policy.osc52_allowed);
                                                    }

                                                    if no_color || term_dumb || plain || !stdout {
                                                        assert_eq!(policy.color, ColorMode::Plain);
                                                        assert_eq!(
                                                            policy.color_depth,
                                                            ColorDepth::None
                                                        );
                                                    } else if policy.output == OutputContract::Human
                                                    {
                                                        assert_eq!(policy.color, ColorMode::Ansi);
                                                        assert_eq!(
                                                            policy.color_depth,
                                                            ColorDepth::TrueColor
                                                        );
                                                    }

                                                    if ascii || term_dumb {
                                                        assert!(!policy.unicode);
                                                    }

                                                    if policy.osc52_allowed {
                                                        assert_eq!(
                                                            policy.output,
                                                            OutputContract::Human
                                                        );
                                                        assert_eq!(
                                                            policy.presentation,
                                                            Presentation::Fullscreen
                                                        );
                                                        assert!(!term_dumb);
                                                        assert!(tui_compiled);
                                                    }

                                                    if matches!(
                                                        surface,
                                                        CommandSurface::Doctor
                                                            | CommandSurface::Send {
                                                                dry_run: true,
                                                                ..
                                                            }
                                                    ) {
                                                        assert_eq!(
                                                            policy.presentation,
                                                            Presentation::Static
                                                        );
                                                        assert_eq!(
                                                            policy.interaction,
                                                            Interaction::Unavailable
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn resolve_with_tui_disabled_should_allow_line_oriented_send_and_receive() {
        for surface in [
            CommandSurface::Send {
                dry_run: false,
                direct_target: false,
            },
            CommandSurface::Receive {
                once: true,
                accept_all: false,
            },
        ] {
            let policy = RuntimePolicy::resolve_with_tui_support(
                surface,
                false,
                false,
                false,
                false,
                rich_env(),
                full_tty(),
                false,
            );
            assert_eq!(policy.presentation, Presentation::Static);
            assert_eq!(policy.interaction, Interaction::LineOriented);
            assert!(!policy.prompt_on_stderr);
            assert!(!policy.osc52_allowed);
        }
    }

    #[test]
    fn resolve_should_route_redirected_human_prompts_to_stderr_or_unavailable() {
        let stderr_only = TtySnapshot {
            stdin: true,
            stdout: false,
            stderr: true,
            width: 80,
            height: 24,
        };
        let redirected = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Receive {
                once: true,
                accept_all: false,
            },
            false,
            false,
            false,
            false,
            rich_env(),
            stderr_only,
            true,
        );
        assert_eq!(redirected.presentation, Presentation::Static);
        assert_eq!(redirected.interaction, Interaction::LineOriented);
        assert!(redirected.prompt_on_stderr);

        let no_visible_output = TtySnapshot {
            stdin: true,
            stdout: false,
            stderr: false,
            width: 0,
            height: 0,
        };
        let blocked = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Send {
                dry_run: false,
                direct_target: false,
            },
            false,
            false,
            false,
            false,
            rich_env(),
            no_visible_output,
            true,
        );
        assert_eq!(blocked.presentation, Presentation::Static);
        assert_eq!(blocked.interaction, Interaction::Unavailable);
        assert!(blocked.prompt_on_stderr);
    }

    #[test]
    fn resolve_should_use_ansi16_when_truecolor_absent() {
        let policy = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Peers { watch: false },
            false,
            false,
            false,
            false,
            EnvSnapshot {
                colorterm_truecolor: false,
                ..rich_env()
            },
            full_tty(),
            true,
        );
        assert_eq!(policy.color, ColorMode::Ansi);
        assert_eq!(policy.color_depth, ColorDepth::Ansi16);
    }

    #[test]
    fn resolve_should_use_inline_for_auto_accepted_single_receive() {
        let policy = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Receive {
                once: true,
                accept_all: true,
            },
            false,
            false,
            false,
            false,
            rich_env(),
            full_tty(),
            true,
        );
        assert_eq!(policy.presentation, Presentation::Inline);
        assert_eq!(policy.interaction, Interaction::Unavailable);
        assert!(!policy.osc52_allowed);
    }

    #[test]
    fn resolve_should_use_fullscreen_for_interactive_single_receive() {
        let policy = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Receive {
                once: true,
                accept_all: false,
            },
            false,
            false,
            false,
            false,
            rich_env(),
            full_tty(),
            true,
        );
        assert_eq!(policy.presentation, Presentation::Fullscreen);
        assert_eq!(policy.interaction, Interaction::RawKeyboard);
        assert!(policy.osc52_allowed);
    }

    #[test]
    fn resolve_should_use_fullscreen_for_continuous_receive_and_watch_peers() {
        for surface in [
            CommandSurface::Receive {
                once: false,
                accept_all: true,
            },
            CommandSurface::Receive {
                once: false,
                accept_all: false,
            },
            CommandSurface::Peers { watch: true },
        ] {
            let policy = RuntimePolicy::resolve_with_tui_support(
                surface,
                false,
                false,
                false,
                false,
                rich_env(),
                full_tty(),
                true,
            );
            assert_eq!(policy.presentation, Presentation::Fullscreen);
            assert_eq!(policy.interaction, Interaction::RawKeyboard);
            assert!(policy.osc52_allowed);
        }
    }

    #[test]
    fn resolve_should_use_inline_with_raw_keyboard_for_send() {
        let policy = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Send {
                dry_run: false,
                direct_target: false,
            },
            false,
            false,
            false,
            false,
            rich_env(),
            full_tty(),
            true,
        );
        assert_eq!(policy.presentation, Presentation::Inline);
        assert_eq!(policy.interaction, Interaction::RawKeyboard);
        assert!(!policy.osc52_allowed);
    }

    #[test]
    fn resolve_should_honor_clicolor_force_only_for_human_non_plain_output() {
        let env = EnvSnapshot {
            clicolor_force: true,
            ..rich_env()
        };
        let piped = TtySnapshot {
            stdin: false,
            stdout: false,
            stderr: false,
            width: 0,
            height: 0,
        };
        let human = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Doctor,
            false,
            false,
            false,
            false,
            env,
            piped,
            true,
        );
        assert_eq!(human.color, ColorMode::Ansi);
        assert_eq!(human.color_depth, ColorDepth::TrueColor);
        assert_eq!(human.presentation, Presentation::Static);

        let json = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Doctor,
            true,
            false,
            false,
            false,
            env,
            piped,
            true,
        );
        assert_eq!(json.color, ColorMode::Plain);
        assert_eq!(json.color_depth, ColorDepth::None);
    }

    #[test]
    fn resolve_should_disable_color_for_clicolor_zero_and_gitler_plain() {
        let zero = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Peers { watch: false },
            false,
            false,
            false,
            false,
            EnvSnapshot {
                clicolor_zero: true,
                ..rich_env()
            },
            full_tty(),
            true,
        );
        assert_eq!(zero.color, ColorMode::Plain);
        assert_eq!(zero.color_depth, ColorDepth::None);
        assert_eq!(zero.presentation, Presentation::Inline);

        let plain_env = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Receive {
                once: false,
                accept_all: false,
            },
            false,
            false,
            false,
            false,
            EnvSnapshot {
                gitler_plain: true,
                ..rich_env()
            },
            full_tty(),
            true,
        );
        assert_eq!(plain_env.color, ColorMode::Plain);
        assert_eq!(plain_env.presentation, Presentation::Static);
        assert_eq!(plain_env.interaction, Interaction::LineOriented);
    }

    #[test]
    fn resolve_should_disable_unicode_when_locale_is_not_utf8() {
        let policy = RuntimePolicy::resolve_with_tui_support(
            CommandSurface::Doctor,
            false,
            false,
            false,
            false,
            EnvSnapshot {
                utf8_locale: false,
                ..rich_env()
            },
            full_tty(),
            true,
        );
        assert!(!policy.unicode);
    }

    #[test]
    fn detect_truecolor_should_recognize_supported_hints() {
        assert!(detect_truecolor(Some("TrueColor"), None, None));
        assert!(detect_truecolor(Some("24bit"), None, None));
        assert!(detect_truecolor(None, Some("abc-123"), None));
        assert!(!detect_truecolor(None, Some(""), None));
        for program in ["WezTerm", "Ghostty", "iTerm.app", "vscode"] {
            assert!(detect_truecolor(None, None, Some(program)));
        }
        assert!(!detect_truecolor(Some("ansi"), None, Some("xterm")));
    }

    #[test]
    fn detect_polarity_should_prefer_gitler_theme_then_colorfgbg() {
        assert_eq!(
            detect_polarity(Some("dark"), Some("0;15")),
            ThemePolarity::Dark
        );
        assert_eq!(
            detect_polarity(Some("LIGHT"), Some("15;0")),
            ThemePolarity::Light
        );
        assert_eq!(
            detect_polarity(Some("auto"), Some("15;0")),
            ThemePolarity::Dark
        );
        assert_eq!(detect_polarity(None, Some("15;8")), ThemePolarity::Dark);
        assert_eq!(detect_polarity(None, Some("0;7")), ThemePolarity::Light);
        assert_eq!(detect_polarity(None, Some("0;15")), ThemePolarity::Light);
        assert_eq!(
            detect_polarity(None, Some("15;default;0")),
            ThemePolarity::Dark
        );
        assert_eq!(detect_polarity(None, Some("invalid")), ThemePolarity::Auto);
        assert_eq!(detect_polarity(None, None), ThemePolarity::Auto);
    }
}
