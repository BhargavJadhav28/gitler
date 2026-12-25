//! Terminal presentation, machine-readable output, approval broker, and interactive views.
//!
//! Core policy, sanitization, identity aids, telemetry, tracing routing, approval line fallback,
//! and machine-readable JSON/NDJSON formatters stay available even when the `tui` feature is
//! disabled. Interactive Ratatui/Crossterm views compile only with `feature = "tui"`.

pub mod approval;
pub mod identity;
pub mod machine;
pub mod policy;
pub mod sanitize;
pub mod telemetry;
pub mod tracing_sink;

#[cfg(feature = "tui")]
pub mod inline;
#[cfg(feature = "tui")]
pub mod manifest_inspector;
#[cfg(feature = "tui")]
pub mod peers_ui;
#[cfg(feature = "tui")]
pub mod receive_ui;
#[cfg(feature = "tui")]
pub mod send_ui;
#[cfg(feature = "tui")]
pub mod static_views;
#[cfg(feature = "tui")]
pub mod terminal;
#[cfg(feature = "tui")]
pub mod theme;
