//! Virtualized, memory-safe manifest inspector for large incoming transfers.
//!
//! Operates strictly on a shared immutable `Arc<[ManifestEntry]>` slice using an optional compact
//! index vector (`Option<Vec<u32>>`, where `None` means implicit original order `0..files.len()`)
//! so manifest strings are never cloned, no index vector is allocated until sorting or filtering,
//! and no nested folder trees are built. For manifests larger than [`SYNC_THRESHOLD`], sorting and
//! filtering execute cooperatively on a blocking worker thread and abort promptly whenever a newer
//! generation supersedes them or the inspector is dropped.

use std::{
    cmp::Ordering as CmpOrdering,
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use tokio::sync::oneshot;

use crate::protocol::ManifestEntry;

use super::sanitize::{
    has_suspicious_chars, is_suspicious_char, sanitize_for_inspection, sanitize_plain,
    truncate_path_preserve_ext, SanitizedInspection,
};

/// Manifest size threshold above which sort/filter work is offloaded asynchronously.
pub const SYNC_THRESHOLD: usize = 5_000;

const INITIAL_FULL_SUMMARY_LIMIT: usize = 50_000;
const SAMPLE_SUMMARY_LIMIT: usize = 50_000;
const MAX_TRACKED_EXTENSIONS: usize = 256;
const TOP_EXTENSIONS_LIMIT: usize = 5;
const MAX_EXTENSION_LABEL_BYTES: usize = 16;
const MAX_FILTER_CHARS: usize = 256;
const CANCEL_CHECK_INTERVAL: usize = 4_096;
const MERGE_SORT_BASE_RUN: usize = 64;
const PATH_SCROLL_STEP: usize = 8;

/// Ordering mode applied to visible manifest indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    /// Wire manifest order as declared by the sender.
    Original,
    /// Largest files first, breaking ties by original index.
    SizeDesc,
    /// Ascending lexicographical relative path, breaking ties by original index.
    PathAsc,
}

impl SortMode {
    /// Advances to the next sort mode in cycle order.
    pub const fn next(&self) -> Self {
        match self {
            Self::Original => Self::SizeDesc,
            Self::SizeDesc => Self::PathAsc,
            Self::PathAsc => Self::Original,
        }
    }

    /// Returns a compact human-readable label for the active sort mode.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::SizeDesc => "size desc",
            Self::PathAsc => "path asc",
        }
    }
}

/// Aggregated file count and total size for a bounded extension category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionSummary {
    /// Sanitized lowercase extension label (e.g. `".pdf"`, `"(no ext)"`, or `"other"`).
    pub label: String,
    /// Number of scanned files in this category.
    pub count: usize,
    /// Combined payload bytes for scanned files in this category.
    pub total_bytes: u64,
}

/// Virtualized view over an immutable transfer manifest.
#[derive(Debug)]
pub struct ManifestInspector {
    files: Arc<[ManifestEntry]>,
    total_bytes: u64,
    /// `None` represents implicit original order `0..files.len()` with zero index allocation.
    view_indices: Option<Vec<u32>>,
    sort_mode: SortMode,
    filter_query: String,
    filter_active: bool,
    selected: usize,
    scroll_offset: usize,
    path_scroll: usize,
    expanded_path_open: bool,
    expanded_path_scroll: usize,
    top_extensions: Vec<ExtensionSummary>,
    summary_is_sampled: bool,
    suspicious_count: usize,
    generation: Arc<AtomicU64>,
    pending_generation: u64,
    computing: bool,
}

impl Drop for ManifestInspector {
    fn drop(&mut self) {
        // Abort any in-flight sort/filter worker immediately when approval ends or cancels.
        self.generation.fetch_add(1, Ordering::AcqRel);
    }
}

impl ManifestInspector {
    /// Constructs an inspector backed by shared immutable `files`.
    ///
    /// Computes the top-5 extension summary over at most `50_000` leading entries so opening a
    /// million-file approval prompt never stalls the UI thread. Computes an exact
    /// `suspicious_count` across the full manifest using a fast printable-ASCII skip path.
    pub fn new(files: Arc<[ManifestEntry]>, total_bytes: u64) -> Self {
        let len = files.len();
        let summary_is_sampled = len > INITIAL_FULL_SUMMARY_LIMIT;
        let scan_limit = if summary_is_sampled {
            SAMPLE_SUMMARY_LIMIT
        } else {
            len
        };
        let top_extensions = summarize_extensions(&files, scan_limit);
        let suspicious_count = count_suspicious_paths(&files);

        Self {
            files,
            total_bytes,
            view_indices: None,
            sort_mode: SortMode::Original,
            filter_query: String::new(),
            filter_active: false,
            selected: 0,
            scroll_offset: 0,
            path_scroll: 0,
            expanded_path_open: false,
            expanded_path_scroll: 0,
            top_extensions,
            summary_is_sampled,
            suspicious_count,
            generation: Arc::new(AtomicU64::new(0)),
            pending_generation: 0,
            computing: false,
        }
    }

    /// Returns the total number of files in the underlying manifest.
    pub fn total_files(&self) -> usize {
        self.files.len()
    }

    /// Returns the number of files matching the active filter.
    pub fn filtered_len(&self) -> usize {
        match &self.view_indices {
            None => self.files.len(),
            Some(indices) => indices.len(),
        }
    }

    /// Returns the combined declared byte size of the entire transfer.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Returns the current [`SortMode`].
    pub fn sort_mode(&self) -> SortMode {
        self.sort_mode
    }

    /// Returns the active sanitized filter query string.
    pub fn filter_query(&self) -> &str {
        &self.filter_query
    }

    /// Returns `true` when keyboard input is currently captured by the filter box.
    pub fn filter_active(&self) -> bool {
        self.filter_active
    }

    /// Returns the currently highlighted position within the filtered view.
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Returns the horizontal character scroll offset for inspecting long selected paths.
    pub fn path_scroll(&self) -> usize {
        self.path_scroll
    }

    /// Returns `true` when the expanded full-path inspection view (`p`) is toggled open.
    pub fn expanded_path_open(&self) -> bool {
        self.expanded_path_open
    }

    /// Returns the vertical line scroll offset for the expanded full-path inspection view.
    pub fn expanded_path_scroll(&self) -> usize {
        self.expanded_path_scroll
    }

    /// Scrolls the expanded full-path inspection view down by `lines`.
    pub fn scroll_expanded_path_down(&mut self, lines: usize) {
        self.expanded_path_scroll = self.expanded_path_scroll.saturating_add(lines);
    }

    /// Scrolls the expanded full-path inspection view up by `lines`.
    pub fn scroll_expanded_path_up(&mut self, lines: usize) {
        self.expanded_path_scroll = self.expanded_path_scroll.saturating_sub(lines);
    }

    /// Sets the vertical line scroll offset for the expanded full-path inspection view.
    pub fn set_expanded_path_scroll(&mut self, line: usize) {
        self.expanded_path_scroll = line;
    }

    /// Toggles the expanded full-path inspection view, resetting its vertical scroll offset.
    pub fn toggle_expanded_path(&mut self) {
        self.expanded_path_open = !self.expanded_path_open;
        self.expanded_path_scroll = 0;
    }

    /// Closes the expanded full-path inspection view and resets its vertical scroll offset.
    pub fn close_expanded_path(&mut self) {
        self.expanded_path_open = false;
        self.expanded_path_scroll = 0;
    }

    /// Scrolls the selected path preview left by one step.
    pub fn scroll_path_left(&mut self) {
        self.path_scroll = self.path_scroll.saturating_sub(PATH_SCROLL_STEP);
    }

    /// Scrolls the selected path preview right by one step, clamped to the sanitized path length.
    pub fn scroll_path_right(&mut self) {
        let max_offset = self.selected_display_path().map_or(0, |inspected| {
            inspected.display.chars().count().saturating_sub(1)
        });
        self.path_scroll = self
            .path_scroll
            .saturating_add(PATH_SCROLL_STEP)
            .min(max_offset);
    }

    /// Resets horizontal and expanded vertical path scrolling back to `0`.
    pub fn reset_path_scroll(&mut self) {
        self.path_scroll = 0;
        self.expanded_path_scroll = 0;
    }

    /// Returns at most 5 aggregated extension categories.
    pub fn top_extensions(&self) -> &[ExtensionSummary] {
        &self.top_extensions
    }

    /// Returns `true` when extension summary stats came from a bounded prefix.
    pub fn summary_is_sampled(&self) -> bool {
        self.summary_is_sampled
    }

    /// Returns the exact count of entries across the full manifest containing suspicious characters.
    pub fn suspicious_count(&self) -> usize {
        self.suspicious_count
    }

    /// Returns `true` while an asynchronous sort/filter job is running for the latest generation.
    pub fn is_computing(&self) -> bool {
        self.computing
    }

    /// Returns the latest generation number issued by this inspector.
    #[cfg(test)]
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Recomputes `view_indices` synchronously on the calling thread.
    ///
    /// Intended for manifests at or below [`SYNC_THRESHOLD`] and deterministic unit tests.
    pub fn apply_sort_filter_sync(&mut self) {
        let gen = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.pending_generation = gen;
        self.computing = false;
        if let Some(view) =
            compute_view_indices(&self.files, self.sort_mode, &self.filter_query, None)
        {
            self.view_indices = view;
        }
        self.clamp_selection();
    }

    /// Rebuilds the view synchronously below [`SYNC_THRESHOLD`] (or when resetting to implicit
    /// original order) or spawns a cancellable worker.
    ///
    /// Returns `Some(rx)` when offloaded to `tokio::task::spawn_blocking`. The caller should pass
    /// the completed `(gen, indices)` pair to [`Self::apply_async_result`], which discards stale
    /// generations automatically.
    pub fn spawn_sort_filter(&mut self) -> Option<oneshot::Receiver<(u64, Option<Vec<u32>>)>> {
        if self.files.len() <= SYNC_THRESHOLD
            || (self.sort_mode == SortMode::Original && self.filter_query.trim().is_empty())
        {
            self.apply_sort_filter_sync();
            return None;
        }

        let my_gen = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.pending_generation = my_gen;
        self.computing = true;

        let files = Arc::clone(&self.files);
        let sort_mode = self.sort_mode;
        let query = self.filter_query.clone();
        let generation = Arc::clone(&self.generation);
        let (tx, rx) = oneshot::channel();

        tokio::task::spawn_blocking(move || {
            if let Some(view) =
                compute_view_indices(&files, sort_mode, &query, Some((&generation, my_gen)))
            {
                let _ = tx.send((my_gen, view));
            }
        });

        Some(rx)
    }

    /// Applies a background sort/filter result if and only if `gen` is still current.
    ///
    /// Returns `true` when the new view was installed and `false` when a stale result was ignored.
    pub fn apply_async_result(&mut self, gen: u64, indices: Option<Vec<u32>>) -> bool {
        if gen != self.pending_generation || gen != self.generation.load(Ordering::Acquire) {
            return false;
        }
        self.view_indices = indices;
        self.computing = false;
        self.clamp_selection();
        true
    }

    /// Moves selection up by one row.
    pub fn move_up(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
            self.reset_path_scroll();
            if self.selected < self.scroll_offset {
                self.scroll_offset = self.selected;
            }
        }
    }

    /// Moves selection down by one row.
    pub fn move_down(&mut self) {
        let len = self.filtered_len();
        if len > 0 && self.selected + 1 < len {
            self.selected += 1;
            self.reset_path_scroll();
        }
    }

    /// Moves selection up by `rows` entries.
    pub fn page_up(&mut self, rows: usize) {
        let prev = self.selected;
        let step = rows.max(1);
        self.selected = self.selected.saturating_sub(step);
        if self.selected != prev {
            self.reset_path_scroll();
        }
        if self.selected < self.scroll_offset {
            self.scroll_offset = self.selected;
        }
    }

    /// Moves selection down by `rows` entries.
    pub fn page_down(&mut self, rows: usize) {
        let len = self.filtered_len();
        let prev = self.selected;
        if len == 0 {
            self.selected = 0;
        } else {
            let step = rows.max(1);
            self.selected = self.selected.saturating_add(step).min(len - 1);
        }
        if self.selected != prev {
            self.reset_path_scroll();
        }
    }

    /// Moves selection to the first row.
    pub fn home(&mut self) {
        if self.selected != 0 {
            self.reset_path_scroll();
        }
        self.selected = 0;
        self.scroll_offset = 0;
    }

    /// Moves selection to the last row.
    pub fn end(&mut self) {
        let len = self.filtered_len();
        let next = len.saturating_sub(1);
        if self.selected != next {
            self.reset_path_scroll();
        }
        if len == 0 {
            self.selected = 0;
            self.scroll_offset = 0;
        } else {
            self.selected = next;
        }
    }

    /// Cycles [`SortMode`].
    ///
    /// Call [`Self::apply_sort_filter_sync`] or [`Self::spawn_sort_filter`] afterward to refresh
    /// the visible index slice.
    pub fn cycle_sort(&mut self) {
        self.sort_mode = self.sort_mode.next();
    }

    /// Enters interactive filter-input mode.
    pub fn enter_filter(&mut self) {
        self.filter_active = true;
    }

    /// Exits interactive filter-input mode while preserving the active query.
    pub fn exit_filter(&mut self) {
        self.filter_active = false;
    }

    /// Appends a single display-safe character to `filter_query`.
    ///
    /// Rejects escape, control, bidi, and invisible characters and enforces a 256-character cap.
    /// Call [`Self::apply_sort_filter_sync`] or [`Self::spawn_sort_filter`] afterward to refresh.
    pub fn push_filter_char(&mut self, ch: char) -> bool {
        if is_suspicious_char(ch) || self.filter_query.chars().count() >= MAX_FILTER_CHARS {
            return false;
        }
        self.filter_query.push(ch);
        true
    }

    /// Removes the last character from `filter_query`.
    ///
    /// Call [`Self::apply_sort_filter_sync`] or [`Self::spawn_sort_filter`] afterward to refresh.
    pub fn pop_filter_char(&mut self) -> bool {
        self.filter_query.pop().is_some()
    }

    /// Returns the currently highlighted [`ManifestEntry`], if any.
    pub fn selected_entry(&self) -> Option<&ManifestEntry> {
        let manifest_idx = self.manifest_index_at(self.selected)?;
        self.files.get(manifest_idx)
    }

    /// Returns the full inspection-sanitized path for the currently highlighted row.
    pub fn selected_display_path(&self) -> Option<SanitizedInspection> {
        self.selected_entry()
            .map(|entry| sanitize_for_inspection(&entry.path))
    }

    /// Sanitizes and truncates an entry path for display while preserving its extension.
    ///
    /// Returns `(display_path, had_suspicious)` so callers can render visible warning markers
    /// alongside spoofed filenames even when truncated to narrow widths.
    pub fn format_row_path(
        entry: &ManifestEntry,
        max_cols: usize,
        ellipsis: &str,
    ) -> (String, bool) {
        let inspected = sanitize_for_inspection(&entry.path);
        let truncated = truncate_path_preserve_ext(&inspected.display, max_cols, ellipsis);
        (truncated, inspected.had_suspicious)
    }

    /// Yields `(view_pos, manifest_idx, entry)` strictly for the visible slice starting at `scroll_offset`.
    #[cfg(test)]
    pub fn visible_rows(
        &self,
        height: usize,
    ) -> impl Iterator<Item = (usize, usize, &ManifestEntry)> {
        let total = self.filtered_len();
        let start = if height == 0 {
            total
        } else {
            self.scroll_offset.min(total)
        };
        let end = start.saturating_add(height).min(total);
        (start..end).filter_map(move |view_pos| {
            let manifest_idx = self.manifest_index_at(view_pos)?;
            self.files
                .get(manifest_idx)
                .map(|entry| (view_pos, manifest_idx, entry))
        })
    }

    /// Yields visible rows using a computed viewport offset that guarantees `selected` is shown.
    pub(crate) fn visible_rows_for_viewport(
        &self,
        height: usize,
    ) -> (usize, impl Iterator<Item = (usize, usize, &ManifestEntry)>) {
        let total = self.filtered_len();
        let offset = compute_scroll_offset(self.selected, self.scroll_offset, height);
        let start = if height == 0 {
            total
        } else {
            offset.min(total)
        };
        let end = start.saturating_add(height).min(total);
        let iter = (start..end).filter_map(move |view_pos| {
            let manifest_idx = self.manifest_index_at(view_pos)?;
            self.files
                .get(manifest_idx)
                .map(|entry| (view_pos, manifest_idx, entry))
        });
        (offset, iter)
    }

    fn manifest_index_at(&self, view_pos: usize) -> Option<usize> {
        match &self.view_indices {
            None => (view_pos < self.files.len()).then_some(view_pos),
            Some(indices) => indices.get(view_pos).map(|&idx| idx as usize),
        }
    }

    fn clamp_selection(&mut self) {
        let len = self.filtered_len();
        if len == 0 {
            if self.selected != 0 {
                self.reset_path_scroll();
            }
            self.selected = 0;
            self.scroll_offset = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
            self.scroll_offset = self.scroll_offset.min(self.selected);
            self.reset_path_scroll();
        }
    }
}

fn compute_scroll_offset(selected: usize, current_offset: usize, height: usize) -> usize {
    if height == 0 {
        return selected;
    }
    if selected < current_offset {
        selected
    } else if selected >= current_offset.saturating_add(height) {
        selected.saturating_add(1).saturating_sub(height)
    } else {
        current_offset
    }
}

fn count_suspicious_paths(files: &[ManifestEntry]) -> usize {
    let mut suspicious_count = 0_usize;
    for entry in files {
        if has_suspicious_chars(&entry.path) {
            suspicious_count = suspicious_count.saturating_add(1);
        }
    }
    suspicious_count
}

fn summarize_extensions(files: &[ManifestEntry], scan_limit: usize) -> Vec<ExtensionSummary> {
    let mut buckets: HashMap<String, (usize, u64)> = HashMap::new();
    let mut overflow = (0_usize, 0_u64);

    for entry in files.iter().take(scan_limit) {
        let label = extension_label(&entry.path);
        if let Some((count, bytes)) = buckets.get_mut(&label) {
            *count = count.saturating_add(1);
            *bytes = bytes.saturating_add(entry.size);
        } else if buckets.len() < MAX_TRACKED_EXTENSIONS {
            buckets.insert(label, (1, entry.size));
        } else {
            overflow.0 = overflow.0.saturating_add(1);
            overflow.1 = overflow.1.saturating_add(entry.size);
        }
    }

    let mut ranked: Vec<ExtensionSummary> = buckets
        .into_iter()
        .map(|(label, (count, total_bytes))| ExtensionSummary {
            label,
            count,
            total_bytes,
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.label.cmp(&b.label))
    });

    if ranked.len() > TOP_EXTENSIONS_LIMIT || overflow.0 > 0 {
        let keep = TOP_EXTENSIONS_LIMIT.saturating_sub(1);
        let mut other_count = overflow.0;
        let mut other_bytes = overflow.1;
        for extra in ranked.drain(keep.min(ranked.len())..) {
            other_count = other_count.saturating_add(extra.count);
            other_bytes = other_bytes.saturating_add(extra.total_bytes);
        }
        if other_count > 0 {
            ranked.push(ExtensionSummary {
                label: "other".to_owned(),
                count: other_count,
                total_bytes: other_bytes,
            });
        }
    }

    ranked
}

fn extension_label(path: &str) -> String {
    let filename = path.rsplit('/').next().unwrap_or(path);
    let Some(dot) = filename.rfind('.') else {
        return "(no ext)".to_owned();
    };
    if dot == 0 || dot + 1 >= filename.len() {
        return "(no ext)".to_owned();
    }
    let clean = sanitize_plain(&filename[dot..]).to_lowercase();
    if clean.len() <= 1 {
        return "(no ext)".to_owned();
    }
    if clean.len() <= MAX_EXTENSION_LABEL_BYTES {
        return clean;
    }
    let mut end = MAX_EXTENSION_LABEL_BYTES;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

fn is_cancelled(cancel: Option<(&AtomicU64, u64)>) -> bool {
    match cancel {
        Some((gen, expected)) => gen.load(Ordering::Relaxed) != expected,
        None => false,
    }
}

/// Returns `None` when cancelled (or if `files.len()` exceeds `u32::MAX`).
/// Returns `Some(None)` when the view represents implicit original order `0..files.len()`.
fn compute_view_indices(
    files: &[ManifestEntry],
    sort_mode: SortMode,
    filter_query: &str,
    cancel: Option<(&AtomicU64, u64)>,
) -> Option<Option<Vec<u32>>> {
    if files.len() > u32::MAX as usize {
        return None;
    }

    let trimmed = filter_query.trim();
    if trimmed.is_empty() && sort_mode == SortMode::Original {
        return Some(None);
    }

    let mut indices = if trimmed.is_empty() {
        let mut out = Vec::with_capacity(files.len());
        for idx in 0..files.len() {
            if idx % CANCEL_CHECK_INTERVAL == 0 && is_cancelled(cancel) {
                return None;
            }
            out.push(idx as u32);
        }
        out
    } else {
        let query_lower = trimmed.to_lowercase();
        let is_ascii = query_lower.is_ascii();
        let mut out = Vec::new();
        for (idx, entry) in files.iter().enumerate() {
            if idx % CANCEL_CHECK_INTERVAL == 0 && is_cancelled(cancel) {
                return None;
            }
            let matched = if is_ascii {
                contains_ascii_case_insensitive(&entry.path, &query_lower)
            } else {
                entry.path.to_lowercase().contains(&query_lower)
            };
            if matched {
                out.push(idx as u32);
            }
        }
        out
    };

    if is_cancelled(cancel) {
        return None;
    }

    match sort_mode {
        SortMode::Original => Some(Some(indices)),
        SortMode::SizeDesc => {
            sort_indices_cancellable(&mut indices, cancel, |&a, &b| {
                files[b as usize]
                    .size
                    .cmp(&files[a as usize].size)
                    .then_with(|| a.cmp(&b))
            })?;
            Some(Some(indices))
        }
        SortMode::PathAsc => {
            sort_indices_cancellable(&mut indices, cancel, |&a, &b| {
                files[a as usize]
                    .path
                    .cmp(&files[b as usize].path)
                    .then_with(|| a.cmp(&b))
            })?;
            Some(Some(indices))
        }
    }
}

fn sort_indices_cancellable<F>(
    indices: &mut Vec<u32>,
    cancel: Option<(&AtomicU64, u64)>,
    compare: F,
) -> Option<()>
where
    F: Fn(&u32, &u32) -> CmpOrdering,
{
    let len = indices.len();
    if cancel.is_none() || len <= CANCEL_CHECK_INTERVAL {
        indices.sort_unstable_by(compare);
        return Some(());
    }

    for (run_idx, chunk) in indices.chunks_mut(MERGE_SORT_BASE_RUN).enumerate() {
        if run_idx % 64 == 0 && is_cancelled(cancel) {
            return None;
        }
        chunk.sort_unstable_by(&compare);
    }

    let mut scratch = vec![0_u32; len];
    let mut width = MERGE_SORT_BASE_RUN;
    while width < len {
        let mut start = 0;
        let mut steps_since_check = 0_usize;
        while start < len {
            let mid = start.saturating_add(width).min(len);
            let end = start.saturating_add(width.saturating_mul(2)).min(len);

            let mut left = start;
            let mut right = mid;
            let mut dst = start;

            while left < mid && right < end {
                if steps_since_check >= CANCEL_CHECK_INTERVAL {
                    if is_cancelled(cancel) {
                        return None;
                    }
                    steps_since_check = 0;
                }
                if compare(&indices[left], &indices[right]) != CmpOrdering::Greater {
                    scratch[dst] = indices[left];
                    left += 1;
                } else {
                    scratch[dst] = indices[right];
                    right += 1;
                }
                dst += 1;
                steps_since_check += 1;
            }

            if left < mid {
                scratch[dst..end].copy_from_slice(&indices[left..mid]);
            } else if right < end {
                scratch[dst..end].copy_from_slice(&indices[right..end]);
            }

            start = end;
        }
        std::mem::swap(indices, &mut scratch);
        width = width.saturating_mul(2);
    }

    Some(())
}

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|window| {
        window
            .iter()
            .zip(n)
            .all(|(byte, target)| byte.to_ascii_lowercase() == *target)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{atomic::Ordering, Arc};

    use crate::protocol::ManifestEntry;

    use super::{compute_view_indices, ManifestInspector, SortMode, TOP_EXTENSIONS_LIMIT};

    #[test]
    fn inspector_should_handle_50k_manifest_sort_filter_and_virtualized_render() {
        let entries: Arc<[ManifestEntry]> = Arc::from(
            (0..50_000_usize)
                .map(|i| ManifestEntry {
                    path: if i % 100 == 0 {
                        format!("reports/2026/item-{i:05}.pdf")
                    } else {
                        format!("assets/bin/chunk-{i:05}.dat")
                    },
                    size: (i as u64) * 13 % 10_000_000,
                })
                .collect::<Vec<_>>(),
        );
        let total_bytes = entries
            .iter()
            .fold(0_u64, |acc, e| acc.saturating_add(e.size));
        let mut inspector = ManifestInspector::new(Arc::clone(&entries), total_bytes);

        assert_eq!(inspector.total_files(), 50_000);
        assert_eq!(inspector.filtered_len(), 50_000);
        assert!(inspector.view_indices.is_none());
        assert!(!inspector.summary_is_sampled());
        assert!(inspector.top_extensions().len() <= TOP_EXTENSIONS_LIMIT);

        inspector.cycle_sort();
        assert_eq!(inspector.sort_mode(), SortMode::SizeDesc);
        inspector.apply_sort_filter_sync();
        assert!(inspector.view_indices.is_some());

        let rows: Vec<_> = inspector.visible_rows(10).collect();
        assert_eq!(rows.len(), 10);
        for pair in rows.windows(2) {
            assert!(pair[0].2.size >= pair[1].2.size);
        }

        for ch in "REPORT".chars() {
            assert!(inspector.push_filter_char(ch));
        }
        inspector.apply_sort_filter_sync();
        assert_eq!(inspector.filtered_len(), 500);
        assert!(inspector
            .visible_rows(10)
            .all(|(_, _, e)| e.path.starts_with("reports/")));
    }

    #[test]
    fn cooperative_cancellation_should_abort_and_discard_stale_generation() {
        let entries: Arc<[ManifestEntry]> = Arc::from(
            (0..12_000_usize)
                .map(|i| ManifestEntry {
                    path: format!("dir/file-{i:05}.bin"),
                    size: (12_000 - i) as u64,
                })
                .collect::<Vec<_>>(),
        );
        let mut inspector = ManifestInspector::new(Arc::clone(&entries), 72_006_000);

        // Pre-cancelled token must abort immediately and return None.
        let gen_token = Arc::new(std::sync::atomic::AtomicU64::new(5));
        assert!(
            compute_view_indices(&entries, SortMode::SizeDesc, "", Some((&gen_token, 4))).is_none()
        );

        // Stale generation results must be discarded cleanly by apply_async_result.
        let stale_gen = inspector.current_generation();
        inspector.cycle_sort();
        inspector.apply_sort_filter_sync();
        let current_gen = inspector.current_generation();
        assert!(current_gen > stale_gen);
        assert!(!inspector.apply_async_result(stale_gen, Some(vec![0])));
        assert_eq!(inspector.filtered_len(), 12_000);
        assert_eq!(inspector.generation.load(Ordering::Relaxed), current_gen);

        // Dropping the inspector increments the generation token to cancel active workers.
        let token = Arc::clone(&inspector.generation);
        let before_drop = token.load(Ordering::Acquire);
        drop(inspector);
        assert!(token.load(Ordering::Acquire) > before_drop);
    }

    #[tokio::test]
    async fn spawn_sort_filter_should_complete_above_sync_threshold() {
        let entries: Arc<[ManifestEntry]> = Arc::from(
            (0..6_000_usize)
                .map(|i| ManifestEntry {
                    path: format!("files/item-{i:04}.txt"),
                    size: i as u64,
                })
                .collect::<Vec<_>>(),
        );
        let mut inspector = ManifestInspector::new(entries, 17_997_000);
        inspector.cycle_sort();
        assert_eq!(inspector.sort_mode(), SortMode::SizeDesc);

        let rx = inspector.spawn_sort_filter();
        assert!(rx.is_some());
        assert!(inspector.is_computing());

        let (gen, indices) = match rx {
            Some(rx) => rx.await.unwrap_or_else(|_| unreachable!()),
            None => unreachable!(),
        };
        assert!(inspector.apply_async_result(gen, indices));
        assert!(!inspector.is_computing());
        assert_eq!(inspector.selected_entry().map(|e| e.size), Some(5_999));

        // Cycling back to Original with an empty filter resets to implicit order without spawning.
        inspector.cycle_sort();
        inspector.cycle_sort();
        assert_eq!(inspector.sort_mode(), SortMode::Original);
        assert!(inspector.spawn_sort_filter().is_none());
        assert!(inspector.view_indices.is_none());
    }

    #[test]
    fn spoofed_filenames_should_not_visually_collide_and_should_flag_suspicious() {
        let spoofed = ManifestEntry {
            path: "invoice\u{202E}fdp.exe".to_owned(),
            size: 100,
        };
        let plain = ManifestEntry {
            path: "invoicefdp.exe".to_owned(),
            size: 100,
        };
        let (spoofed_display, spoofed_flag) = ManifestInspector::format_row_path(&spoofed, 40, "…");
        let (plain_display, plain_flag) = ManifestInspector::format_row_path(&plain, 40, "…");

        assert!(spoofed_flag);
        assert!(!plain_flag);
        assert!(spoofed_display.contains("[U+202E]"));
        assert_ne!(spoofed_display, plain_display);

        let inspector = ManifestInspector::new(Arc::from(vec![spoofed, plain]), 200);
        assert_eq!(inspector.suspicious_count(), 1);
    }

    #[test]
    fn suspicious_count_should_be_exact_beyond_extension_sample_limit() {
        let mut entries: Vec<ManifestEntry> = (0..55_001_usize)
            .map(|i| ManifestEntry {
                path: format!("clean/dir/file-{i:05}.txt"),
                size: 1,
            })
            .collect();
        entries[55_000].path = "evil\u{200B}.sh".to_owned();
        let inspector = ManifestInspector::new(Arc::from(entries), 55_001);
        assert!(inspector.summary_is_sampled());
        assert_eq!(inspector.suspicious_count(), 1);
    }

    #[test]
    fn path_scroll_and_expanded_toggle_should_clamp_and_reset_on_selection_change() {
        let entries: Arc<[ManifestEntry]> = Arc::from(vec![
            ManifestEntry {
                path: "very/long/directory/name/with/many/segments/report.pdf".to_owned(),
                size: 100,
            },
            ManifestEntry {
                path: "short.txt".to_owned(),
                size: 50,
            },
        ]);
        let mut inspector = ManifestInspector::new(entries, 150);
        assert!(!inspector.expanded_path_open());
        inspector.toggle_expanded_path();
        assert!(inspector.expanded_path_open());

        inspector.scroll_path_right();
        assert_eq!(inspector.path_scroll(), 8);
        inspector.scroll_path_left();
        assert_eq!(inspector.path_scroll(), 0);
        for _ in 0..20 {
            inspector.scroll_path_right();
        }
        assert_eq!(inspector.path_scroll(), 53);

        inspector.scroll_expanded_path_down(12);
        assert_eq!(inspector.expanded_path_scroll(), 12);
        inspector.scroll_expanded_path_up(5);
        assert_eq!(inspector.expanded_path_scroll(), 7);
        inspector.set_expanded_path_scroll(3);
        assert_eq!(inspector.expanded_path_scroll(), 3);

        inspector.move_down();
        assert_eq!(inspector.path_scroll(), 0);
        assert_eq!(inspector.expanded_path_scroll(), 0);
        inspector.scroll_expanded_path_down(9);
        inspector.close_expanded_path();
        assert!(!inspector.expanded_path_open());
        assert_eq!(inspector.expanded_path_scroll(), 0);
        inspector.scroll_expanded_path_down(4);
        inspector.toggle_expanded_path();
        assert!(inspector.expanded_path_open());
        assert_eq!(inspector.expanded_path_scroll(), 0);
    }

    #[test]
    fn narrow_truncation_should_preserve_extension() {
        let entry = ManifestEntry {
            path: "photos/2026/vacation/invoice.pdf".to_owned(),
            size: 2048,
        };
        let (display, suspicious) = ManifestInspector::format_row_path(&entry, 20, "…");
        assert!(!suspicious);
        assert_eq!(display, "photos/…/invoice.pdf");
    }

    #[test]
    fn extension_summary_should_stay_bounded_with_many_distinct_extensions() {
        let entries: Arc<[ManifestEntry]> = Arc::from(
            (0..1_000_usize)
                .map(|i| ManifestEntry {
                    path: format!("f{i}.ext{i}"),
                    size: (i + 1) as u64,
                })
                .collect::<Vec<_>>(),
        );
        let total_bytes = entries
            .iter()
            .fold(0_u64, |acc, e| acc.saturating_add(e.size));
        let inspector = ManifestInspector::new(entries, total_bytes);
        let summary = inspector.top_extensions();

        assert!(summary.len() <= TOP_EXTENSIONS_LIMIT);
        assert_eq!(summary.len(), 5);
        assert_eq!(summary[4].label, "other");
        let counted: usize = summary.iter().map(|s| s.count).sum();
        let summed: u64 = summary.iter().map(|s| s.total_bytes).sum();
        assert_eq!(counted, 1_000);
        assert_eq!(summed, total_bytes);
    }

    #[test]
    fn extension_summary_should_sanitize_escape_sequences_in_extensions() {
        let entries: Arc<[ManifestEntry]> = Arc::from(vec![ManifestEntry {
            path: "payload.\x1b[31mexe".to_owned(),
            size: 42,
        }]);
        let inspector = ManifestInspector::new(entries, 42);
        let label = &inspector.top_extensions()[0].label;
        assert!(!label.contains('\x1b'));
        assert_eq!(label, ".exe");
    }

    #[test]
    fn filter_input_should_reject_suspicious_characters_and_cap_length() {
        let mut inspector = ManifestInspector::new(Arc::from(vec![]), 0);
        assert!(!inspector.push_filter_char('\x1b'));
        assert!(!inspector.push_filter_char('\u{202E}'));
        assert!(!inspector.push_filter_char('\u{200B}'));
        assert!(!inspector.push_filter_char('\n'));
        assert!(inspector.filter_query().is_empty());

        for _ in 0..300 {
            inspector.push_filter_char('a');
        }
        assert_eq!(inspector.filter_query().len(), 256);
    }
}
