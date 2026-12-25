//! EWMA throughput tracking, gated ETA estimation, rolling sparkline history, and unit formatters.

use std::time::Duration;
#[cfg(any(feature = "tui", test))]
use std::{collections::VecDeque, time::Instant};

/// Maximum number of sparkline buckets retained in [`ThroughputTracker`].
#[cfg(any(feature = "tui", test))]
pub const SPARKLINE_CAPACITY: usize = 60;

#[cfg(any(feature = "tui", test))]
const BUCKET_DURATION: Duration = Duration::from_millis(500);
#[cfg(any(feature = "tui", test))]
const MIN_ETA_ELAPSED: Duration = Duration::from_millis(300);
#[cfg(any(feature = "tui", test))]
const MIN_ETA_SAMPLES: usize = 2;
#[cfg(any(feature = "tui", test))]
const EWMA_ALPHA: f64 = 0.35;
#[cfg(any(feature = "tui", test))]
const STALL_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(any(feature = "tui", test))]
const IDLE_FLOOR_BPS: f64 = 1.0;

/// Tracks instantaneous EWMA speed, peak speed, gated ETA, and a rolling 60-bucket sparkline.
#[cfg(any(feature = "tui", test))]
#[derive(Debug, Clone)]
pub struct ThroughputTracker {
    started: Instant,
    last_sample_at: Option<Instant>,
    last_progress_at: Option<Instant>,
    last_bytes: u64,
    rate_bps: f64,
    peak_bps: f64,
    samples: usize,
    bucket_start: Option<Instant>,
    bucket_base_bytes: u64,
    sparkline: VecDeque<u64>,
}

#[cfg(any(feature = "tui", test))]
impl ThroughputTracker {
    /// Creates a new tracker anchored at `started`.
    pub fn new(started: Instant) -> Self {
        Self {
            started,
            last_sample_at: None,
            last_progress_at: None,
            last_bytes: 0,
            rate_bps: 0.0,
            peak_bps: 0.0,
            samples: 0,
            bucket_start: None,
            bucket_base_bytes: 0,
            sparkline: VecDeque::with_capacity(SPARKLINE_CAPACITY),
        }
    }

    /// Records the cumulative byte count observed at `now`.
    ///
    /// Taking `now` explicitly keeps rate and ETA math deterministic under unit tests.
    pub fn record_sample(&mut self, total_bytes_so_far: u64, now: Instant) {
        self.samples = self.samples.saturating_add(1);

        let (prev_time, prev_bytes) = match self.last_sample_at {
            Some(prev) => (prev, self.last_bytes),
            None => (self.started, 0),
        };
        let dt = now.saturating_duration_since(prev_time);
        let delta_bytes = total_bytes_so_far.saturating_sub(prev_bytes);

        if !dt.is_zero() {
            let instant_rate = delta_bytes as f64 / dt.as_secs_f64();
            if instant_rate.is_finite() && instant_rate >= 0.0 {
                if self.rate_bps <= 0.0 {
                    self.rate_bps = instant_rate;
                } else {
                    self.rate_bps = EWMA_ALPHA * instant_rate + (1.0 - EWMA_ALPHA) * self.rate_bps;
                }
                if self.rate_bps > self.peak_bps {
                    self.peak_bps = self.rate_bps;
                }
            }
        }

        match self.bucket_start {
            None => {
                self.bucket_start = Some(now);
                self.bucket_base_bytes = total_bytes_so_far;
            }
            Some(start) => {
                let bucket_elapsed = now.saturating_duration_since(start);
                if bucket_elapsed >= BUCKET_DURATION {
                    let bucket_delta = total_bytes_so_far.saturating_sub(self.bucket_base_bytes);
                    let kib_per_sec =
                        ((bucket_delta as f64 / bucket_elapsed.as_secs_f64()) / 1024.0).max(0.0);
                    let sample = if kib_per_sec.is_finite() {
                        kib_per_sec.round() as u64
                    } else {
                        0
                    };
                    if self.sparkline.len() >= SPARKLINE_CAPACITY {
                        self.sparkline.pop_front();
                    }
                    self.sparkline.push_back(sample);
                    self.bucket_start = Some(now);
                    self.bucket_base_bytes = total_bytes_so_far;
                }
            }
        }

        if total_bytes_so_far > self.last_bytes {
            self.last_progress_at = Some(now);
        }
        self.last_sample_at = Some(now);
        self.last_bytes = total_bytes_so_far.max(self.last_bytes);
    }

    /// Decays throughput toward `0.0` during stalls/idle periods and appends zero sparkline buckets.
    ///
    /// Decay is scaled relative to elapsed time since the previous sample so calling `record_idle`
    /// frequently produces the same physical curve as calling it once per bucket.
    pub fn record_idle(&mut self, now: Instant) {
        if let Some(prev) = self.last_sample_at {
            let dt = now.saturating_duration_since(prev);
            if !dt.is_zero() && self.rate_bps > 0.0 {
                let intervals = dt.as_secs_f64() / BUCKET_DURATION.as_secs_f64();
                self.rate_bps *= (1.0 - EWMA_ALPHA).powf(intervals);
                if !self.rate_bps.is_finite() || self.rate_bps < IDLE_FLOOR_BPS {
                    self.rate_bps = 0.0;
                }
            }
        }

        match self.bucket_start {
            None => {
                self.bucket_start = Some(now);
                self.bucket_base_bytes = self.last_bytes;
            }
            Some(start) => {
                let bucket_elapsed = now.saturating_duration_since(start);
                if bucket_elapsed >= BUCKET_DURATION {
                    let count = ((bucket_elapsed.as_millis() / BUCKET_DURATION.as_millis())
                        as usize)
                        .clamp(1, SPARKLINE_CAPACITY);
                    for _ in 0..count {
                        if self.sparkline.len() >= SPARKLINE_CAPACITY {
                            self.sparkline.pop_front();
                        }
                        self.sparkline.push_back(0);
                    }
                    self.bucket_start = Some(now);
                    self.bucket_base_bytes = self.last_bytes;
                }
            }
        }

        self.last_sample_at = Some(now);
    }

    /// Returns the smoothed EWMA transfer rate in bytes per second.
    pub fn rate_bytes_per_sec(&self) -> f64 {
        self.rate_bps
    }

    /// Returns the peak observed smoothed transfer rate in bytes per second.
    #[cfg(test)]
    pub fn peak_bytes_per_sec(&self) -> f64 {
        self.peak_bps
    }

    /// Returns the estimated time remaining, or `None` during initial warm-up or stall.
    ///
    /// Strictly returns `None` until at least 2 samples have been recorded, at least `300ms`
    /// have elapsed since `started`, new bytes arrived within the last `2s`, and the smoothed
    /// rate is strictly positive.
    pub fn eta(&self, remaining_bytes: u64, now: Instant) -> Option<Duration> {
        let last_progress = self.last_progress_at?;
        if self.samples < MIN_ETA_SAMPLES
            || now.saturating_duration_since(self.started) < MIN_ETA_ELAPSED
            || now.saturating_duration_since(last_progress) >= STALL_TIMEOUT
            || !self.rate_bps.is_finite()
            || self.rate_bps <= 0.0
        {
            return None;
        }
        let secs = remaining_bytes as f64 / self.rate_bps;
        Duration::try_from_secs_f64(secs).ok()
    }

    /// Returns rolling sparkline samples scaled in KiB/s (at most [`SPARKLINE_CAPACITY`] items).
    pub fn sparkline_data(&self) -> Vec<u64> {
        self.sparkline.iter().copied().collect()
    }
}

/// Formats a byte count using binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Formats a transfer rate in bytes per second using binary IEC units.
pub fn format_rate(bytes_per_sec: f64) -> String {
    const UNITS: [&str; 5] = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"];

    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "0 B/s".to_owned();
    }

    if bytes_per_sec < 1024.0 {
        return format!("{bytes_per_sec:.0} B/s");
    }

    let mut value = bytes_per_sec;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Formats a duration compactly for progress readouts (`45s`, `2m 05s`, `1h 02m 03s`).
pub fn format_duration(duration: Duration) -> String {
    let total_secs = duration.as_secs();
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;

    if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

/// Formats an elapsed duration with sub-second precision for completed transfer receipts.
///
/// Formats `< 1s` as milliseconds (`0ms`, `<1ms`, `420ms`), `< 60s` with two decimal places
/// (`1.24s`), and `>= 60s` using [`format_duration`].
pub fn format_elapsed(duration: Duration) -> String {
    if duration.is_zero() {
        "0ms".to_owned()
    } else if duration < Duration::from_secs(1) {
        let millis = duration.as_millis();
        if millis == 0 {
            "<1ms".to_owned()
        } else {
            format!("{millis}ms")
        }
    } else if duration < Duration::from_secs(60) {
        format!("{:.2}s", duration.as_secs_f64())
    } else {
        format_duration(duration)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{
        format_bytes, format_duration, format_elapsed, format_rate, ThroughputTracker,
        SPARKLINE_CAPACITY,
    };

    #[test]
    fn eta_should_be_gated_until_two_samples_and_300ms_and_positive_rate() {
        let start = Instant::now();
        let mut tracker = ThroughputTracker::new(start);

        assert_eq!(tracker.eta(1024, start), None);

        // First sample after 500ms still lacks 2 samples.
        tracker.record_sample(1024, start + Duration::from_millis(500));
        assert_eq!(tracker.eta(1024, start + Duration::from_millis(500)), None);

        // Two samples before 300ms elapsed.
        let mut fast = ThroughputTracker::new(start);
        fast.record_sample(0, start + Duration::from_millis(50));
        fast.record_sample(1024, start + Duration::from_millis(200));
        assert_eq!(fast.eta(1024, start + Duration::from_millis(200)), None);

        // Once >= 300ms has elapsed with >= 2 samples and positive rate, ETA unlocks.
        let eta = fast.eta(1024, start + Duration::from_millis(300));
        assert!(eta.is_some());

        // Zero rate stays None.
        let mut stalled = ThroughputTracker::new(start);
        stalled.record_sample(0, start + Duration::from_millis(200));
        stalled.record_sample(0, start + Duration::from_millis(500));
        assert_eq!(stalled.eta(1024, start + Duration::from_millis(500)), None);
    }

    #[test]
    fn tracker_should_converge_ewma_and_track_peak() {
        let start = Instant::now();
        let mut tracker = ThroughputTracker::new(start);
        tracker.record_sample(0, start);

        // Steady 10 KiB/s for 10 seconds.
        let mut total = 0u64;
        for step in 1..=20 {
            total += 5 * 1024;
            tracker.record_sample(total, start + Duration::from_millis(step * 500));
        }

        let rate = tracker.rate_bytes_per_sec();
        assert!((rate - 10_240.0).abs() < 1.0, "rate={rate}");
        assert!((tracker.peak_bytes_per_sec() - 10_240.0).abs() < 1.0);

        let eta = tracker
            .eta(20 * 1024, start + Duration::from_secs(10))
            .unwrap_or(Duration::ZERO);
        assert!((eta.as_secs_f64() - 2.0).abs() < 0.05, "eta={eta:?}");
    }

    #[test]
    fn sparkline_should_be_bounded_to_60_samples() {
        let start = Instant::now();
        let mut tracker = ThroughputTracker::new(start);
        tracker.record_sample(0, start);

        for step in 1..=80u64 {
            tracker.record_sample(step * 1024, start + Duration::from_millis(step * 500));
        }

        let data = tracker.sparkline_data();
        assert_eq!(data.len(), SPARKLINE_CAPACITY);
        assert!(data.iter().all(|&kib| kib == 2));
    }

    #[test]
    fn tracker_should_handle_zero_elapsed_and_zero_bytes_safely() {
        let start = Instant::now();
        let mut tracker = ThroughputTracker::new(start);
        tracker.record_sample(0, start);
        tracker.record_sample(0, start);
        assert_eq!(tracker.rate_bytes_per_sec(), 0.0);
        assert_eq!(tracker.peak_bytes_per_sec(), 0.0);
        assert_eq!(tracker.eta(0, start), None);
        assert!(tracker.sparkline_data().is_empty());
    }

    #[test]
    fn formatters_should_match_expected_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");

        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(f64::NAN), "0 B/s");
        assert_eq!(format_rate(512.0), "512 B/s");
        assert_eq!(format_rate(2048.0), "2.0 KiB/s");

        assert_eq!(format_duration(Duration::from_secs(0)), "0s");
        assert_eq!(format_duration(Duration::from_secs(45)), "45s");
        assert_eq!(format_duration(Duration::from_secs(125)), "2m 05s");
        assert_eq!(format_duration(Duration::from_secs(3723)), "1h 02m 03s");

        assert_eq!(format_elapsed(Duration::ZERO), "0ms");
        assert_eq!(format_elapsed(Duration::from_micros(500)), "<1ms");
        assert_eq!(format_elapsed(Duration::from_millis(420)), "420ms");
        assert_eq!(format_elapsed(Duration::from_millis(1240)), "1.24s");
        assert_eq!(format_elapsed(Duration::from_secs(60)), "1m 00s");
    }

    #[test]
    fn record_idle_should_decay_rate_append_zero_buckets_and_suppress_eta() {
        let start = Instant::now();
        let mut tracker = ThroughputTracker::new(start);
        tracker.record_sample(0, start);
        tracker.record_sample(10 * 1024, start + Duration::from_millis(500));
        let initial_rate = tracker.rate_bytes_per_sec();
        assert!(initial_rate > 0.0);
        assert!(tracker
            .eta(1024, start + Duration::from_millis(600))
            .is_some());

        tracker.record_idle(start + Duration::from_millis(1000));
        let decayed_rate = tracker.rate_bytes_per_sec();
        assert!(decayed_rate < initial_rate);
        assert_eq!(tracker.sparkline_data().last().copied(), Some(0));

        // After >= 2s without new bytes, ETA must be suppressed cleanly.
        tracker.record_idle(start + Duration::from_millis(2500));
        assert_eq!(tracker.eta(1024, start + Duration::from_millis(2500)), None);

        // New bytes clear the stall immediately.
        tracker.record_sample(12 * 1024, start + Duration::from_millis(2600));
        assert!(tracker
            .eta(1024, start + Duration::from_millis(2600))
            .is_some());
    }
}
