//! Capture-length statistics driven by elapsed time since capture start.

use crate::reader::CaptureRecord;
use std::fmt::Write;
use std::time::Duration;

const HISTORY: u64 = 300;
const EDGES: [u32; 7] = [64, 128, 256, 512, 1024, 1500, 9000];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rate {
    pub packets: u64,
    pub bytes: u64,
}

impl Rate {
    fn add(&mut self, other: Self) {
        self.packets = self.packets.saturating_add(other.packets);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Bucket {
    second: u64,
    rate: Rate,
}

/// Fixed-size accumulator. No packet data is retained.
#[derive(Debug)]
pub struct Metrics {
    total: Rate,
    min_len: u32,
    max_len: u32,
    histogram: [u64; 8],
    ring: [Bucket; HISTORY as usize],
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            total: Rate::default(),
            min_len: 0,
            max_len: 0,
            histogram: [0; 8],
            ring: [Bucket::default(); HISTORY as usize],
        }
    }
}

/// Lifetime totals and a chronological, zero-filled one-second timeline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveMetrics {
    pub packets: u64,
    pub bytes: u64,
    /// Zero when empty.
    pub min_len: u32,
    pub max_len: u32,
    /// Inclusive upper limits: 64, 128, 256, 512, 1024, 1500, 9000, then overflow.
    pub histogram: [u64; 8],
    /// Up to 300 buckets, including the current (possibly partial) second.
    pub seconds: Vec<Rate>,
}

impl Metrics {
    /// Count a record by captured length, not original wire length. Late records
    /// count toward totals but never displace a newer second in the ring.
    pub fn observe(&mut self, elapsed: Duration, record: &CaptureRecord) {
        let len = record.captured_length;
        let delta = Rate {
            packets: 1,
            bytes: u64::from(len),
        };
        if self.total.packets == 0 || len < self.min_len {
            self.min_len = len;
        }
        self.max_len = self.max_len.max(len);
        self.total.add(delta);
        let bin = EDGES.partition_point(|&edge| edge < len);
        self.histogram[bin] = self.histogram[bin].saturating_add(1);

        // Absolute tags expire stale buckets without walking long idle gaps.
        let second = elapsed.as_secs();
        let slot = &mut self.ring[(second % HISTORY) as usize];
        if slot.second == second {
            slot.rate.add(delta);
        } else if slot.second < second {
            *slot = Bucket {
                second,
                rate: delta,
            };
        }
    }

    /// Use the same elapsed clock as `observe`. Totals always cover all calls;
    /// elapsed selects the timeline end and does not rewind lifetime statistics.
    pub fn snapshot(&self, elapsed: Duration) -> LiveMetrics {
        let end = elapsed.as_secs();
        let seconds = (end.saturating_sub(HISTORY - 1)..=end)
            .map(|second| {
                let slot = self.ring[(second % HISTORY) as usize];
                if slot.second == second {
                    slot.rate
                } else {
                    Rate::default()
                }
            })
            .collect();
        LiveMetrics {
            packets: self.total.packets,
            bytes: self.total.bytes,
            min_len: self.min_len,
            max_len: self.max_len,
            histogram: self.histogram,
            seconds,
        }
    }
}

impl LiveMetrics {
    /// Totals over the last `seconds` available buckets, including the current one.
    pub fn window(&self, seconds: usize) -> Rate {
        let mut total = Rate::default();
        for &rate in self.seconds.iter().rev().take(seconds) {
            total.add(rate);
        }
        total
    }

    pub fn mean_len(&self) -> Option<f64> {
        if self.packets == 0 {
            return None;
        }
        Some(self.bytes as f64 / self.packets as f64)
    }

    /// Histogram upper bound for a nearest-rank lifetime percentile (1..=100),
    /// capped by the observed maximum. Not an exact order statistic.
    pub fn percentile_upper_bound(&self, percentile: u8) -> Option<u32> {
        if self.packets == 0 || !(1..=100).contains(&percentile) {
            return None;
        }
        let mut rank = (u128::from(self.packets) * u128::from(percentile)).div_ceil(100);
        for (&edge, &count) in EDGES.iter().zip(&self.histogram) {
            if rank <= u128::from(count) {
                return Some(edge.min(self.max_len));
            }
            rank -= u128::from(count);
        }
        Some(self.max_len)
    }

    /// JSON object with the same fields as this snapshot.
    pub fn json(&self) -> String {
        let mut out = format!(
            concat!(
                r#"{{"packets":{},"bytes":{},"min_len":{},"max_len":{},"#,
                r#""histogram":{:?},"seconds":["#
            ),
            self.packets, self.bytes, self.min_len, self.max_len, self.histogram
        );
        for (i, rate) in self.seconds.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            write!(
                out,
                r#"{{"packets":{},"bytes":{}}}"#,
                rate.packets, rate.bytes
            )
            .unwrap();
        }
        out.push_str("]}");
        out
    }

    /// One lifetime summary followed by chronological rows indexed from the
    /// oldest retained second. Histogram columns are disjoint, not cumulative.
    pub fn csv(&self) -> String {
        let mut out = String::from(
            "scope,index,packets,bytes,min_len,max_len,0-64,65-128,129-256,257-512,513-1024,1025-1500,1501-9000,>9000\n",
        );
        write!(
            out,
            "total,,{},{},{},{}",
            self.packets, self.bytes, self.min_len, self.max_len
        )
        .unwrap();
        for count in self.histogram {
            write!(out, ",{count}").unwrap();
        }
        out.push('\n');
        for (i, rate) in self.seconds.iter().enumerate() {
            writeln!(out, "second,{i},{},{},,,,,,,,,,", rate.packets, rate.bytes).unwrap();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(len: u32) -> CaptureRecord {
        CaptureRecord {
            seconds: 123,
            microseconds: 456,
            original_length: len.saturating_add(10),
            captured_length: len,
            link_type: 1,
            data: vec![0; len as usize],
        }
    }

    #[test]
    fn empty_and_exports() {
        let mut metrics = Metrics::default();
        let empty = metrics.snapshot(Duration::ZERO);
        assert_eq!(empty.seconds, [Rate::default()]);
        assert_eq!((empty.min_len, empty.max_len), (0, 0));
        assert_eq!(empty.mean_len(), None);
        assert_eq!(empty.percentile_upper_bound(50), None);
        metrics.observe(Duration::from_secs(1), &record(65));
        let snapshot = metrics.snapshot(Duration::from_secs(1));
        assert_eq!(
            snapshot.json(),
            r#"{"packets":1,"bytes":65,"min_len":65,"max_len":65,"histogram":[0, 1, 0, 0, 0, 0, 0, 0],"seconds":[{"packets":0,"bytes":0},{"packets":1,"bytes":65}]}"#
        );
        let csv = snapshot.csv();
        assert!(csv.lines().all(|line| line.split(',').count() == 14));
        assert_eq!(
            csv.lines().nth(1),
            Some("total,,1,65,65,65,0,1,0,0,0,0,0,0")
        );
        assert!(csv.ends_with("second,1,1,65,,,,,,,,,,\n"));
    }

    #[test]
    fn inclusive_edges_and_stats() {
        let mut metrics = Metrics::default();
        let lengths = [
            0, 64, 65, 128, 129, 256, 257, 512, 513, 1024, 1025, 1500, 1501, 9000, 9001,
        ];
        for len in lengths {
            metrics.observe(Duration::ZERO, &record(len));
        }
        let s = metrics.snapshot(Duration::ZERO);
        assert_eq!(s.histogram, [2, 2, 2, 2, 2, 2, 2, 1]);
        assert_eq!((s.min_len, s.max_len), (0, 9001));
        assert_eq!(s.packets, 15);
        assert_eq!(s.bytes, lengths.into_iter().map(u64::from).sum::<u64>());
        assert_eq!(s.mean_len(), Some(s.bytes as f64 / 15.0));
        assert_eq!(s.percentile_upper_bound(50), Some(512));
        assert_eq!(s.percentile_upper_bound(95), Some(9001));
        assert_eq!(s.percentile_upper_bound(101), None);
    }

    #[test]
    fn wrap_gaps_and_late_arrivals() {
        let mut metrics = Metrics::default();
        for ms in [0, 999, 1000, 299_999, 300_000, 0, 299_000] {
            metrics.observe(Duration::from_millis(ms), &record(10));
        }
        let s = metrics.snapshot(Duration::from_secs(300));
        assert_eq!((s.packets, s.bytes), (7, 70));
        assert_eq!(s.seconds.len(), 300);
        assert_eq!(s.seconds[0].packets, 1);
        assert_eq!(s.seconds[298].packets, 2);
        assert_eq!(s.window(1).packets, 1);
        assert_eq!(s.window(2).bytes, 30);
        assert_eq!(s.window(500).packets, 4);
        assert_eq!(s.window(0), Rate::default());
        let idle = metrics.snapshot(Duration::MAX);
        assert_eq!(idle.seconds, vec![Rate::default(); 300]);
        assert_eq!(idle.packets, 7);
        metrics.observe(Duration::MAX, &record(1));
        assert_eq!(metrics.snapshot(Duration::MAX).window(300).bytes, 1);
    }
}
