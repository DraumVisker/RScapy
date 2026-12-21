use std::fmt::Write;

pub(super) const WINDOWS: [usize; 4] = [10, 30, 60, 300];

// Keep short bursts visible when several seconds share a terminal cell.
pub(super) fn chart(unit: &str, values: &[u64], width: usize) -> String {
    let peak = values.iter().copied().max().unwrap_or(0);
    let current = values.last().copied().unwrap_or(0);
    let mut line = format!("{unit:<5} {current} peak {peak} ");
    let cells = width.saturating_sub(line.len()).min(values.len());
    for i in 0..cells {
        let slice = &values[i * values.len() / cells..(i + 1) * values.len() / cells];
        let value = slice.iter().copied().max().unwrap_or(0);
        let level = (u128::from(value) * 8).div_ceil(u128::from(peak.max(1)));
        line.push(['·', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'][level as usize]);
    }
    line
}

pub(super) fn distribution(histogram: &[u64; 8]) -> String {
    let mut line = String::from("Size B");
    for (edge, count) in [
        "≤64", "≤128", "≤256", "≤512", "≤1024", "≤1500", "≤9000", ">9000",
    ]
    .iter()
    .zip(histogram)
    {
        let _ = write!(line, " {edge}:{count}");
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_keeps_spikes_and_partial_last_second() {
        let values = [0, u64::MAX, 0, 0, 1, 0];
        let prefix = chart("B/s", &values, 0);
        assert_eq!(
            chart("B/s", &values, prefix.len() + 3),
            format!("{prefix}█·▁")
        );
        assert!(chart("pkt/s", &[0, 0], 80).ends_with("··"));
        assert!(chart("pkt/s", &[], 1).contains("peak 0"));
    }

    #[test]
    fn histogram_has_inclusive_upper_bounds_and_overflow() {
        assert!(distribution(&[0, 1, 2, 3, 4, 5, 6, 7]).ends_with("≤1500:5 ≤9000:6 >9000:7"));
    }
}
