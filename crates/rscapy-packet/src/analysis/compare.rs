#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteDifference {
    pub offset: usize,
    pub before: Option<u8>,
    pub after: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct Comparison {
    pub before_length: usize,
    pub after_length: usize,
    pub total_differences: usize,
    pub differences: Vec<ByteDifference>,
}

impl Comparison {
    pub fn identical(&self) -> bool {
        self.total_differences == 0
    }

    pub fn omitted(&self) -> usize {
        self.total_differences
            .saturating_sub(self.differences.len())
    }
}

pub fn compare(before: &[u8], after: &[u8], max_differences: usize) -> Comparison {
    let mut report = Comparison {
        before_length: before.len(),
        after_length: after.len(),
        total_differences: 0,
        differences: Vec::new(),
    };

    let limit = max_differences.min(65536);

    for offset in 0..before.len().max(after.len()) {
        let left = before.get(offset).copied();
        let right = after.get(offset).copied();

        if left == right {
            continue;
        }

        report.total_differences += 1;

        if report.differences.len() < limit {
            report.differences.push(ByteDifference {
                offset,
                before: left,
                after: right,
            });
        }
    }

    report
}

const HEXDIFF_INPUT_LIMIT: usize = 65_535;
const HEXDIFF_OUTPUT_LIMIT: usize = 262_144;
const WAGNER_FISCHER_CELLS: usize = 10_000_000;
const DIFFLIB_WORK_LIMIT: usize = 10_000_000;

/// Returns Scapy 2.8.0's plain-text hexdiff without the final newline.
///
/// `"auto"` and `"default"` select `"wagnerfischer"` below 10,000,000 byte
/// pairs and `"difflib"` otherwise. Only `difflib` uses `autojunk`. As in
/// Scapy, unequal replacement spans can leave unpaired bytes undisplayed
/// when `autojunk` is false. This is a display format, not a reversible diff.
///
/// Returns an error for unknown algorithms, inputs over 65,535 bytes each,
/// reports over 262,144 bytes, or work exceeding 10,000,000 matrix cells
/// (Wagner–Fischer) or scanned bytes and candidate pairs (difflib).
pub fn scapy_hexdiff(
    left: &[u8],
    right: &[u8],
    algorithm: &str,
    autojunk: bool,
) -> Result<String, String> {
    if left.len().max(right.len()) > HEXDIFF_INPUT_LIMIT {
        return Err("hexdiff inputs must not exceed 65535 bytes each".into());
    }
    let cells = left
        .len()
        .checked_mul(right.len())
        .ok_or("hexdiff input size overflow")?;
    let use_matrix = match algorithm {
        "auto" | "default" => cells < WAGNER_FISCHER_CELLS,
        "wagnerfischer" => true,
        "difflib" => false,
        _ => {
            return Err(
                "Unknown hexdiff algorithm: expected auto, default, wagnerfischer or difflib"
                    .into(),
            );
        }
    };

    let mut alignment = Alignment::default();
    if left == right || left.is_empty() || right.is_empty() {
        alignment.append(left, right);
    } else if use_matrix {
        if cells > WAGNER_FISCHER_CELLS {
            return Err("hexdiff Wagner-Fischer cell limit exceeded".into());
        }
        alignment.wagner_fischer(left, right);
    } else {
        alignment.difflib(left, right, autojunk)?;
    }
    alignment.render()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Left,
    Right,
    Both,
}

#[derive(Default)]
struct Alignment {
    left: Vec<Option<u8>>,
    right: Vec<Option<u8>>,
}

impl Alignment {
    // Only a pure insertion or deletion introduces gaps. A difflib replacement
    // appends both spans independently, even when their lengths differ.
    fn append(&mut self, left: &[u8], right: &[u8]) {
        if left.is_empty() {
            self.left.resize(self.left.len() + right.len(), None);
        }
        if right.is_empty() {
            self.right.resize(self.right.len() + left.len(), None);
        }
        self.left.extend(left.iter().copied().map(Some));
        self.right.extend(right.iter().copied().map(Some));
    }

    fn wagner_fischer(&mut self, left: &[u8], right: &[u8]) {
        // Suffix costs need only one rolling row. Keep one step per cell
        // so the forward walk can resolve ties as pair, left, then right.
        let mut steps = vec![Side::Both; left.len() * right.len()];
        let mut costs: Vec<_> = (0..=right.len()).rev().collect();
        for i in (0..left.len()).rev() {
            let mut diagonal = costs[right.len()];
            // Scapy charges one extra unit for a nonempty trailing left run.
            // This asymmetry affects which of several alignments it prints.
            costs[right.len()] = left.len() - i + 1;
            for j in (0..right.len()).rev() {
                let pair = diagonal + usize::from(left[i] != right[j]);
                let delete = costs[j] + 1;
                let insert = costs[j + 1] + 1;
                diagonal = costs[j];
                let best = pair.min(delete).min(insert);
                costs[j] = best;
                steps[i * right.len() + j] = if best == pair {
                    Side::Both
                } else if best == delete {
                    Side::Left
                } else {
                    Side::Right
                };
            }
        }

        let (mut i, mut j) = (0, 0);
        while i < left.len() && j < right.len() {
            let side = steps[i * right.len() + j];
            self.left.push((side != Side::Right).then_some(left[i]));
            self.right.push((side != Side::Left).then_some(right[j]));
            i += usize::from(side != Side::Right);
            j += usize::from(side != Side::Left);
        }
        self.append(&left[i..], &right[j..]);
    }

    fn difflib(&mut self, left: &[u8], right: &[u8], autojunk: bool) -> Result<(), String> {
        let mut positions: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
        for (index, &byte) in right.iter().enumerate() {
            positions[usize::from(byte)].push(index);
        }
        if autojunk && right.len() >= 200 {
            for hits in &mut positions {
                if hits.len() > right.len() / 100 + 1 {
                    hits.clear();
                }
            }
        }

        // Split around the longest matching block without recursing on
        // untrusted inputs. All subranges share the same work allowance.
        let mut budget = DIFFLIB_WORK_LIMIT;
        let mut pending = vec![(0..left.len(), 0..right.len())];
        let mut blocks = Vec::new();
        while let Some((a, b)) = pending.pop() {
            let (i, j, len) = longest_block(left, right, &a, &b, &positions, &mut budget)?;
            if len == 0 {
                continue;
            }
            blocks.push((i, j, len));
            if i > a.start && j > b.start {
                pending.push((a.start..i, b.start..j));
            }
            if i + len < a.end && j + len < b.end {
                pending.push((i + len..a.end, j + len..b.end));
            }
        }

        blocks.sort_unstable();
        let (mut x, mut y) = (0, 0);
        for (i, j, len) in blocks {
            self.append(&left[x..i], &right[y..j]);
            self.append(&left[i..i + len], &right[j..j + len]);
            x = i + len;
            y = j + len;
        }
        self.append(&left[x..], &right[y..]);
        if autojunk {
            let width = self.left.len().max(self.right.len());
            self.left.resize(width, None);
            self.right.resize(width, None);
        }
        Ok(())
    }

    fn render(&self) -> Result<String, String> {
        let mut report = String::new();
        let mut base = 0;
        let mut right_rows = self.right.chunks(16);
        for left in self.left.chunks(16) {
            let right = right_rows.next().unwrap_or_default();
            // Scapy chooses the lines from the full slices but prints only
            // paired columns. Both offsets advance by the displayed right bytes.
            let width = left.len().min(right.len());
            if left.iter().all(Option::is_none) {
                write_row(&mut report, right, width, base, Side::Right)?;
            } else if right.iter().all(Option::is_none) {
                write_row(&mut report, left, width, base, Side::Left)?;
            } else if left == right {
                write_row(&mut report, left, width, base, Side::Both)?;
            } else {
                write_row(&mut report, left, width, base, Side::Left)?;
                write_row(&mut report, right, width, base, Side::Right)?;
            }
            base += right[..width].iter().flatten().count();
        }
        Ok(report)
    }
}

fn longest_block(
    left: &[u8],
    right: &[u8],
    a: &std::ops::Range<usize>,
    b: &std::ops::Range<usize>,
    positions: &[Vec<usize>; 256],
    budget: &mut usize,
) -> Result<(usize, usize, usize), String> {
    const LIMIT: &str = "hexdiff difflib work limit exceeded";
    let span = a.len() + b.len();
    *budget = budget.checked_sub(span).ok_or(LIMIT)?;
    let mut runs = vec![(0, 0); span];
    let (mut x, mut y, mut len) = (a.start, b.start, 0);
    for i in a.clone() {
        let hits = &positions[usize::from(left[i])];
        let first = hits.partition_point(|&j| j < b.start);
        let last = hits.partition_point(|&j| j < b.end);
        *budget = budget.checked_sub(last - first).ok_or(LIMIT)?;
        for &j in &hits[first..last] {
            // Consecutive hits on a diagonal form a substring. Visiting hits
            // in order keeps the earliest left, then right, start on ties.
            let (next, count) = &mut runs[(i - a.start) + (b.end - j)];
            *count = if *next == i { *count + 1 } else { 1 };
            *next = i + 1;
            if *count > len {
                len = *count;
                x = i + 1 - len;
                y = j + 1 - len;
            }
        }
    }

    // Popular bytes cannot anchor a block, but can extend one, including
    // the empty match at the start of a range with no anchor.
    while x > a.start && y > b.start && left[x - 1] == right[y - 1] {
        x -= 1;
        y -= 1;
        len += 1;
    }
    while x + len < a.end && y + len < b.end && left[x + len] == right[y + len] {
        len += 1;
    }
    Ok((x, y, len))
}

fn write_row(
    report: &mut String,
    row: &[Option<u8>],
    width: usize,
    base: usize,
    side: Side,
) -> Result<(), String> {
    use std::fmt::Write as _;

    const ASCII_COLUMN: usize = 63;
    let start = report.len() + usize::from(!report.is_empty());
    if start + ASCII_COLUMN + width > HEXDIFF_OUTPUT_LIMIT {
        return Err("hexdiff output exceeds 262144 bytes".into());
    }
    if !report.is_empty() {
        report.push('\n');
    }
    let leading = row.iter().take_while(|byte| byte.is_none()).count();
    let offset = if leading > base {
        format!("-{:03x}", leading - base)
    } else {
        format!("{:04x}", base - leading)
    };
    let _ = match side {
        Side::Left => write!(report, "{offset}        "),
        Side::Right => write!(report, "     {offset}   "),
        Side::Both => write!(report, "{offset} {offset}   "),
    };
    for (column, byte) in row[..width].iter().enumerate() {
        if column == 8 {
            report.push(' ');
        }
        if let Some(byte) = byte {
            let _ = write!(report, "{byte:02X} ");
        } else {
            report.push_str("   ");
        }
    }
    while report.len() < start + ASCII_COLUMN {
        report.push(' ');
    }
    for &byte in &row[..width] {
        report.push(match byte {
            None => ' ',
            Some(value @ 0x20..=0x7e) => char::from(value),
            Some(_) => '.',
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::scapy_hexdiff;

    // Synthetic Scapy 2.8.0 NoTheme reports, removing just the final LF.
    #[test]
    fn empty_inputs_and_one_sided_rows() {
        for algorithm in ["auto", "default", "wagnerfischer", "difflib"] {
            assert_eq!(scapy_hexdiff(b"", b"", algorithm, false).unwrap(), "");
            assert_eq!(
                scapy_hexdiff(&[b'A'; 17], b"", algorithm, false).unwrap(),
                concat!(
                    "0000        41 41 41 41 41 41 41 41  41 41 41 41 41 41 41 41   AAAAAAAAAAAAAAAA\n",
                    "0000        41                                                 A"
                )
            );
            assert_eq!(
                scapy_hexdiff(b"", &[b'A'; 17], algorithm, false).unwrap(),
                concat!(
                    "     0000   41 41 41 41 41 41 41 41  41 41 41 41 41 41 41 41   AAAAAAAAAAAAAAAA\n",
                    "     0010   41                                                 A"
                )
            );
        }
    }

    #[test]
    fn identical_binary_rows_preserve_printable_spaces() {
        let bytes = b"\x00\x08\t\n\r\x1f !AZaz~\x7f\x80\xff ";
        assert_eq!(
            scapy_hexdiff(bytes, bytes, "auto", false).unwrap(),
            concat!(
                "0000 0000   00 08 09 0A 0D 1F 20 21  41 5A 61 7A 7E 7F 80 FF   ...... !AZaz~...\n",
                "0010 0010   20                                                  "
            )
        );
    }

    #[test]
    fn wagner_fischer_resolves_asymmetric_ties() {
        for algorithm in ["auto", "default", "wagnerfischer"] {
            assert_eq!(
                scapy_hexdiff(b"ABC", b"BCA", algorithm, false).unwrap(),
                concat!(
                    "0000        41 42 43                                           ABC \n",
                    "     -001      42 43 41                                         BCA"
                )
            );
            assert_eq!(
                scapy_hexdiff(b"BCA", b"ABC", algorithm, true).unwrap(),
                concat!(
                    "0000        42 43 41                                           BCA\n",
                    "     0000   41 42 43                                           ABC"
                )
            );
            assert_eq!(
                scapy_hexdiff(b"aab", b"ab", algorithm, false).unwrap(),
                concat!(
                    "0000        61 61 62                                           aab\n",
                    "     0000   61    62                                           a b"
                )
            );
        }
    }

    #[test]
    fn offsets_follow_right_bytes_after_leading_gaps() {
        for algorithm in ["wagnerfischer", "difflib"] {
            assert_eq!(
                scapy_hexdiff(
                    b"0123456789ABCDEFghi",
                    b"123456789ABCDEFghi",
                    algorithm,
                    false
                )
                .unwrap(),
                concat!(
                    "0000        30 31 32 33 34 35 36 37  38 39 41 42 43 44 45 46   0123456789ABCDEF\n",
                    "     -001      31 32 33 34 35 36 37  38 39 41 42 43 44 45 46    123456789ABCDEF\n",
                    "000f 000f   67 68 69                                           ghi"
                )
            );
        }
    }

    #[test]
    fn difflib_uses_earliest_blocks_and_preserves_gaps() {
        assert_eq!(
            scapy_hexdiff(b"ab", b"ba", "difflib", false).unwrap(),
            concat!(
                "-001           61 62                                            ab\n",
                "     0000   62 61                                              ba "
            )
        );
        assert_eq!(
            scapy_hexdiff(b"a1b2c3d", b"12z3", "difflib", false).unwrap(),
            concat!(
                "0000        61 31 62 32 63 33 64                               a1b2c3d\n",
                "     -001      31    32 7A 33                                   1 2z3 "
            )
        );
    }

    #[test]
    fn difflib_only_pads_unequal_replacements_at_the_end_with_autojunk() {
        assert_eq!(
            scapy_hexdiff(b"ab", b"xyz", "difflib", false).unwrap(),
            concat!(
                "0000        61 62                                              ab\n",
                "     0000   78 79                                              xy"
            )
        );
        assert_eq!(
            scapy_hexdiff(b"bba00c", b"X00z", "difflib", true).unwrap(),
            concat!(
                "0000        62 62 61 30 30 63                                  bba00c\n",
                "     0000   58 30 30 7A                                        X00z  "
            )
        );
        assert_eq!(
            scapy_hexdiff(&[b'A'; 17], b"B", "difflib", false).unwrap(),
            concat!(
                "0000        41                                                 A\n",
                "     0000   42                                                 B\n",
                "0001                                                           "
            )
        );
    }

    #[test]
    fn difflib_autojunk_starts_at_200_right_bytes() {
        let left = [b"XY".as_slice(), &[b'a'; 200]].concat();
        let right = [b'a'; 200];
        let below = scapy_hexdiff(&left[..201], &right[..199], "difflib", true).unwrap();
        let off = scapy_hexdiff(&left, &right, "difflib", false).unwrap();
        let on = scapy_hexdiff(&left, &right, "difflib", true).unwrap();
        assert_eq!((below.len(), off.len(), on.len()), (1112, 1113, 1187));
        assert!(below.contains("\n     -002 "));
        assert!(off.contains("\n     -002 "));
        assert!(on.contains("\n     0000 "));
        assert!(on.ends_with("aaaaaaaa  "));
    }

    #[test]
    fn auto_switches_at_ten_million_pairs() {
        let left = [b'A'; 2000];
        let right = [b'B'; 5000];
        assert_eq!(
            scapy_hexdiff(&left, &right, "auto", false).unwrap().len(),
            19_999
        );
        assert_eq!(
            scapy_hexdiff(&left, &right, "default", true).unwrap().len(),
            35_031
        );
    }

    #[test]
    fn rejects_unknown_algorithms_and_out_of_budget_work() {
        assert!(scapy_hexdiff(b"", b"", "unknown", false).is_err());
        let mut repeated = [b'X'; 4096];
        repeated[0] = b'Y';
        for algorithm in ["wagnerfischer", "difflib", "auto"] {
            assert!(scapy_hexdiff(&repeated, &[b'X'; 4096], algorithm, false).is_err());
        }
        assert!(scapy_hexdiff(&repeated, &[b'X'; 4096], "auto", true).is_ok());
    }

    #[test]
    fn byte_and_report_limits_are_inclusive() {
        let bytes = vec![b'X'; 65_536];
        assert!(scapy_hexdiff(b"xy", &bytes[..65_535], "difflib", false).is_ok());
        assert!(scapy_hexdiff(b"xy", &bytes, "difflib", false).is_err());
        assert!(scapy_hexdiff(&bytes, b"xy", "auto", false).is_err());
        let report = scapy_hexdiff(b"", &bytes[..52_417], "auto", false).unwrap();
        assert_eq!(report.len(), 262_144);
        assert!(scapy_hexdiff(b"", &bytes[..52_418], "auto", false).is_err());
    }
}
