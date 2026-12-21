use rscapy_pcap::continuous::RecordEntry;
use std::collections::BTreeMap;

const MAX_MARKS: usize = 64;

#[derive(Default)]
pub(super) struct Packets {
    recent: Vec<RecordEntry>,
    marks: BTreeMap<u64, RecordEntry>,
    pub marked_only: bool,
    pub paused: bool,
    pub rows: Vec<RecordEntry>,
    pub selected: usize,
    pub expression: String,
    predicates: Vec<Predicate>,
}

enum Predicate {
    Truncated,
    Compare(String, String, u64),
}

impl Predicate {
    fn parse(token: &str) -> Result<Self, String> {
        if token == "truncated" {
            return Ok(Self::Truncated);
        }
        for op in [">=", "<=", "!=", "==", "=", ">", "<"] {
            if let Some((field, value)) = token.split_once(op)
                && matches!(field, "len" | "cap" | "dlt" | "seq")
                && let Ok(value) = value.parse()
            {
                return Ok(Self::Compare(field.into(), op.into(), value));
            }
        }
        Err(format!("Invalid term: {token}"))
    }

    fn matches(&self, entry: &RecordEntry) -> bool {
        let record = &entry.record;
        let Self::Compare(field, op, rhs) = self else {
            return record.captured_length < record.original_length;
        };
        let lhs = match field.as_str() {
            "len" => u64::from(record.original_length),
            "cap" => u64::from(record.captured_length),
            "dlt" => match u64::try_from(record.link_type) {
                Ok(n) => n,
                Err(_) => return false,
            },
            _ => entry.sequence,
        };
        match op.as_str() {
            ">=" => lhs >= *rhs,
            "<=" => lhs <= *rhs,
            "!=" => lhs != *rhs,
            ">" => lhs > *rhs,
            "<" => lhs < *rhs,
            _ => lhs == *rhs,
        }
    }
}

impl Packets {
    pub fn filter(&mut self, text: &str) -> Result<(), String> {
        self.predicates = text
            .split_whitespace()
            .map(Predicate::parse)
            .collect::<Result<_, _>>()?;
        self.expression = text.trim().into();
        self.rebuild();
        Ok(())
    }

    pub fn refresh(&mut self, recent: Vec<RecordEntry>) {
        self.recent = recent;
        self.rebuild();
    }

    fn rebuild(&mut self) {
        let selected = self.current().map(|row| row.sequence);
        self.rows.clear();
        let matches = |row: &&RecordEntry| self.predicates.iter().all(|p| p.matches(row));
        if self.marked_only {
            self.rows
                .extend(self.marks.values().filter(matches).cloned());
        } else {
            self.rows
                .extend(self.recent.iter().filter(matches).cloned());
        }
        let last = self.rows.len().saturating_sub(1);
        self.selected = if self.paused || self.marked_only {
            selected.map_or(0, |id| {
                self.rows.partition_point(|row| row.sequence < id).min(last)
            })
        } else {
            last
        };
    }

    pub fn current(&self) -> Option<&RecordEntry> {
        self.rows.get(self.selected)
    }

    pub fn is_marked(&self, id: u64) -> bool {
        self.marks.contains_key(&id)
    }

    pub fn mark(&mut self) -> Result<(), String> {
        let row = self.current().ok_or("No packet selected")?.clone();
        if self.marks.remove(&row.sequence).is_none() {
            if self.marks.len() >= MAX_MARKS {
                return Err(format!("Limit: {MAX_MARKS} bookmarks; remove one first"));
            }
            self.marks.insert(row.sequence, row);
        }
        self.rebuild();
        Ok(())
    }

    pub fn toggle_marks(&mut self) {
        self.marked_only = !self.marked_only;
        self.rebuild();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rscapy_pcap::reader::CaptureRecord;

    fn row(sequence: u64) -> RecordEntry {
        RecordEntry {
            sequence,
            record: CaptureRecord {
                seconds: 1,
                microseconds: 0,
                captured_length: 1,
                original_length: 2,
                link_type: 1,
                data: vec![0],
            }
            .into(),
        }
    }

    #[test]
    fn follow_pause_filter_and_clear() {
        let mut p = Packets::default();
        p.refresh(vec![row(1), row(2)]);
        p.refresh(vec![row(2), row(3)]);
        assert_eq!(p.current().unwrap().sequence, 3);
        p.paused = true;
        p.filter("seq>=3 len=2 cap<2 dlt=1 truncated").unwrap();
        assert!(p.filter("seq=bad").is_err());
        assert_eq!(p.rows.len(), 1);
        p.filter("").unwrap();
        assert_eq!(p.current().unwrap().sequence, 3);
        p.filter("len>2").unwrap();
        assert!(p.current().is_none());
        assert!(p.mark().is_err());
    }

    #[test]
    fn bookmarks_survive_eviction_and_are_bounded() {
        let mut p = Packets::default();
        for id in 1..=MAX_MARKS as u64 {
            p.refresh(vec![row(id)]);
            p.mark().unwrap();
        }
        p.refresh(vec![row(100)]);
        assert!(p.mark().is_err());
        p.toggle_marks();
        assert_eq!(p.rows.len(), MAX_MARKS);
        p.mark().unwrap();
        assert_eq!(p.rows.len(), MAX_MARKS - 1);
        p.toggle_marks();
        assert_eq!(p.current().unwrap().sequence, 100);
    }
}
