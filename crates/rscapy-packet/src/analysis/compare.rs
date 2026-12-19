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
