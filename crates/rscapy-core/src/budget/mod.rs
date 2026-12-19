use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    limit: usize,
    used: usize,
}

impl Budget {
    pub fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }

    pub fn reserve(&mut self, amount: usize) -> Result<()> {
        let total = self
            .used
            .checked_add(amount)
            .ok_or(Error::ArithmeticOverflow)?;

        if total > self.limit {
            return Err(Error::ResourceLimitExceeded {
                resource: "aggregate_budget".into(),
                limit: self.limit,
                actual: total,
            });
        }

        self.used = total;

        Ok(())
    }

    pub fn release(&mut self, amount: usize) -> Result<()> {
        self.used = self
            .used
            .checked_sub(amount)
            .ok_or(Error::ArithmeticOverflow)?;

        Ok(())
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn remaining(&self) -> usize {
        self.limit - self.used
    }

    pub fn reset(&mut self) {
        self.used = 0;
    }
}
