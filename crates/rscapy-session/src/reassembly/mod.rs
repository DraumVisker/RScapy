use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertStatus {
    Added,
    Duplicate,
}

#[derive(Debug)]
pub struct ReassemblyBuffer {
    fragments: BTreeMap<usize, Vec<u8>>,
    total_length: Option<usize>,
    stored_bytes: usize,
    max_bytes: usize,
    max_fragments: usize,
}

impl ReassemblyBuffer {
    pub fn new(max_bytes: usize, max_fragments: usize) -> Self {
        Self {
            fragments: BTreeMap::new(),
            total_length: None,
            stored_bytes: 0,
            max_bytes,
            max_fragments,
        }
    }

    pub fn stored_bytes(&self) -> usize {
        self.stored_bytes
    }

    pub fn fragment_count(&self) -> usize {
        self.fragments.len()
    }

    pub fn set_total_length(&mut self, length: usize) -> Result<(), String> {
        if length > self.max_bytes {
            return Err("Reassembly length limit exceeded".into());
        }

        if self.total_length.is_some_and(|old| old != length) {
            return Err("Conflicting final length".into());
        }

        for (&offset, data) in &self.fragments {
            if offset.saturating_add(data.len()) > length {
                return Err("Fragment exceeds final length".into());
            }
        }

        self.total_length = Some(length);

        Ok(())
    }

    pub fn insert(&mut self, offset: usize, data: Vec<u8>) -> Result<InsertStatus, String> {
        if data.is_empty() {
            return Err("Empty fragment".into());
        }

        let end = offset
            .checked_add(data.len())
            .ok_or("Fragment offset overflow")?;

        if end > self.max_bytes {
            return Err("Fragment range limit exceeded".into());
        }

        if self.total_length.is_some_and(|length| end > length) {
            return Err("Fragment exceeds final length".into());
        }

        if let Some(existing) = self.fragments.get(&offset)
            && existing == &data
        {
            return Ok(InsertStatus::Duplicate);
        }

        if let Some((&previous, bytes)) = self.fragments.range(..=offset).next_back()
            && previous.saturating_add(bytes.len()) > offset
        {
            return Err("Overlapping fragment".into());
        }

        if let Some((&next, _)) = self.fragments.range(offset..).next()
            && next < end
        {
            return Err("Overlapping fragment".into());
        }

        if self.fragments.len() >= self.max_fragments {
            return Err("Fragment count limit exceeded".into());
        }

        let total = self
            .stored_bytes
            .checked_add(data.len())
            .ok_or("Reassembly size overflow")?;

        if total > self.max_bytes {
            return Err("Reassembly memory limit exceeded".into());
        }

        self.fragments.insert(offset, data);
        self.stored_bytes = total;

        Ok(InsertStatus::Added)
    }

    pub fn is_complete(&self) -> bool {
        let Some(length) = self.total_length else {
            return false;
        };

        let mut position = 0usize;

        for (&offset, bytes) in &self.fragments {
            if offset != position {
                return false;
            }

            position = position.saturating_add(bytes.len());
        }

        position == length
    }

    pub fn assemble(&self) -> Result<Vec<u8>, String> {
        if !self.is_complete() {
            return Err("Reassembly incomplete".into());
        }

        let mut output = Vec::new();

        output
            .try_reserve(self.stored_bytes)
            .map_err(|error| error.to_string())?;

        for bytes in self.fragments.values() {
            output.extend_from_slice(bytes);
        }

        Ok(output)
    }

    pub fn clear(&mut self) {
        self.fragments.clear();
        self.total_length = None;
        self.stored_bytes = 0;
    }
}
