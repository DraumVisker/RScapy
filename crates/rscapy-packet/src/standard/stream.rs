use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertStatus {
    Added,

    Duplicate,
}

#[derive(Debug)]
pub struct StreamBuffer {
    bytes: BTreeMap<u64, u8>,

    cursor: u64,

    max_buffered: usize,

    max_window: u64,
}

impl StreamBuffer {
    pub fn new(start: u64, max_buffered: usize, max_window: u64) -> Result<Self, String> {
        if max_buffered == 0
            || max_buffered > 4 * 1024 * 1024
            || max_window == 0
            || max_window > 16 * 1024 * 1024
        {
            return Err("Invalid stream limits".into());
        }

        Ok(Self {
            bytes: BTreeMap::new(),

            cursor: start,

            max_buffered,

            max_window,
        })
    }

    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    pub fn buffered(&self) -> usize {
        self.bytes.len()
    }

    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Result<InsertStatus, String> {
        if data.is_empty() {
            return Ok(InsertStatus::Duplicate);
        }

        if data.len() > self.max_buffered {
            return Err("Segment exceeds buffer limit".into());
        }

        if offset < self.cursor {
            return Err("Already consumed stream range".into());
        }

        let length = u64::try_from(data.len()).map_err(|_| "Segment length overflow")?;

        let end = offset.checked_add(length).ok_or("Stream offset overflow")?;

        if end - self.cursor > self.max_window {
            return Err("Segment exceeds reassembly window".into());
        }

        let mut additions = 0usize;

        for (index, byte) in data.iter().copied().enumerate() {
            let position = offset + index as u64;

            match self.bytes.get(&position) {
                Some(existing) if *existing != byte => {
                    return Err("Conflicting stream overlap".into());
                }

                Some(_) => {}

                None => {
                    additions += 1;
                }
            }
        }

        if self
            .bytes
            .len()
            .checked_add(additions)
            .ok_or("Buffer size overflow")?
            > self.max_buffered
        {
            return Err("Stream buffer limit exceeded".into());
        }

        if additions == 0 {
            return Ok(InsertStatus::Duplicate);
        }

        for (index, byte) in data.iter().copied().enumerate() {
            self.bytes.insert(offset + index as u64, byte);
        }

        Ok(InsertStatus::Added)
    }

    pub fn drain_contiguous(&mut self, maximum: usize) -> Vec<u8> {
        let mut output = Vec::new();

        while output.len() < maximum {
            let Some(next) = self.cursor.checked_add(1) else {
                break;
            };

            let Some(byte) = self.bytes.remove(&self.cursor) else {
                break;
            };

            output.push(byte);

            self.cursor = next;
        }

        output
    }
}
