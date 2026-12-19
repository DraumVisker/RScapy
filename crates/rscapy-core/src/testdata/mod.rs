#[derive(Debug, Clone)]
pub struct TestData {
    state: u64,
}

impl TestData {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut value = self.state;

        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;

        self.state = value;

        value
    }

    pub fn bytes(&mut self, length: usize) -> Result<Vec<u8>, String> {
        if length > 1024 * 1024 {
            return Err("Test input too large".into());
        }

        let mut output = Vec::new();

        output
            .try_reserve(length)
            .map_err(|error| error.to_string())?;

        for _ in 0..length {
            output.push(self.next_u64() as u8);
        }

        Ok(output)
    }
}

pub fn truncations(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    (0..=data.len()).map(|length| &data[..length])
}
