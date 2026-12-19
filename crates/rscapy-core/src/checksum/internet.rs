#[derive(Debug, Clone, Default)]
pub struct InternetChecksum {
    sum: u32,
    pending: Option<u8>,
}

impl InternetChecksum {
    pub fn new() -> Self {
        Self::default()
    }

    fn add_word(&mut self, word: u16) {
        self.sum += u32::from(word);
        self.sum = (self.sum & 0xffff) + (self.sum >> 16);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if let Some(high) = self.pending.take() {
            if let Some((&low, rest)) = data.split_first() {
                self.add_word(u16::from_be_bytes([high, low]));
                data = rest;
            } else {
                self.pending = Some(high);
                return;
            }
        }

        let (chunks, remainder) = data.as_chunks::<2>();

        for chunk in chunks {
            self.add_word(u16::from_be_bytes(*chunk));
        }

        self.pending = remainder.first().copied();
    }

    pub fn finalize(&self) -> u16 {
        let mut sum = self.sum;

        if let Some(high) = self.pending {
            sum += u32::from(high) << 8;
        }

        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }

        !(sum as u16)
    }

    pub fn verify(&self) -> bool {
        self.finalize() == 0
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut checksum = InternetChecksum::new();
    checksum.update(data);
    checksum.finalize()
}

pub fn verify_internet_checksum(data: &[u8]) -> bool {
    internet_checksum(data) == 0
}
