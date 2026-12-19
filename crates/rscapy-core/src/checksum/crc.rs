use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrcConfig {
    pub width: u8,
    pub polynomial: u64,
    pub initial: u64,
    pub reflect_input: bool,
    pub reflect_output: bool,
    pub xor_output: u64,
}

impl CrcConfig {
    pub const CRC16_MODBUS: Self = Self {
        width: 16,
        polynomial: 0x8005,
        initial: 0xffff,
        reflect_input: true,
        reflect_output: true,
        xor_output: 0,
    };

    pub const CRC16_CCITT_FALSE: Self = Self {
        width: 16,
        polynomial: 0x1021,
        initial: 0xffff,
        reflect_input: false,
        reflect_output: false,
        xor_output: 0,
    };

    pub const CRC32: Self = Self {
        width: 32,
        polynomial: 0x04c11db7,
        initial: 0xffffffff,
        reflect_input: true,
        reflect_output: true,
        xor_output: 0xffffffff,
    };

    pub const CRC32C: Self = Self {
        width: 32,
        polynomial: 0x1edc6f41,
        initial: 0xffffffff,
        reflect_input: true,
        reflect_output: true,
        xor_output: 0xffffffff,
    };

    fn mask(&self) -> u64 {
        u64::MAX >> (64 - self.width)
    }

    pub fn validate(&self) -> Result<()> {
        if !(1..=64).contains(&self.width) {
            return Err(Error::InvalidConfiguration {
                reason: "invalid CRC width".into(),
            });
        }

        let mask = self.mask();

        if self.polynomial == 0
            || self.polynomial > mask
            || self.initial > mask
            || self.xor_output > mask
        {
            return Err(Error::InvalidConfiguration {
                reason: "invalid CRC parameters".into(),
            });
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Crc {
    config: CrcConfig,
    state: u64,
    mask: u64,
    top_bit: u64,
}

impl Crc {
    pub fn new(config: CrcConfig) -> Result<Self> {
        config.validate()?;

        Ok(Self {
            state: config.initial,
            mask: config.mask(),
            top_bit: 1u64 << (config.width - 1),
            config,
        })
    }

    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            let input = if self.config.reflect_input {
                byte.reverse_bits()
            } else {
                byte
            };

            for shift in (0..8).rev() {
                let input_bit = (input >> shift) & 1;
                let top = self.state & self.top_bit != 0;

                self.state = (self.state << 1) & self.mask;

                if top ^ (input_bit != 0) {
                    self.state ^= self.config.polynomial;
                }
            }
        }
    }

    pub fn finalize(&self) -> u64 {
        let mut result = self.state;

        if self.config.reflect_output {
            result = result.reverse_bits() >> (64 - self.config.width);
        }

        (result ^ self.config.xor_output) & self.mask
    }

    pub fn reset(&mut self) {
        self.state = self.config.initial;
    }
}

pub fn crc_checksum(data: &[u8], config: CrcConfig) -> Result<u64> {
    let mut crc = Crc::new(config)?;
    crc.update(data);
    Ok(crc.finalize())
}
