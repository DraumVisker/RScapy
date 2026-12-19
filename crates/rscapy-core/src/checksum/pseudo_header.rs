use std::net::{Ipv4Addr, Ipv6Addr};

use super::InternetChecksum;
use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PseudoHeader {
    Ipv4 {
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
        length: u16,
    },
    Ipv6 {
        source: Ipv6Addr,
        destination: Ipv6Addr,
        next_header: u8,
        length: u32,
    },
}

impl PseudoHeader {
    pub fn length(&self) -> u64 {
        match self {
            Self::Ipv4 { length, .. } => u64::from(*length),
            Self::Ipv6 { length, .. } => u64::from(*length),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ipv4 {
                source,
                destination,
                protocol,
                length,
            } => {
                let mut bytes = Vec::with_capacity(12);

                bytes.extend_from_slice(&source.octets());
                bytes.extend_from_slice(&destination.octets());
                bytes.extend_from_slice(&[0, *protocol]);
                bytes.extend_from_slice(&length.to_be_bytes());

                bytes
            }

            Self::Ipv6 {
                source,
                destination,
                next_header,
                length,
            } => {
                let mut bytes = Vec::with_capacity(40);

                bytes.extend_from_slice(&source.octets());
                bytes.extend_from_slice(&destination.octets());
                bytes.extend_from_slice(&length.to_be_bytes());
                bytes.extend_from_slice(&[0, 0, 0, *next_header]);

                bytes
            }
        }
    }

    pub fn checksum(&self, payload: &[u8]) -> Result<u16> {
        if self.length() != payload.len() as u64 {
            return Err(Error::InvalidField {
                field: "pseudo_header_length".into(),
                reason: "length does not match payload".into(),
            });
        }

        Ok(self.checksum_unchecked_length(payload))
    }

    pub fn checksum_unchecked_length(&self, payload: &[u8]) -> u16 {
        let mut checksum = InternetChecksum::new();

        checksum.update(&self.to_bytes());
        checksum.update(payload);

        checksum.finalize()
    }
}
