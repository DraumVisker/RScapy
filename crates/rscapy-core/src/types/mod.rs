use std::fmt;
use std::sync::Arc;

use crate::error::{Error, Result};

/// Shared, immutable packet storage.
pub type PacketBytes = Arc<[u8]>;

/// Offset within a binary buffer.
pub type ByteOffset = usize;

/// Length of a binary buffer.
pub type ByteLength = usize;

/// Unique, extensible protocol identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolId(String);

impl ProtocolId {
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let name = name.into();

        let valid = !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));

        if !valid {
            return Err(Error::InvalidField {
                field: "protocol_id".into(),
                reason: "invalid protocol identifier".into(),
            });
        }

        Ok(Self(name.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProtocolId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Byte ordering used by binary fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ByteOrder {
    #[default]
    BigEndian,
    LittleEndian,
}

/// Packet decoding behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DecodeMode {
    #[default]
    Strict,
    Permissive,
}

/// Packet encoding behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncodeMode {
    #[default]
    Automatic,
    Manual,
}

/// Direction of captured network traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacketDirection {
    Inbound,
    Outbound,

    #[default]
    Unknown,
}

/// Link-layer identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkType(pub u32);

impl LinkType {
    pub const NULL: Self = Self(0);
    pub const ETHERNET: Self = Self(1);
    pub const RAW_IP: Self = Self(101);
    pub const IEEE802_11: Self = Self(105);
    pub const LINUX_SLL: Self = Self(113);
    pub const RADIOTAP: Self = Self(127);
    pub const LINUX_SLL2: Self = Self(276);
}

/// Bit ordering within a binary stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BitOrder {
    #[default]
    MsbFirst,
    LsbFirst,
}
