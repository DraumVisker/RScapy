use crate::raw::RawPacket;
use rscapy_core::error::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutation {
    Replace { offset: usize, bytes: Vec<u8> },
    Insert { offset: usize, bytes: Vec<u8> },
    Remove { offset: usize, length: usize },
    Resize { length: usize, fill: u8 },
    Xor { offset: usize, mask: u8 },
}

impl Mutation {
    pub fn apply(&self, packet: &mut RawPacket) -> Result<()> {
        match self {
            Self::Replace { offset, bytes } => packet.replace(*offset, bytes),

            Self::Insert { offset, bytes } => packet.insert(*offset, bytes),

            Self::Remove { offset, length } => packet.remove(*offset, *length),

            Self::Resize { length, fill } => packet.resize(*length, *fill),

            Self::Xor { offset, mask } => packet.xor_byte(*offset, *mask),
        }
    }
}

pub fn apply_transaction(packet: &mut RawPacket, operations: &[Mutation]) -> Result<()> {
    let mut candidate = packet.clone();

    for operation in operations {
        operation.apply(&mut candidate)?;
    }

    *packet = candidate;

    Ok(())
}
