use std::io::{self, Write};

const SECTION_HEADER: u32 = 0x0a0d0d0a;
const INTERFACE_DESCRIPTION: u32 = 1;
const ENHANCED_PACKET: u32 = 6;
pub(crate) const MAX_INTERFACES: usize = 256;

pub struct PcapNgWriter<W: Write> {
    output: W,
    interfaces: Vec<u32>,
}

impl<W: Write> PcapNgWriter<W> {
    pub fn new(output: W) -> io::Result<Self> {
        let mut writer = Self {
            output,
            interfaces: Vec::new(),
        };

        let mut body = Vec::new();

        body.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());

        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&u64::MAX.to_le_bytes());

        writer.block(SECTION_HEADER, &body)?;

        Ok(writer)
    }

    fn block(&mut self, kind: u32, body: &[u8]) -> io::Result<()> {
        let padding = (4 - body.len() % 4) % 4;

        let length = body
            .len()
            .checked_add(padding)
            .and_then(|value| value.checked_add(12))
            .ok_or_else(|| io::Error::other("Block length overflow"))?;

        let length = u32::try_from(length).map_err(io::Error::other)?;

        self.output.write_all(&kind.to_le_bytes())?;
        self.output.write_all(&length.to_le_bytes())?;
        self.output.write_all(body)?;
        self.output.write_all(&[0; 3][..padding])?;
        self.output.write_all(&length.to_le_bytes())?;

        Ok(())
    }

    pub fn add_interface(&mut self, link_type: u16, snaplen: u32) -> io::Result<u32> {
        if snaplen == 0 || self.interfaces.len() >= MAX_INTERFACES {
            return Err(io::Error::other("Invalid interface configuration"));
        }

        let id = u32::try_from(self.interfaces.len()).map_err(io::Error::other)?;

        let mut body = Vec::new();

        body.extend_from_slice(&link_type.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&snaplen.to_le_bytes());

        self.block(INTERFACE_DESCRIPTION, &body)?;

        self.interfaces.push(snaplen);

        Ok(id)
    }

    pub fn packet(
        &mut self,
        interface: u32,
        timestamp_micros: u64,
        original_length: u32,
        data: &[u8],
    ) -> io::Result<()> {
        let snaplen = self
            .interfaces
            .get(interface as usize)
            .ok_or_else(|| io::Error::other("Unknown interface"))?;

        let captured = u32::try_from(data.len()).map_err(io::Error::other)?;

        if captured > *snaplen || captured > original_length || data.len() > 16 * 1024 * 1024 {
            return Err(io::Error::other("Invalid captured packet length"));
        }

        let high = (timestamp_micros >> 32) as u32;
        let low = timestamp_micros as u32;

        let mut body = Vec::with_capacity(20 + data.len());

        for value in [interface, high, low, captured, original_length] {
            body.extend_from_slice(&value.to_le_bytes());
        }

        body.extend_from_slice(data);

        self.block(ENHANCED_PACKET, &body)
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.output.flush()?;

        Ok(self.output)
    }
}
