pub trait TransmissionBackend {
    fn transmit_frame(&mut self, data: &[u8]) -> Result<(), String>;
}

impl TransmissionBackend for crate::memory::MemoryBackend {
    fn transmit_frame(&mut self, data: &[u8]) -> Result<(), String> {
        self.transmit(data)
    }
}

/// A live single-frame transmitter.
/// Opening an interface is an explicit operation.
pub struct LiveTransmitter {
    handle: pcap::Capture<pcap::Active>,
    link_type: i32,
    max_frame_size: usize,
}

impl LiveTransmitter {
    pub fn open(interface: &str, max_frame_size: usize) -> Result<Self, String> {
        if interface.is_empty() || interface == "any" {
            return Err("Select a concrete interface".into());
        }

        if max_frame_size == 0 || max_frame_size > 65535 {
            return Err("Invalid frame size limit".into());
        }

        let handle = pcap::Capture::from_device(interface)
            .map_err(|error| error.to_string())?
            .promisc(false)
            .open()
            .map_err(|error| error.to_string())?;

        let link_type = handle.get_datalink().0;

        Ok(Self {
            handle,
            link_type,
            max_frame_size,
        })
    }

    pub fn link_type(&self) -> i32 {
        self.link_type
    }
}

impl TransmissionBackend for LiveTransmitter {
    fn transmit_frame(&mut self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() || data.len() > self.max_frame_size {
            return Err("Invalid frame size".into());
        }

        self.handle
            .sendpacket(data)
            .map_err(|error| error.to_string())
    }
}

pub mod validated;

pub mod ipv4;
