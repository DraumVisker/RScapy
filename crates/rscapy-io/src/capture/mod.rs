use crate::backend::{CaptureBackend, CapturedFrame};

pub struct LiveCapture {
    handle: pcap::Capture<pcap::Active>,
    link_type: i32,
    max_frame_size: usize,
}

impl LiveCapture {
    pub fn open(interface: &str, filter: Option<&str>) -> Result<Self, String> {
        let mut handle = pcap::Capture::from_device(interface)
            .map_err(|error| error.to_string())?
            .promisc(false)
            .snaplen(65535)
            .timeout(1000)
            .open()
            .map_err(|error| error.to_string())?;

        if let Some(filter) = filter {
            handle
                .filter(filter, true)
                .map_err(|error| error.to_string())?;
        }

        let link_type = handle.get_datalink().0;

        Ok(Self {
            handle,
            link_type,
            max_frame_size: 65535,
        })
    }
}

impl CaptureBackend for LiveCapture {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>, String> {
        match self.handle.next_packet() {
            Ok(packet) => {
                if packet.data.len() > self.max_frame_size {
                    return Err("Frame size limit exceeded".into());
                }

                Ok(Some(CapturedFrame {
                    data: packet.data.to_vec(),
                    link_type: self.link_type,
                    original_length: packet.header.len,
                }))
            }

            Err(pcap::Error::TimeoutExpired) => Ok(None),

            Err(error) => Err(error.to_string()),
        }
    }
}
