use std::collections::VecDeque;

use crate::backend::{CaptureBackend, CapturedFrame};

pub struct MemoryBackend {
    queue: VecDeque<CapturedFrame>,
    queued_bytes: usize,
    max_packets: usize,
    max_bytes: usize,
    link_type: i32,
}

impl MemoryBackend {
    pub fn new(link_type: i32, max_packets: usize, max_bytes: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            queued_bytes: 0,
            max_packets,
            max_bytes,
            link_type,
        }
    }

    pub fn transmit(&mut self, data: &[u8]) -> Result<(), String> {
        if self.queue.len() >= self.max_packets {
            return Err("Packet queue limit exceeded".into());
        }

        let total = self
            .queued_bytes
            .checked_add(data.len())
            .ok_or("Queue size overflow")?;

        if total > self.max_bytes {
            return Err("Packet queue memory limit exceeded".into());
        }

        let length = u32::try_from(data.len()).map_err(|error| error.to_string())?;

        self.queue.push_back(CapturedFrame {
            data: data.to_vec(),
            link_type: self.link_type,
            original_length: length,
        });

        self.queued_bytes = total;

        Ok(())
    }

    pub fn queued_packets(&self) -> usize {
        self.queue.len()
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }
}

impl CaptureBackend for MemoryBackend {
    fn next_frame(&mut self) -> Result<Option<CapturedFrame>, String> {
        let packet = self.queue.pop_front();

        if let Some(frame) = &packet {
            self.queued_bytes -= frame.data.len();
        }

        Ok(packet)
    }
}
