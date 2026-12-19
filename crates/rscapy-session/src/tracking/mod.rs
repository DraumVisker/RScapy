use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct FlowStatistics {
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Default)]
pub struct SessionTracker {
    flows: BTreeMap<String, FlowStatistics>,
}

impl SessionTracker {
    pub fn observe(&mut self, key: &str, packet_size: usize) -> Result<(), String> {
        if key.is_empty() || key.len() > 512 {
            return Err("Invalid flow identifier".into());
        }

        if self.flows.len() >= 65536 && !self.flows.contains_key(key) {
            return Err("Flow limit exceeded".into());
        }

        let stats = self.flows.entry(key.into()).or_default();

        stats.packets = stats.packets.saturating_add(1);
        stats.bytes = stats.bytes.saturating_add(packet_size as u64);

        Ok(())
    }

    pub fn get(&self, key: &str) -> Option<&FlowStatistics> {
        self.flows.get(key)
    }

    pub fn clear(&mut self) {
        self.flows.clear();
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}
