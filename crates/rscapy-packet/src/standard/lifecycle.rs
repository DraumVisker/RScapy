use super::{
    catalog::Catalog,
    manipulation,
    normalize::{self, UdpChecksum},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteDifference {
    pub offset: usize,

    pub before: Option<u8>,

    pub after: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketDifference {
    pub original_length: usize,

    pub modified_length: usize,

    pub changed_positions: usize,

    pub differences: Vec<ByteDifference>,

    pub omitted: usize,
}

/// Source metadata is independent of the current editing revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMetadata {
    /// Capture time, or creation time for a locally constructed packet.
    pub time_micros: i64,
    pub wirelen: Option<u32>,
    pub link_type: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct PacketDocument {
    metadata: PacketMetadata,
    original: Vec<u8>,

    current: Vec<u8>,

    max_size: usize,

    undo: Vec<Vec<u8>>,

    redo: Vec<Vec<u8>>,

    max_history: usize,
}

impl PacketDocument {
    pub fn new(bytes: Vec<u8>, max_size: usize) -> Result<Self, String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let micros = match now {
            Ok(elapsed) => elapsed.as_micros() as i128,
            Err(before) => -(before.duration().as_micros() as i128),
        };
        let metadata = PacketMetadata {
            time_micros: i64::try_from(micros).map_err(|_| "Creation time overflow")?,
            wirelen: None,
            link_type: None,
        };
        Self::with_metadata(bytes, max_size, metadata)
    }

    pub fn from_capture(
        bytes: Vec<u8>,
        max_size: usize,
        seconds: i64,
        microseconds: i64,
        wirelen: u32,
        link_type: i32,
    ) -> Result<Self, String> {
        if !(0..1_000_000).contains(&microseconds) || bytes.len() > wirelen as usize {
            return Err("Invalid capture metadata".into());
        }
        let micros = i128::from(seconds) * 1_000_000 + i128::from(microseconds);
        let metadata = PacketMetadata {
            time_micros: i64::try_from(micros).map_err(|_| "Capture time overflow")?,
            wirelen: Some(wirelen),
            link_type: Some(link_type),
        };
        Self::with_metadata(bytes, max_size, metadata)
    }

    fn with_metadata(
        bytes: Vec<u8>,
        max_size: usize,
        metadata: PacketMetadata,
    ) -> Result<Self, String> {
        if max_size == 0 || max_size > 16 * 1024 * 1024 || bytes.len() > max_size {
            return Err("Invalid packet resource limit".into());
        }

        Ok(Self {
            metadata,
            original: bytes.clone(),

            current: bytes,

            max_size,

            undo: Vec::new(),

            redo: Vec::new(),

            max_history: 16,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.current
    }

    pub fn original(&self) -> &[u8] {
        &self.original
    }

    pub fn metadata(&self) -> PacketMetadata {
        self.metadata
    }

    /// Fork an independent revision without copying the undo/redo stacks.
    pub fn snapshot_with_bytes(&self, bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() > self.max_size {
            return Err("Packet size limit exceeded".into());
        }
        Ok(Self {
            metadata: self.metadata,
            original: self.original.clone(),
            current: bytes,
            max_size: self.max_size,
            undo: Vec::new(),
            redo: Vec::new(),
            max_history: self.max_history,
        })
    }

    pub fn is_modified(&self) -> bool {
        self.original != self.current
    }

    pub fn duplicate(&self) -> Self {
        self.clone()
    }

    fn bounded_push(history: &mut Vec<Vec<u8>>, bytes: Vec<u8>, limit: usize) {
        if history.len() >= limit {
            history.remove(0);
        }

        history.push(bytes);
    }

    fn commit(&mut self, candidate: Vec<u8>) -> Result<(), String> {
        if candidate.len() > self.max_size {
            return Err("Packet size limit exceeded".into());
        }

        if candidate == self.current {
            return Ok(());
        }

        let old = std::mem::replace(&mut self.current, candidate);

        Self::bounded_push(&mut self.undo, old, self.max_history);

        self.redo.clear();

        Ok(())
    }

    pub fn replace(
        &mut self,
        offset: usize,
        length: usize,
        replacement: &[u8],
    ) -> Result<(), String> {
        let result =
            manipulation::replace_bytes(&self.current, offset, length, replacement, self.max_size)?;

        self.commit(result)
    }

    pub fn insert(&mut self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        self.replace(offset, 0, bytes)
    }

    pub fn remove(&mut self, offset: usize, length: usize) -> Result<(), String> {
        self.replace(offset, length, &[])
    }

    pub fn remove_layer_raw(&mut self, first: &str, index: usize) -> Result<(), String> {
        let catalog = Catalog::current()?;

        let decoded = catalog.decode(first, &self.current)?;

        let layer = decoded.layers.get(index).ok_or("Unknown layer index")?;

        self.remove(layer.offset, layer.length)
    }

    pub fn insert_before_layer_raw(
        &mut self,
        first: &str,
        index: usize,
        bytes: &[u8],
    ) -> Result<(), String> {
        let catalog = Catalog::current()?;

        let decoded = catalog.decode(first, &self.current)?;

        let layer = decoded.layers.get(index).ok_or("Unknown layer index")?;

        self.insert(layer.offset, bytes)
    }

    pub fn set_unsigned_ip(
        &mut self,
        layer: usize,
        field: &str,
        value: u128,
    ) -> Result<(), String> {
        let candidate = manipulation::edit_unsigned_ip(&self.current, layer, field, value)?;

        self.commit(candidate)
    }

    pub fn normalize_ip(&mut self) -> Result<(), String> {
        let candidate = normalize::normalize(&self.current, UdpChecksum::Calculate)?;

        self.commit(candidate)
    }

    pub fn undo(&mut self) -> bool {
        let Some(previous) = self.undo.pop() else {
            return false;
        };

        let current = std::mem::replace(&mut self.current, previous);

        Self::bounded_push(&mut self.redo, current, self.max_history);

        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(next) = self.redo.pop() else {
            return false;
        };

        let current = std::mem::replace(&mut self.current, next);

        Self::bounded_push(&mut self.undo, current, self.max_history);

        true
    }

    pub fn reset(&mut self) -> Result<(), String> {
        self.commit(self.original.clone())
    }

    pub fn differences(&self, limit: usize) -> PacketDifference {
        compare(&self.original, &self.current, limit)
    }
}

pub fn compare(before: &[u8], after: &[u8], limit: usize) -> PacketDifference {
    let mut differences = Vec::new();

    let mut changed_positions = 0;

    let limit = limit.min(65536);

    for offset in 0..before.len().max(after.len()) {
        let old = before.get(offset).copied();

        let new = after.get(offset).copied();

        if old != new {
            changed_positions += 1;

            if differences.len() < limit {
                differences.push(ByteDifference {
                    offset,

                    before: old,

                    after: new,
                });
            }
        }
    }

    PacketDifference {
        original_length: before.len(),

        modified_length: after.len(),

        changed_positions,

        omitted: changed_positions - differences.len(),

        differences,
    }
}

pub fn render_difference(difference: &PacketDifference) -> String {
    use std::fmt::Write as _;

    let mut output = String::new();

    let _ = writeln!(output, "Original length: {}", difference.original_length);

    let _ = writeln!(output, "Modified length: {}", difference.modified_length);

    let _ = writeln!(
        output,
        "Changed positions: {}",
        difference.changed_positions
    );

    for entry in &difference.differences {
        let old = entry
            .before
            .map_or_else(|| "--".into(), |byte| format!("{byte:02x}"));

        let new = entry
            .after
            .map_or_else(|| "--".into(), |byte| format!("{byte:02x}"));

        let _ = writeln!(output, "Offset {}: {} -> {}", entry.offset, old, new,);
    }

    let _ = writeln!(output, "Omitted positions: {}", difference.omitted);

    output
}

impl PacketDocument {
    pub fn insert_ipv6_extension(
        &mut self,
        kind: super::layer_engine::ExtensionType,
    ) -> Result<(), String> {
        let result = super::layer_engine::insert_empty_extension(self.bytes(), kind)?;

        self.commit(result)
    }

    pub fn remove_ipv6_extension(&mut self, index: usize) -> Result<(), String> {
        let result = super::layer_engine::remove_extension(self.bytes(), index)?;

        self.commit(result)
    }
}

impl PacketDocument {
    pub fn resolve_ipv4_udp_dependencies(
        &mut self,
        explicit: super::dependency_ip::ExplicitIpv4Udp,
        policy: super::dependency::ResolutionPolicy,
    ) -> Result<super::dependency::ResolutionReport, String> {
        let output = super::dependency_ip::resolve_ipv4_udp(self.bytes(), explicit, policy)?;

        self.commit(output.bytes)?;

        Ok(output.report)
    }
}
