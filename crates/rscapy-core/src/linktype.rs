//! Capture roots shared by file readers, writers and the packet catalog.
use crate::types::ProtocolId;
use std::collections::BTreeMap;

/// Application-specific capture roots in addition to the non-overridable defaults.
#[derive(Clone, Debug, Default)]
pub struct CaptureLinkTypes {
    custom: BTreeMap<u16, ProtocolId>,
}

impl CaptureLinkTypes {
    pub fn bind(&mut self, link: i32, protocol: ProtocolId) -> Result<(), String> {
        let id = u16::try_from(link).map_err(|_| format!("Invalid capture link type: {link}"))?;
        if is_standard(link) || self.custom.contains_key(&id) {
            return Err(format!("Occupied capture link type: {link}"));
        }
        self.custom.insert(id, protocol);
        Ok(())
    }

    /// Explicit non-standard roots, in link-number order.
    pub fn custom(&self) -> impl Iterator<Item = (u16, &ProtocolId)> {
        self.custom.iter().map(|(&link, id)| (link, id))
    }

    pub fn targets(&self) -> impl Iterator<Item = &ProtocolId> {
        self.custom.values()
    }

    pub fn resolve(&self, link: i32, bytes: &[u8]) -> Result<&str, String> {
        if let Ok(id) = u16::try_from(link)
            && let Some(target) = self.custom.get(&id)
        {
            return Ok(target.as_str());
        }
        protocol(link, bytes)
    }

    /// Linux DLT_RAW (12) is stored as LINKTYPE_RAW (101) on disk.
    pub fn file_id(&self, link: i32) -> Result<u16, String> {
        if let Ok(id) = u16::try_from(link)
            && (is_standard(link) || self.custom.contains_key(&id))
        {
            return Ok(if id == 12 { 101 } else { id });
        }
        Err(format!("Unsupported export link type: {link}"))
    }
}
const FIXED: &[(i32, &str)] = &[
    (1, "ethernet"),
    (105, "dot11"),
    (127, "radiotap"),
    (228, "ipv4"),
    (229, "ipv6"),
];

fn fixed(link: i32) -> Option<&'static str> {
    FIXED
        .iter()
        .find_map(|&(id, name)| (id == link).then_some(name))
}

pub fn is_standard(link: i32) -> bool {
    matches!(link, 12 | 101) || fixed(link).is_some()
}

pub fn protocol(link: i32, data: &[u8]) -> Result<&'static str, String> {
    if matches!(link, 12 | 101) {
        return match data.first().map(|byte| byte >> 4) {
            Some(4) => Ok("ipv4"),
            Some(6) => Ok("ipv6"),
            _ => Err("Unknown raw IP version".into()),
        };
    }
    fixed(link).ok_or_else(|| "Capture link type not supported by packet decoder".into())
}
