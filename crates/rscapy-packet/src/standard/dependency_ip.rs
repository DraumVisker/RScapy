use super::{
    dependency::{DependencyGraph, DependencyRule, FieldState, ResolutionPolicy, ResolutionReport},
    dependency_wire::{self, WireField},
};

#[derive(Debug, Clone, Copy, Default)]
pub struct ExplicitIpv4Udp {
    pub ip_length: Option<u16>,
    pub ip_checksum: Option<u16>,
    pub udp_length: Option<u16>,
    pub udp_checksum: Option<u16>,
}

#[derive(Debug)]
pub struct DependencyOutput {
    pub bytes: Vec<u8>,
    pub fields: FieldState,
    pub report: ResolutionReport,
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u64;

    for chunk in bytes.chunks(2) {
        let high = u16::from(chunk[0]) << 8;

        let low = u16::from(chunk.get(1).copied().unwrap_or(0));

        sum += u64::from(high | low);
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !(sum as u16)
}

fn ip_length(_state: &FieldState, bytes: &[u8]) -> Result<u128, String> {
    Ok(bytes.len() as u128)
}

// Called only by rules registered after IPv4 header validation.
fn header_len(bytes: &[u8]) -> usize {
    usize::from(bytes[0] & 15) * 4
}

fn udp_length(_state: &FieldState, bytes: &[u8]) -> Result<u128, String> {
    let length = bytes
        .len()
        .checked_sub(header_len(bytes))
        .ok_or("Invalid UDP boundaries")?;

    Ok(length as u128)
}

fn ip_checksum(state: &FieldState, bytes: &[u8]) -> Result<u128, String> {
    let mut header = bytes[..header_len(bytes)].to_vec();

    let length = u16::try_from(state.value("ipv4.length")?).map_err(|_| "IPv4 length overflow")?;

    header[2..4].copy_from_slice(&length.to_be_bytes());

    header[10..12].fill(0);

    Ok(u128::from(checksum(&header)))
}

fn udp_checksum(state: &FieldState, bytes: &[u8]) -> Result<u128, String> {
    let mut segment = bytes[header_len(bytes)..].to_vec();

    if segment.len() < 8 {
        return Err("Truncated UDP header".into());
    }

    let length = u16::try_from(state.value("udp.length")?).map_err(|_| "UDP length overflow")?;

    if usize::from(length) != segment.len() {
        return Err("Automatic UDP checksum requires consistent UDP length".into());
    }

    let actual_ip_length = state.value("ipv4.length")?;

    if actual_ip_length != bytes.len() as u128 {
        return Err("Automatic UDP checksum requires consistent IPv4 length".into());
    }

    segment[4..6].copy_from_slice(&length.to_be_bytes());

    segment[6..8].fill(0);

    let mut pseudo = Vec::new();

    pseudo.extend_from_slice(&bytes[12..20]);

    pseudo.extend_from_slice(&[0, 17]);

    pseudo.extend_from_slice(&length.to_be_bytes());

    pseudo.extend_from_slice(&segment);

    let result = checksum(&pseudo);

    Ok(u128::from(if result == 0 { 0xffff } else { result }))
}

fn wire_field(name: &str, byte_offset: usize) -> WireField {
    WireField {
        name: name.into(),
        bit_offset: byte_offset * 8,
        bit_width: 16,
    }
}

pub fn resolve_ipv4_udp(
    original: &[u8],
    explicit: ExplicitIpv4Udp,
    policy: ResolutionPolicy,
) -> Result<DependencyOutput, String> {
    if !(28..=65535).contains(&original.len()) {
        return Err("Invalid IPv4 UDP packet size".into());
    }

    let header = super::normalize::ipv4_header_len(original)?;
    if original[9] != 17 || original.len() < header + 8 {
        return Err("Expected a complete IPv4 UDP header".into());
    }

    let fragment = u16::from_be_bytes([original[6], original[7]]);

    if fragment & 0x3fff != 0 {
        return Err("Fragment reassembly required".into());
    }

    let mut graph = DependencyGraph::default();

    graph.register(DependencyRule::new(
        "ipv4.length",
        Vec::new(),
        16,
        ip_length,
    ))?;

    graph.register(DependencyRule::new(
        "udp.length",
        Vec::new(),
        16,
        udp_length,
    ))?;

    graph.register(DependencyRule::new(
        "ipv4.checksum",
        vec!["ipv4.length".into()],
        16,
        ip_checksum,
    ))?;

    graph.register(DependencyRule::new(
        "udp.checksum",
        vec!["ipv4.length".into(), "udp.length".into()],
        16,
        udp_checksum,
    ))?;

    let mut fields = FieldState::default();

    for (name, value) in [
        ("ipv4.length", explicit.ip_length),
        ("ipv4.checksum", explicit.ip_checksum),
        ("udp.length", explicit.udp_length),
        ("udp.checksum", explicit.udp_checksum),
    ] {
        if let Some(value) = value {
            fields.set_explicit(name, u128::from(value));
        }
    }

    let report = graph.resolve(&mut fields, original, policy)?;

    let bytes = dependency_wire::apply(
        original,
        &fields,
        &[
            wire_field("ipv4.length", 2),
            wire_field("ipv4.checksum", 10),
            wire_field("udp.length", header + 4),
            wire_field("udp.checksum", header + 6),
        ],
    )?;

    Ok(DependencyOutput {
        bytes,
        fields,
        report,
    })
}
