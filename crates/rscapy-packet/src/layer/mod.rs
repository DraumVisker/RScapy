use rscapy_core::types::ProtocolId;
use rscapy_fields::value::{FieldValue, Fields};

#[derive(Debug, Clone)]
pub struct Layer {
    pub protocol: ProtocolId,
    pub fields: Fields,
    pub offset: usize,
    pub length: usize,
}

impl Layer {
    pub fn getfieldval(&self, name: &str) -> Option<&FieldValue> {
        public_field(self.protocol.as_str(), &self.fields, name)
    }
}

/// Resolve read-only aliases without duplicating fields in the wire schema.
pub(crate) fn public_field<'a>(
    protocol: &str,
    fields: &'a Fields,
    name: &str,
) -> Option<&'a FieldValue> {
    if name.starts_with('_') {
        return None;
    }
    fields.get(name).or_else(|| {
        let key = match (protocol, name) {
            ("ipv4" | "udp", "len") => "length",
            ("ipv4" | "udp" | "tcp" | "icmp" | "icmpv6", "chksum") => "checksum",
            ("ipv4", "proto") => "protocol",
            ("ipv4", "frag") => "fragment",
            ("ipv6", "tc") => "traffic_class",
            ("ipv6", "fl") => "flow_label",
            ("ipv6", "plen") => "payload_length",
            ("ipv6", "nh") => "next_header",
            ("ipv6", "hlim") => "hop_limit",
            ("tcp", "dataofs") => "data_offset",
            ("tcp", "urgptr") => "urgent",
            ("ethernet" | "vlan", "type") => "ethertype",
            ("vlan", "vlan") => "vid",
            ("vlan", "prio") => "pcp",
            ("arp", "op") => "operation",
            ("arp", "hwtype") => "htype",
            ("arp", "hwlen") => "hlen",
            ("arp", "psrc") => "spa",
            ("arp", "pdst") => "tpa",
            ("arp", "hwsrc") => "sha",
            ("arp", "hwdst") => "tha",
            _ => return None,
        };
        fields.get(key)
    })
}
