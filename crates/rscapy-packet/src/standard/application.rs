use super::dns;

pub fn dns_candidate(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }

    let source = u16::from_be_bytes([data[0], data[1]]);

    let destination = u16::from_be_bytes([data[2], data[3]]);

    if source != 53 && destination != 53 {
        return false;
    }

    let length = usize::from(u16::from_be_bytes([data[4], data[5]]));

    if length != data.len() {
        return false;
    }

    dns::parse(&data[8..]).is_ok()
}

use super::dhcp_protocol::{self, Kind};

struct Binding {
    name: &'static str,
    ports: (u16, u16),
    validate: fn(&[u8]) -> bool,
}

const BINDINGS: &[Binding] = &[
    Binding {
        name: "dns",
        ports: (53, 53),
        validate: dns_candidate,
    },
    Binding {
        name: "dhcp",
        ports: (67, 68),
        validate: |data| dhcp_protocol::parse(Kind::Dhcp, &data[8..]).is_ok(),
    },
    Binding {
        name: "bootp",
        ports: (67, 68),
        validate: |data| dhcp_protocol::parse(Kind::Bootp, &data[8..]).is_ok(),
    },
    Binding {
        name: "dhcpv6",
        ports: (546, 547),
        validate: |data| dhcp_protocol::parse(Kind::Dhcpv6, &data[8..]).is_ok(),
    },
];

pub fn select(data: &[u8]) -> Option<&'static str> {
    if data.len() < 8 {
        return None;
    }

    let source = u16::from_be_bytes([data[0], data[1]]);

    let destination = u16::from_be_bytes([data[2], data[3]]);

    let length = usize::from(u16::from_be_bytes([data[4], data[5]]));

    if length != data.len() {
        return None;
    }

    BINDINGS
        .iter()
        .find(|binding| {
            let (a, b) = binding.ports;

            let matches = if a == b {
                source == a || destination == a
            } else {
                (source, destination) == (a, b) || (source, destination) == (b, a)
            };

            matches && (binding.validate)(data)
        })
        .map(|binding| binding.name)
}
