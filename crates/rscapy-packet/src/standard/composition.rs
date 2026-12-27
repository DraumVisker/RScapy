use std::net::{Ipv4Addr, Ipv6Addr};

use super::advanced_builder::{self, ChecksumMode, Ipv4Config, Network, TcpConfig, UdpConfig};

use super::{FieldValue, Fields, Kind, Protocol, ResourceLimits, StandardProtocol};

pub const MAX_LAYERS: usize = 32;
pub const MAX_PAYLOAD: usize = 65507;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerSpec {
    Ethernet {
        source: [u8; 6],
        destination: [u8; 6],
    },
    Ipv4 {
        source: Ipv4Addr,
        destination: Ipv4Addr,
    },
    Ipv6 {
        source: Ipv6Addr,
        destination: Ipv6Addr,
    },
    Udp {
        source: u16,
        destination: u16,
    },
    Tcp {
        source: u16,
        destination: u16,
    },
    Arp {
        operation: u16,
        sha: [u8; 6],
        spa: Ipv4Addr,
        tha: [u8; 6],
        tpa: Ipv4Addr,
    },
    Icmp {
        kind: u8,
        code: u8,
        id: u16,
        seq: u16,
    },
    Dns(DnsQuery),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery(Vec<u8>);

fn encode(kind: Kind, fields: Fields, payload: &[u8]) -> Result<Vec<u8>, String> {
    StandardProtocol::new(kind)
        .and_then(|codec| codec.encode(&fields, payload, &ResourceLimits::default()))
        .map_err(|e| e.to_string())
}

impl LayerSpec {
    fn follows(&self, previous: &Self) -> bool {
        match (previous, self) {
            (Self::Arp { .. }, _) => false,
            (_, Self::Arp { .. }) => matches!(previous, Self::Ethernet { .. }),
            (_, Self::Icmp { .. }) => matches!(previous, Self::Ipv4 { .. }),
            (_, Self::Dns(_)) => matches!(previous, Self::Udp { .. }),
            _ => self.rank() > previous.rank(),
        }
    }

    fn echo(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let Self::Icmp {
            kind,
            code,
            id,
            seq,
        } = self
        else {
            return Err("Expected ICMP echo layer".into());
        };
        // The standard ICMP header ends at the checksum; echo fields start the body.
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(&id.to_be_bytes());
        body.extend_from_slice(&seq.to_be_bytes());
        body.extend_from_slice(payload);
        encode(
            Kind::Icmp,
            Fields::from([
                ("type".into(), FieldValue::Unsigned((*kind).into())),
                ("code".into(), FieldValue::Unsigned((*code).into())),
            ]),
            &body,
        )
    }
    pub fn name(&self) -> &str {
        match self {
            Self::Ethernet { .. } => "ethernet",
            Self::Ipv4 { .. } => "ipv4",
            Self::Ipv6 { .. } => "ipv6",
            Self::Udp { .. } => "udp",
            Self::Tcp { .. } => "tcp",
            Self::Arp { .. } => "arp",
            Self::Icmp { .. } => "icmp",
            Self::Dns(_) => "dns",
            Self::Raw(_) => "raw",
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Ethernet { .. } => 0,

            Self::Ipv4 { .. } | Self::Ipv6 { .. } | Self::Arp { .. } => 1,

            Self::Udp { .. } | Self::Tcp { .. } | Self::Icmp { .. } => 2,

            Self::Raw(_) | Self::Dns(_) => 3,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum DefaultField {
    HopLimit,
    Identification,
    SourcePort,
    TcpSequence,
    TcpWindow,
    EchoId,
    EchoSequence,
    DnsId,
}

#[derive(Debug, Clone)]
pub struct LayerStack {
    defaults: u16,
    layers: Vec<LayerSpec>,
    hop_limit: Option<u8>,
    identification: Option<u16>,
    tcp: Option<TcpConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltPacket {
    pub protocol: String,
    pub bytes: Vec<u8>,
}

impl LayerStack {
    pub fn new(layer: LayerSpec) -> Result<Self, String> {
        Self::validate_layer(&layer)?;

        Ok(Self {
            layers: vec![layer],
            defaults: 0,
            hop_limit: None,
            identification: None,
            tcp: None,
        })
    }

    pub fn ipv4(source: Ipv4Addr, destination: Ipv4Addr, ttl: u8, id: u16) -> Result<Self, String> {
        let mut stack = Self::new(LayerSpec::Ipv4 {
            source,
            destination,
        })?;
        stack.hop_limit = Some(ttl);
        stack.identification = Some(id);
        Ok(stack)
    }

    pub fn ipv6(source: Ipv6Addr, destination: Ipv6Addr, hop_limit: u8) -> Result<Self, String> {
        let mut stack = Self::new(LayerSpec::Ipv6 {
            source,
            destination,
        })?;
        stack.hop_limit = Some(hop_limit);
        Ok(stack)
    }

    pub fn tcp(config: TcpConfig) -> Result<Self, String> {
        if config.checksum != ChecksumMode::Automatic {
            return Err("Composition requires automatic TCP checksums".into());
        }
        let mut stack = Self::new(LayerSpec::Tcp {
            source: config.source_port,
            destination: config.destination_port,
        })?;
        stack.tcp = Some(config);
        Ok(stack)
    }

    pub fn dns_query(name: &str, qtype: u16, id: u16, rd: bool) -> Result<Self, String> {
        if name.is_empty() || qtype == 0 {
            return Err("Expected a DNS name and a nonzero question type".into());
        }
        let mut query = super::construction::dns_query(name, qtype)?;
        query[..2].copy_from_slice(&id.to_be_bytes());
        query[2] = u8::from(rd);
        Self::new(LayerSpec::Dns(DnsQuery(query)))
    }

    fn validate_layer(layer: &LayerSpec) -> Result<(), String> {
        match layer {
            LayerSpec::Arp { operation, .. } if !matches!(operation, 1 | 2) => {
                return Err("Expected ARP request or reply".into());
            }
            LayerSpec::Icmp { kind, code, .. } if !matches!(kind, 0 | 8) || *code != 0 => {
                return Err("Expected ICMP echo request or reply with code zero".into());
            }
            _ => {}
        }
        if let LayerSpec::Raw(data) = layer
            && data.len() > MAX_PAYLOAD
        {
            return Err("Payload limit exceeded".into());
        }

        Ok(())
    }

    pub fn layers(&self) -> &[LayerSpec] {
        &self.layers
    }

    pub fn len(&self) -> usize {
        self.layers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    pub fn describe(&self) -> String {
        self.layers
            .iter()
            .map(LayerSpec::name)
            .collect::<Vec<_>>()
            .join(" / ")
    }

    pub fn compose(&self, other: &Self) -> Result<Self, String> {
        let total = self
            .len()
            .checked_add(other.len())
            .ok_or("Layer count overflow")?;

        if total > MAX_LAYERS {
            return Err("Layer limit exceeded".into());
        }

        let mut candidate = self.layers.clone();

        for layer in &other.layers {
            Self::validate_layer(layer)?;

            if let Some(previous) = candidate.last()
                && !layer.follows(previous)
            {
                return Err(format!(
                    "Invalid composition: {} / {}",
                    previous.name(),
                    layer.name()
                ));
            }

            candidate.push(layer.clone());
        }

        Ok(Self {
            layers: candidate,
            defaults: self.defaults | other.defaults,
            hop_limit: self.hop_limit.or(other.hop_limit),
            identification: self.identification.or(other.identification),
            tcp: self.tcp.or(other.tcp),
        })
    }

    /// Record omitted constructor arguments, including when an explicit value would equal the default.
    pub fn with_defaults(mut self, fields: &[DefaultField]) -> Self {
        for &field in fields {
            self.defaults |= 1 << field as u16;
        }
        self
    }

    /// Vary only marked scalar defaults, then use normal wire validation and checksums.
    pub fn build_fuzzed(mut self, mut seed: u64) -> Result<BuiltPacket, String> {
        use DefaultField::*;
        let omitted = |field: DefaultField| self.defaults & (1 << field as u16) != 0;
        // SplitMix64 for repeatable synthetic samples, not security-sensitive randomness.
        let mut next = || {
            seed = seed.wrapping_add(0x9e3779b97f4a7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            z ^ (z >> 31)
        };
        if omitted(HopLimit) {
            self.hop_limit = Some(1 + (next() % 255) as u8);
        }
        if omitted(Identification) {
            self.identification = Some(next() as u16);
        }
        for layer in &mut self.layers {
            match layer {
                LayerSpec::Tcp { source, .. } | LayerSpec::Udp { source, .. }
                    if omitted(SourcePort) =>
                {
                    *source = 49152 + (next() % 16384) as u16;
                    if let Some(tcp) = &mut self.tcp {
                        tcp.source_port = *source;
                    }
                }
                LayerSpec::Icmp { id, seq, .. } => {
                    if omitted(EchoId) {
                        *id = next() as u16;
                    }
                    if omitted(EchoSequence) {
                        *seq = next() as u16;
                    }
                }
                LayerSpec::Dns(query) if omitted(DnsId) => {
                    query.0[..2].copy_from_slice(&(next() as u16).to_be_bytes())
                }
                _ => {}
            }
        }
        if let Some(tcp) = &mut self.tcp {
            if omitted(TcpSequence) {
                tcp.sequence = next() as u32;
            }
            if omitted(TcpWindow) {
                tcp.window = 1 + (next() % 65535) as u16;
            }
        }
        self.build()
    }

    pub fn build(&self) -> Result<BuiltPacket, String> {
        match self.layers.as_slice() {
            [LayerSpec::Dns(query)] => {
                return Ok(BuiltPacket {
                    protocol: "dns".into(),
                    bytes: query.0.clone(),
                });
            }
            [icmp @ LayerSpec::Icmp { .. }, rest @ ..] => {
                let payload = match rest {
                    [] => &[][..],
                    [LayerSpec::Raw(data)] => data,
                    _ => return Err("Expected raw echo data".into()),
                };
                return Ok(BuiltPacket {
                    protocol: "icmp".into(),
                    bytes: icmp.echo(payload)?,
                });
            }
            _ => {}
        }
        let (ethernet, layers) = match self.layers.first() {
            Some(LayerSpec::Ethernet {
                source,
                destination,
            }) => (Some((*source, *destination)), &self.layers[1..]),

            _ => (None, self.layers.as_slice()),
        };

        let (protocol, ethertype, bytes) = self.build_network(layers)?;
        if let Some((source, destination)) = ethernet {
            Ok(BuiltPacket {
                protocol: "ethernet".into(),
                bytes: advanced_builder::ethernet(source, destination, ethertype, &bytes)?,
            })
        } else {
            Ok(BuiltPacket {
                protocol: protocol.into(),
                bytes,
            })
        }
    }

    fn build_network(&self, layers: &[LayerSpec]) -> Result<(&'static str, u16, Vec<u8>), String> {
        if let [
            LayerSpec::Arp {
                operation,
                sha,
                spa,
                tha,
                tpa,
            },
        ] = layers
        {
            let fields = Fields::from([
                (
                    "operation".into(),
                    FieldValue::Unsigned((*operation).into()),
                ),
                ("sha".into(), FieldValue::Bytes(sha.to_vec())),
                ("spa".into(), FieldValue::Bytes(spa.octets().to_vec())),
                ("tha".into(), FieldValue::Bytes(tha.to_vec())),
                ("tpa".into(), FieldValue::Bytes(tpa.octets().to_vec())),
            ]);
            return Ok(("arp", 0x0806, encode(Kind::Arp, fields, &[])?));
        }
        let (ip, transport_and_payload) = layers.split_first().ok_or("Missing network layer")?;

        let (transport, rest) = transport_and_payload
            .split_first()
            .ok_or("Missing transport layer")?;

        let payload = match rest {
            [] => &[][..],

            [LayerSpec::Raw(data)] => data.as_slice(),
            [LayerSpec::Dns(query)] => query.0.as_slice(),

            _ => {
                return Err("Unsupported payload composition".into());
            }
        };

        let network = match ip {
            LayerSpec::Ipv4 {
                source,
                destination,
            } => Network::Ipv4 {
                source: *source,
                destination: *destination,
            },

            LayerSpec::Ipv6 {
                source,
                destination,
            } => Network::Ipv6 {
                source: *source,
                destination: *destination,
            },

            _ => {
                return Err("Expected IPv4 or IPv6 layer".into());
            }
        };

        let (number, segment) = match transport {
            LayerSpec::Icmp { .. } => (1, transport.echo(payload)?),
            LayerSpec::Udp {
                source,
                destination,
            } => (
                17,
                advanced_builder::udp(
                    network,
                    UdpConfig {
                        source_port: *source,
                        destination_port: *destination,
                        checksum: ChecksumMode::Automatic,
                    },
                    payload,
                )?,
            ),

            LayerSpec::Tcp {
                source,
                destination,
            } => (
                6,
                advanced_builder::tcp(
                    network,
                    self.tcp.unwrap_or(TcpConfig {
                        source_port: *source,
                        destination_port: *destination,
                        ..TcpConfig::default()
                    }),
                    &[],
                    payload,
                )?,
            ),

            _ => {
                return Err("Expected TCP, UDP or ICMP layer".into());
            }
        };

        let (protocol, ethertype, bytes) = match ip {
            LayerSpec::Ipv4 {
                source,
                destination,
            } => (
                "ipv4",
                0x0800,
                advanced_builder::ipv4(
                    Ipv4Config {
                        source: *source,
                        destination: *destination,
                        protocol: number,
                        ttl: self.hop_limit.unwrap_or(64),
                        identification: self.identification.unwrap_or(0),
                        flags_fragment: 0,
                        checksum: ChecksumMode::Automatic,
                    },
                    &[],
                    &segment,
                )?,
            ),

            LayerSpec::Ipv6 {
                source,
                destination,
            } => (
                "ipv6",
                0x86dd,
                advanced_builder::ipv6(
                    *source,
                    *destination,
                    number,
                    self.hop_limit.unwrap_or(64),
                    &segment,
                )?,
            ),

            _ => {
                return Err("Unsupported network layer".into());
            }
        };

        Ok((protocol, ethertype, bytes))
    }
}
