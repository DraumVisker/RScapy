use std::net::{Ipv4Addr, Ipv6Addr};

use super::advanced_builder::{self, ChecksumMode, Ipv4Config, Network, TcpConfig, UdpConfig};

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
    Raw(Vec<u8>),
}

impl LayerSpec {
    pub fn name(&self) -> &str {
        match self {
            Self::Ethernet { .. } => "ethernet",
            Self::Ipv4 { .. } => "ipv4",
            Self::Ipv6 { .. } => "ipv6",
            Self::Udp { .. } => "udp",
            Self::Tcp { .. } => "tcp",
            Self::Raw(_) => "raw",
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Ethernet { .. } => 0,

            Self::Ipv4 { .. } | Self::Ipv6 { .. } => 1,

            Self::Udp { .. } | Self::Tcp { .. } => 2,

            Self::Raw(_) => 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LayerStack {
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

    fn validate_layer(layer: &LayerSpec) -> Result<(), String> {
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
                && layer.rank() <= previous.rank()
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
            hop_limit: self.hop_limit.or(other.hop_limit),
            identification: self.identification.or(other.identification),
            tcp: self.tcp.or(other.tcp),
        })
    }

    pub fn build(&self) -> Result<BuiltPacket, String> {
        let (ethernet, layers) = match self.layers.first() {
            Some(LayerSpec::Ethernet {
                source,
                destination,
            }) => (Some((*source, *destination)), &self.layers[1..]),

            _ => (None, self.layers.as_slice()),
        };

        let (ip, transport_and_payload) = layers.split_first().ok_or("Missing network layer")?;

        let (transport, rest) = transport_and_payload
            .split_first()
            .ok_or("Missing transport layer")?;

        let payload = match rest {
            [] => &[][..],

            [LayerSpec::Raw(data)] => data.as_slice(),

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
                return Err("Expected TCP or UDP layer".into());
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

        match ethernet {
            Some((source, destination)) => {
                let frame = advanced_builder::ethernet(source, destination, ethertype, &bytes)?;

                Ok(BuiltPacket {
                    protocol: "ethernet".into(),
                    bytes: frame,
                })
            }

            None => Ok(BuiltPacket {
                protocol: protocol.into(),
                bytes,
            }),
        }
    }
}
