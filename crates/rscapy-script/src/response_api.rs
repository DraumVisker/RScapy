use rhai::{Array, Dynamic, Engine, EvalAltResult, INT};
use rscapy_io::transmit::validated::WireKind;

use rscapy_packet::standard::{boundary, ipv6_extensions};

use crate::{native_packet::NativePacket, packet_list::NativePacketList};

mod paired;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: String) -> Box<EvalAltResult> {
    message.into()
}

#[derive(Debug, Clone)]
pub struct ResponseSet {
    responses: NativePacketList,
    unmatched: usize,
    invalid: usize,
}

impl ResponseSet {
    pub fn answered(&self) -> usize {
        self.responses.len()
    }

    pub fn unmatched(&self) -> usize {
        self.unmatched
    }

    pub fn invalid(&self) -> usize {
        self.invalid
    }

    pub fn responses(&self) -> NativePacketList {
        self.responses.clone()
    }

    pub fn summary(&self) -> String {
        format!(
            "MEMORY RESPONSE SET | Matched: {} | Unmatched: {} | Invalid: {} | Network transmissions: 0",
            self.answered(),
            self.unmatched,
            self.invalid,
        )
    }
}

// Correlate supplied wire images only. Keep the VLAN scope separate from
// the network endpoints; a reply may use different Ethernet addresses.
struct Flow<'a> {
    tags: &'a [u8],
    src: &'a [u8],
    dst: &'a [u8],
    transport: Transport,
}

enum Transport {
    Arp {
        reply: bool,
        requester: [u8; 6],
    },
    Udp(u16, u16),
    Tcp {
        src: u16,
        dst: u16,
        next: u32,
        ack: u32,
        flags: u8,
    },
    Echo {
        reply: bool,
        id: u16,
        seq: u16,
    },
}

impl<'a> Flow<'a> {
    fn parse(packet: &'a NativePacket) -> Result<Self, String> {
        let data = packet.bytes();
        let Some(bounds) = boundary::locate(packet.protocol(), data)? else {
            return Self::arp(packet);
        };
        if bounds.truncated || (bounds.network_offset == 0 && bounds.trailing_bytes != 0) {
            return Err("IP length mismatch".into());
        }
        let tags = if bounds.network_offset == 0 {
            &[][..]
        } else {
            &data[12..bounds.network_offset]
        };
        let ip = &data[bounds.network_offset..bounds.captured_end];
        let (src, dst, proto, body) = if ip[0] >> 4 == 4 {
            if u16::from_be_bytes([ip[6], ip[7]]) & 0xbfff != 0 {
                return Err("Invalid or fragmented IPv4".into());
            }
            (
                &ip[12..16],
                &ip[16..20],
                ip[9],
                &ip[rscapy_packet::standard::normalize::ipv4_header_len(ip)?..],
            )
        } else {
            let chain = ipv6_extensions::parse(ip)?;
            if chain.headers.iter().any(|h| {
                matches!(
                    h.kind,
                    ipv6_extensions::ExtensionKind::Routing
                        | ipv6_extensions::ExtensionKind::Fragment
                ) || h.options.iter().any(|o| matches!(o.code, 0xc2 | 0xc9))
            }) {
                return Err(
                    "Unsupported IPv6 routing, fragmentation, home address or jumbo payload".into(),
                );
            }
            (
                &ip[8..24],
                &ip[24..40],
                chain.upper_protocol,
                chain.upper_payload(ip)?,
            )
        };
        if body.len() < 8 {
            return Err("Truncated response header".into());
        }
        let word = |i: usize| u16::from_be_bytes([body[i], body[i + 1]]);
        let transport = match proto {
            17 if usize::from(word(4)) == body.len() => Transport::Udp(word(0), word(2)),
            6 if body.len() >= 20 => {
                let size = usize::from(body[12] >> 4) * 4;
                if !(20..=body.len()).contains(&size) {
                    return Err("Invalid TCP offset".into());
                }
                rscapy_packet::standard::options::parse(&body[20..size])?;
                let flags = body[13];
                if (flags & 7).count_ones() > 1 {
                    return Err("Conflicting TCP SYN, FIN or RST flags".into());
                }
                let seq =
                    u32::from_be_bytes(body[4..8].try_into().map_err(|_| "Missing sequence")?);
                let ack = u32::from_be_bytes(
                    body[8..12]
                        .try_into()
                        .map_err(|_| "Missing acknowledgment")?,
                );
                let next = seq
                    .wrapping_add((body.len() - size) as u32)
                    .wrapping_add((flags & 3).count_ones());
                Transport::Tcp {
                    src: word(0),
                    dst: word(2),
                    next,
                    ack,
                    flags,
                }
            }
            1 | 58
                if body[1] == 0
                    && matches!(
                        (src.len(), proto, body[0]),
                        (4, 1, 0 | 8) | (16, 58, 128 | 129)
                    ) =>
            {
                Transport::Echo {
                    reply: matches!(body[0], 0 | 129),
                    id: word(4),
                    seq: word(6),
                }
            }
            _ => return Err("Malformed or unsupported response transport".into()),
        };
        Ok(Self {
            tags,
            src,
            dst,
            transport,
        })
    }

    fn arp(packet: &'a NativePacket) -> Result<Self, String> {
        if packet.protocol() != "ethernet" {
            return Err("Expected IPv4 or IPv6".into());
        }
        let data = packet.bytes();
        let decoded = rscapy_packet::standard::unified::decode("ethernet", data)?;
        let arp = decoded
            .layers
            .last()
            .filter(|layer| layer.protocol.as_str() == "arp" && layer.length == 28)
            .ok_or("Expected Ethernet/IPv4 ARP")?;
        let header = data
            .get(arp.offset..)
            .and_then(|bytes| bytes.get(..28))
            .ok_or("Truncated ARP")?;
        let tags = data.get(12..arp.offset).ok_or("Invalid ARP offset")?;
        // RFC 826: Ethernet hardware, IPv4 protocol and their exact address widths.
        if !tags.ends_with(&[8, 6]) || header[..6] != [0, 1, 8, 0, 6, 4] {
            return Err("Unsupported ARP address format".into());
        }
        let (reply, requester) = match &header[6..8] {
            [0, 1] => (false, &header[8..14]),
            [0, 2] => (true, &header[18..24]),
            _ => return Err("Expected ARP request or reply".into()),
        };
        Ok(Self {
            tags,
            src: &header[14..18],
            dst: &header[24..28],
            transport: Transport::Arp {
                reply,
                requester: requester
                    .try_into()
                    .map_err(|_| "Invalid ARP hardware address")?,
            },
        })
    }

    fn accepts(&self, candidate: &Self) -> bool {
        if self.src != candidate.dst || self.dst != candidate.src || self.tags != candidate.tags {
            return false;
        }
        use Transport::*;
        match (&self.transport, &candidate.transport) {
            (
                Arp {
                    reply: false,
                    requester: a,
                },
                Arp {
                    reply: true,
                    requester: b,
                },
            ) => a == b,
            (Udp(a, b), Udp(c, d)) => a == d && b == c,
            (
                Echo {
                    reply: false,
                    id,
                    seq,
                },
                Echo {
                    reply: true,
                    id: other,
                    seq: number,
                },
            ) => id == other && seq == number,
            (
                Tcp {
                    src: a,
                    dst: b,
                    next,
                    flags,
                    ..
                },
                Tcp {
                    src: c,
                    dst: d,
                    ack,
                    flags: reply,
                    ..
                },
            ) => {
                a == d
                    && b == c
                    && flags & 4 == 0
                    && reply & 16 != 0
                    && next == ack
                    && (flags & 18 != 2 || reply & 6 != 0)
            }
            _ => false,
        }
    }
}

pub fn answers(response: &NativePacket, request: &NativePacket) -> Result<bool, String> {
    Ok(Flow::parse(request)?.accepts(&Flow::parse(response)?))
}

pub fn match_candidates(
    request: &NativePacket,
    candidates: &NativePacketList,
) -> Result<ResponseSet, String> {
    let request_flow = Flow::parse(request)?;

    let mut result = ResponseSet {
        responses: NativePacketList::default(),
        unmatched: 0,
        invalid: 0,
    };

    for candidate in candidates.iter() {
        match Flow::parse(candidate) {
            Ok(flow) if request_flow.accepts(&flow) => {
                result.responses.push(candidate.clone())?;
            }

            Ok(_) => {
                result.unmatched += 1;
            }

            Err(_) => {
                result.invalid += 1;
            }
        }
    }

    Ok(result)
}

fn exchange(
    request: &NativePacket,
    candidates: &NativePacketList,
    ethernet: bool,
) -> ScriptResult<ResponseSet> {
    validate_request(request, ethernet)?;
    match_candidates(request, candidates).map_err(error)
}

fn validate_request(request: &NativePacket, ethernet: bool) -> ScriptResult<()> {
    let kind = WireKind::from_protocol(request.protocol()).map_err(error)?;
    if (kind == WireKind::Ethernet) != ethernet {
        return Err(if ethernet {
            "Expected Ethernet request"
        } else {
            "Expected IPv4 or IPv6 request"
        }
        .into());
    }
    crate::network_api::memory_transmit(request).map_err(error)?;
    Ok(())
}

fn register_exchanges(engine: &mut Engine, all: &str, first: &str, rounds: &str, ethernet: bool) {
    paired::register(engine, all, first, rounds, ethernet);
    engine.register_fn(
        all,
        move |p: &mut NativePacket, replies: NativePacketList| exchange(p, &replies, ethernet),
    );
    engine.register_fn(
        all,
        move |batch: &mut NativePacketList, replies: NativePacketList| -> ScriptResult<Array> {
            if batch.is_empty() {
                return Err("Expected a non-empty request batch".into());
            }
            batch
                .iter()
                .map(|p| exchange(p, &replies, ethernet).map(Dynamic::from))
                .collect()
        },
    );
    engine.register_fn(
        first,
        move |p: &mut NativePacket, replies: NativePacketList| -> ScriptResult<Dynamic> {
            let mut result = exchange(p, &replies, ethernet)?;
            if result.responses.is_empty() {
                return Ok(Dynamic::UNIT);
            }
            result.responses.remove(0).map(Dynamic::from).map_err(error)
        },
    );
    engine.register_fn(
        rounds,
        move |p: &mut NativePacket, inputs: Array| -> ScriptResult<Array> {
            let limit = crate::packet_list::MAX_PACKETS;
            if !(1..=limit).contains(&inputs.len()) {
                return Err(format!("Expected 1 to {limit} memory rounds").into());
            }
            inputs
                .into_iter()
                .map(|round| {
                    let replies = round
                        .try_cast::<NativePacketList>()
                        .ok_or_else(|| error("Expected PacketList for each memory round".into()))?;
                    exchange(p, &replies, ethernet).map(Dynamic::from)
                })
                .collect()
        },
    );
}

pub fn register(engine: &mut Engine) {
    register_exchanges(engine, "sr", "sr1", "srloop", false);
    register_exchanges(engine, "srp", "srp1", "srploop", true);
    engine.register_type_with_name::<ResponseSet>("ResponseSet");

    engine.register_fn(
        "answers",
        |response: &mut NativePacket, request: NativePacket| -> ScriptResult<bool> {
            answers(response, &request).map_err(error)
        },
    );

    engine.register_fn(
        "sr_memory",
        |request: &mut NativePacket, candidates: NativePacketList| -> ScriptResult<ResponseSet> {
            match_candidates(request, &candidates).map_err(error)
        },
    );

    engine.register_fn(
        "sr1_memory",
        |request: &mut NativePacket, candidates: NativePacketList| -> ScriptResult<Dynamic> {
            let flow = Flow::parse(request).map_err(error)?;
            for candidate in candidates.iter() {
                if Flow::parse(candidate).is_ok_and(|reply| flow.accepts(&reply)) {
                    return Ok(Dynamic::from(candidate.clone()));
                }
            }
            Ok(Dynamic::UNIT)
        },
    );

    engine.register_get("answered", |result: &mut ResponseSet| -> INT {
        result.answered() as INT
    });

    engine.register_get("unmatched", |result: &mut ResponseSet| -> INT {
        result.unmatched() as INT
    });

    engine.register_get("invalid", |result: &mut ResponseSet| -> INT {
        result.invalid() as INT
    });

    engine.register_fn("responses", |result: &mut ResponseSet| result.responses());

    engine.register_fn("summary", |result: &mut ResponseSet| result.summary());

    engine.register_fn("to_string", |result: &mut ResponseSet| result.summary());

    engine.register_fn("to_debug", |result: &mut ResponseSet| result.summary());
}
