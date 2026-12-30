use rhai::{Blob, Engine, EvalAltResult, INT, Map};
use rscapy_packet::standard::advanced_builder::TcpConfig;

use rscapy_packet::standard::composition::extended::{
    DefaultField::{self, *},
    LayerSpec, LayerStack,
};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::native_packet::NativePacket;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn port(value: INT) -> ScriptResult<u16> {
    u16::try_from(value).map_err(|_| error("Invalid transport port"))
}

fn mac(value: &str) -> ScriptResult<[u8; 6]> {
    let parts: Vec<_> = value.split(':').take(7).collect();

    if parts.len() != 6 {
        return Err(error("Invalid MAC address"));
    }

    let mut result = [0; 6];

    for (index, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(error("Invalid MAC component"));
        }

        result[index] = u8::from_str_radix(part, 16).map_err(|_| error("Invalid MAC component"))?;
    }

    Ok(result)
}

fn single(layer: LayerSpec) -> ScriptResult<LayerStack> {
    LayerStack::new(layer).map_err(error)
}

pub(crate) fn build(stack: &LayerStack) -> ScriptResult<NativePacket> {
    let packet = stack.build().map_err(error)?;

    NativePacket::from_bytes(&packet.protocol, packet.bytes).map_err(error)
}

fn number<T: TryFrom<INT>>(fields: &mut Map, key: &str, default: T) -> ScriptResult<T> {
    let Some(value) = fields.remove(key) else {
        return Ok(default);
    };
    value
        .try_cast::<INT>()
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| error(format!("Invalid {key}")))
}

fn text(fields: &mut Map, key: &str, default: &str) -> ScriptResult<String> {
    match fields.remove(key) {
        None => Ok(default.into()),
        Some(value) => value
            .into_string()
            .map_err(|_| error(format!("Invalid {key}"))),
    }
}

fn finish(fields: Map, stack: LayerStack) -> ScriptResult<LayerStack> {
    if let Some(key) = fields.keys().next() {
        return Err(error(format!("Unknown field: {key}")));
    }
    Ok(stack)
}

fn ether(mut fields: Map) -> ScriptResult<LayerStack> {
    let source = mac(&text(&mut fields, "src", "02:00:00:00:00:01")?)?;
    let destination = mac(&text(&mut fields, "dst", "02:00:00:00:00:02")?)?;
    finish(
        fields,
        single(LayerSpec::Ethernet {
            source,
            destination,
        })?,
    )
}

fn omitted(fields: &Map, keys: &[(&str, DefaultField)]) -> Vec<DefaultField> {
    keys.iter()
        .filter_map(|&(key, field)| (!fields.contains_key(key)).then_some(field))
        .collect()
}

fn ip(mut fields: Map) -> ScriptResult<LayerStack> {
    let defaults = omitted(&fields, &[("ttl", HopLimit), ("id", Identification)]);
    let source = text(&mut fields, "src", "127.0.0.1")?
        .parse()
        .map_err(|_| error("Invalid IPv4 source"))?;
    let destination = text(&mut fields, "dst", "127.0.0.1")?
        .parse()
        .map_err(|_| error("Invalid IPv4 destination"))?;
    let ttl = number(&mut fields, "ttl", 64)?;
    let id = number(&mut fields, "id", 0)?;
    finish(
        fields,
        LayerStack::ipv4(source, destination, ttl, id)
            .map_err(error)?
            .with_defaults(&defaults),
    )
}

fn ipv6(mut fields: Map) -> ScriptResult<LayerStack> {
    let source = text(&mut fields, "src", "::1")?
        .parse()
        .map_err(|_| error("Invalid IPv6 source"))?;
    let destination = text(&mut fields, "dst", "::1")?
        .parse()
        .map_err(|_| error("Invalid IPv6 destination"))?;
    let defaults = omitted(&fields, &[("hlim", HopLimit)]);
    let limit = number(&mut fields, "hlim", 64)?;
    finish(
        fields,
        LayerStack::ipv6(source, destination, limit)
            .map_err(error)?
            .with_defaults(&defaults),
    )
}

fn udp(mut fields: Map) -> ScriptResult<LayerStack> {
    let defaults = omitted(&fields, &[("sport", SourcePort)]);
    let source = number(&mut fields, "sport", 49152)?;
    let destination = number(&mut fields, "dport", 53)?;
    finish(
        fields,
        single(LayerSpec::Udp {
            source,
            destination,
        })?
        .with_defaults(&defaults),
    )
}

fn tcp(mut fields: Map) -> ScriptResult<LayerStack> {
    let missing = omitted(
        &fields,
        &[
            ("sport", SourcePort),
            ("seq", TcpSequence),
            ("window", TcpWindow),
        ],
    );
    let defaults = TcpConfig::default();
    let flags = if fields.get("flags").is_some_and(|v| v.is_string()) {
        let mut bits = 0u8;
        for c in text(&mut fields, "flags", "")?.chars() {
            let index = "FSRPAUEC"
                .find(c)
                .ok_or_else(|| error("Invalid TCP flag"))?;
            bits |= 1 << index;
        }
        bits
    } else {
        number(&mut fields, "flags", defaults.flags)?
    };
    let config = TcpConfig {
        source_port: number(&mut fields, "sport", defaults.source_port)?,
        destination_port: number(&mut fields, "dport", defaults.destination_port)?,
        sequence: number(&mut fields, "seq", 0)?,
        acknowledgment: number(&mut fields, "ack", 0)?,
        window: number(&mut fields, "window", defaults.window)?,
        urgent: number(&mut fields, "urgptr", 0)?,
        flags,
        ..defaults
    };
    finish(
        fields,
        LayerStack::tcp(config)
            .map_err(error)?
            .with_defaults(&missing),
    )
}

fn arp(mut fields: Map) -> ScriptResult<LayerStack> {
    let layer = LayerSpec::Arp {
        operation: number(&mut fields, "op", 1)?,
        sha: mac(&text(&mut fields, "hwsrc", "02:00:00:00:00:01")?)?,
        spa: text(&mut fields, "psrc", "0.0.0.0")?
            .parse()
            .map_err(|_| error("Invalid psrc"))?,
        tha: mac(&text(&mut fields, "hwdst", "00:00:00:00:00:00")?)?,
        tpa: text(&mut fields, "pdst", "0.0.0.0")?
            .parse()
            .map_err(|_| error("Invalid pdst"))?,
    };
    finish(fields, single(layer)?)
}

fn icmp(mut fields: Map) -> ScriptResult<LayerStack> {
    let defaults = omitted(&fields, &[("id", EchoId), ("seq", EchoSequence)]);
    let layer = LayerSpec::Icmp {
        kind: number(&mut fields, "type", 8)?,
        code: number(&mut fields, "code", 0)?,
        id: number(&mut fields, "id", 0)?,
        seq: number(&mut fields, "seq", 0)?,
    };
    finish(fields, single(layer)?.with_defaults(&defaults))
}

fn dns(mut fields: Map) -> ScriptResult<LayerStack> {
    let defaults = omitted(&fields, &[("id", DnsId)]);
    let name = text(&mut fields, "qname", ".")?;
    let qtype = number(&mut fields, "qtype", 1)?;
    let id = number(&mut fields, "id", 0x1234)?;
    let rd = match fields.remove("rd") {
        None => true,
        Some(value) => value
            .try_cast::<bool>()
            .ok_or_else(|| error("Invalid rd"))?,
    };
    finish(
        fields,
        LayerStack::dns_query(&name, qtype, id, rd)
            .map_err(error)?
            .with_defaults(&defaults),
    )
}

fn fuzz(stack: LayerStack, seed: INT) -> ScriptResult<NativePacket> {
    let packet = stack.build_fuzzed(seed as u64).map_err(error)?;
    NativePacket::from_bytes(&packet.protocol, packet.bytes).map_err(error)
}

pub fn register(engine: &mut Engine) {
    static SAMPLE: AtomicU64 = AtomicU64::new(0);
    engine.register_fn("fuzz", fuzz);
    engine.register_fn("fuzz", |stack: LayerStack| {
        fuzz(stack, SAMPLE.fetch_add(1, Ordering::Relaxed) as INT)
    });
    for (name, constructor) in [
        ("ARP", arp as fn(Map) -> ScriptResult<LayerStack>),
        ("ICMP", icmp),
        ("DNS", dns),
    ] {
        engine.register_fn(name, constructor);
        engine.register_fn(name, move || constructor(Map::new()));
    }
    engine.register_fn("ARP", |dst: &str| {
        arp(Map::from_iter([("pdst".into(), dst.into())]))
    });
    engine.register_fn("ICMP", |kind: INT| {
        icmp(Map::from_iter([("type".into(), kind.into())]))
    });
    engine.register_fn("DNS", |name: &str| {
        dns(Map::from_iter([("qname".into(), name.into())]))
    });
    for (name, constructor) in [
        ("Ether", ether as fn(Map) -> ScriptResult<LayerStack>),
        ("IP", ip),
        ("IPv6", ipv6),
    ] {
        engine.register_fn(name, constructor);
        engine.register_fn(name, move || constructor(Map::new()));
        engine.register_fn(name, move |dst: &str| {
            constructor(Map::from_iter([("dst".into(), dst.into())]))
        });
    }
    for (name, constructor) in [
        ("UDP", udp as fn(Map) -> ScriptResult<LayerStack>),
        ("TCP", tcp),
    ] {
        engine.register_fn(name, constructor);
        engine.register_fn(name, move || constructor(Map::new()));
        engine.register_fn(name, move |dst: INT| {
            constructor(Map::from_iter([("dport".into(), dst.into())]))
        });
    }
    engine.register_fn("Raw", || single(LayerSpec::Raw(Vec::new())));
    engine.register_fn("Raw", |mut fields: Map| {
        let data = match fields.remove("load") {
            None => Vec::new(),
            Some(v) if v.is_string() => v
                .into_string()
                .map_err(|_| error("Invalid load"))?
                .into_bytes(),
            Some(v) => v.try_cast::<Blob>().ok_or_else(|| error("Invalid load"))?,
        };
        finish(fields, single(LayerSpec::Raw(data))?)
    });
    engine.register_type_with_name::<LayerStack>("LayerStack");
    crate::common_api::register_dumps(engine, |stack: &LayerStack| {
        Ok(std::borrow::Cow::Owned(stack.build().map_err(error)?.bytes))
    });

    engine.register_fn(
        "IP",
        |source: &str, destination: &str| -> ScriptResult<LayerStack> {
            single(LayerSpec::Ipv4 {
                source: source.parse().map_err(|_| error("Invalid IPv4 source"))?,

                destination: destination
                    .parse()
                    .map_err(|_| error("Invalid IPv4 destination"))?,
            })
            .map(|s| s.with_defaults(&[HopLimit, Identification]))
        },
    );

    engine.register_fn(
        "IPv6",
        |source: &str, destination: &str| -> ScriptResult<LayerStack> {
            single(LayerSpec::Ipv6 {
                source: source.parse().map_err(|_| error("Invalid IPv6 source"))?,

                destination: destination
                    .parse()
                    .map_err(|_| error("Invalid IPv6 destination"))?,
            })
            .map(|s| s.with_defaults(&[HopLimit]))
        },
    );

    engine.register_fn(
        "Ether",
        |source: &str, destination: &str| -> ScriptResult<LayerStack> {
            single(LayerSpec::Ethernet {
                source: mac(source)?,
                destination: mac(destination)?,
            })
        },
    );

    engine.register_fn(
        "UDP",
        |source: INT, destination: INT| -> ScriptResult<LayerStack> {
            single(LayerSpec::Udp {
                source: port(source)?,
                destination: port(destination)?,
            })
        },
    );

    engine.register_fn(
        "TCP",
        |source: INT, destination: INT| -> ScriptResult<LayerStack> {
            let config = TcpConfig {
                source_port: port(source)?,
                destination_port: port(destination)?,
                ..TcpConfig::default()
            };
            LayerStack::tcp(config)
                .map_err(error)
                .map(|s| s.with_defaults(&[TcpSequence, TcpWindow]))
        },
    );

    engine.register_fn("Raw", |data: &str| -> ScriptResult<LayerStack> {
        single(LayerSpec::Raw(data.as_bytes().to_vec()))
    });

    engine.register_fn("Raw", |data: Blob| -> ScriptResult<LayerStack> {
        single(LayerSpec::Raw(data))
    });

    engine.register_fn(
        "/",
        |left: LayerStack, right: LayerStack| -> ScriptResult<LayerStack> {
            left.compose(&right).map_err(error)
        },
    );

    engine.register_fn(
        "build",
        |stack: &mut LayerStack| -> ScriptResult<NativePacket> { build(stack) },
    );

    engine.register_fn("to_string", |stack: &mut LayerStack| stack.describe());

    engine.register_fn("to_debug", |stack: &mut LayerStack| stack.describe());

    engine.register_fn("show", |stack: &mut LayerStack| -> ScriptResult<String> {
        build(stack)?.show().map_err(error)
    });

    engine.register_fn("show2", |stack: &mut LayerStack| -> ScriptResult<String> {
        // Building the stack already resolves it into wire bytes for dissection.
        build(stack)?.show().map_err(error)
    });

    engine.register_fn(
        "summary",
        |stack: &mut LayerStack| -> ScriptResult<String> { build(stack)?.summary().map_err(error) },
    );

    engine.register_fn(
        "hexdump",
        |stack: &mut LayerStack| -> ScriptResult<String> { Ok(build(stack)?.hexdump()) },
    );

    engine.register_fn("hexstr", |stack: &mut LayerStack| -> ScriptResult<String> {
        Ok(build(stack)?.to_hex())
    });

    engine.register_fn("raw", |stack: &mut LayerStack| -> ScriptResult<Blob> {
        Ok(build(stack)?.bytes().to_vec())
    });

    engine.register_get("layer_count", |stack: &mut LayerStack| -> INT {
        stack.len() as INT
    });
}
