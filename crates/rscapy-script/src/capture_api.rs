mod streaming;

use std::{path::Path, sync::atomic::AtomicBool};

use crate::packet_list::NativePacketList;
use rhai::{Array, Engine, EvalAltResult, INT, Map};
use rscapy_packet::standard::catalog::Catalog;
use rscapy_pcap::{collection::MAX_RECORDS, reader::CaptureRecord};

use rscapy_pcap::{collection::CaptureCollection, live};

use crate::{native_packet::NativePacket, network_api::LivePermission};

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn index(capture: &CaptureCollection, value: INT) -> ScriptResult<usize> {
    let position = if value < 0 {
        capture.len() as INT + value
    } else {
        value
    };
    usize::try_from(position).map_err(|_| error("Invalid capture index"))
}

fn read(path: &str, count: INT) -> ScriptResult<CaptureCollection> {
    if count == -1 {
        return CaptureCollection::read(Path::new(path)).map_err(error);
    }
    let count = usize::try_from(count).map_err(|_| error("Invalid capture count"))?;
    CaptureCollection::read_prefix(Path::new(path), count).map_err(error)
}

fn truncated(packet: &NativePacket) -> bool {
    packet
        .metadata()
        .wirelen
        .is_some_and(|len| len as usize > packet.original().len())
}

pub(crate) fn record(packet: &NativePacket, catalog: &Catalog) -> Result<CaptureRecord, String> {
    let metadata = packet.metadata();
    let link_type = match metadata.link_type {
        Some(link) => link,
        None => match packet.protocol() {
            "ethernet" => 1,
            "ipv4" | "ipv6" => 101,
            "dot11" => 105,
            "radiotap" => 127,
            _ => return Err("Cannot infer capture link type for packet".into()),
        },
    };
    if catalog.capture_protocol(link_type, packet.bytes())? != packet.protocol() {
        return Err("Packet link type mismatch".into());
    }
    let captured_length = u32::try_from(packet.bytes().len()).map_err(|_| "Packet too large")?;
    let original_length = if truncated(packet) {
        if packet.bytes() != packet.original() {
            return Err("Cannot export an edited truncated frame".into());
        }
        metadata.wirelen.ok_or("Missing wire length")?
    } else {
        captured_length
    };
    Ok(CaptureRecord {
        seconds: metadata.time_micros / 1_000_000,
        microseconds: metadata.time_micros % 1_000_000,
        link_type,
        captured_length,
        original_length,
        data: packet.bytes().to_vec(),
    })
}

fn register_writer(engine: &mut Engine, name: &str, ng: bool) {
    let write = move |path: &str, capture: CaptureCollection| -> ScriptResult<()> {
        let catalog = Catalog::current().map_err(error)?;
        if ng {
            capture.write_pcapng_with_links(Path::new(path), catalog.link_types())
        } else {
            capture.write_pcap_with_links(Path::new(path), catalog.link_types())
        }
        .map_err(error)
    };
    let packets =
        move |path: &str, items: &mut dyn Iterator<Item = NativePacket>| -> ScriptResult<()> {
            let catalog = Catalog::current().map_err(error)?;
            let mut capture = CaptureCollection::default();
            for packet in items {
                capture
                    .push(record(&packet, &catalog).map_err(error)?)
                    .map_err(error)?;
            }
            write(path, capture)
        };
    engine.register_fn(name, write);
    engine.register_fn(name, move |path: &str, packet: NativePacket| {
        packets(path, &mut std::iter::once(packet))
    });
    engine.register_fn(name, move |path: &str, list: NativePacketList| {
        packets(path, &mut list.into_iter())
    });
    engine.register_fn(name, move |path: &str, items: Array| {
        if items.len() > MAX_RECORDS {
            return Err(error("Capture record capacity exceeded"));
        }
        let items = items
            .into_iter()
            .map(|item| {
                item.try_cast::<NativePacket>()
                    .ok_or_else(|| error("Expected Packet"))
            })
            .collect::<ScriptResult<Vec<_>>>()?;
        packets(path, &mut items.into_iter())
    });
}

pub fn get_packet(capture: &CaptureCollection, position: usize) -> Result<NativePacket, String> {
    NativePacket::from_capture(capture.get(position)?)
}

pub fn replace_packet(
    capture: &mut CaptureCollection,
    position: usize,
    packet: &NativePacket,
) -> Result<(), String> {
    let record = capture.get(position)?;

    if truncated(packet) {
        return Err("Cannot replace with a truncated frame".into());
    }
    let catalog = Catalog::current()?;
    if let Some(link) = packet.metadata().link_type
        && catalog.link_types().file_id(link)? != catalog.link_types().file_id(record.link_type)?
    {
        return Err("Replacement packet link type mismatch".into());
    }
    if catalog.capture_protocol(record.link_type, &record.data)? != packet.protocol()
        || catalog.capture_protocol(record.link_type, packet.bytes())? != packet.protocol()
    {
        return Err("Replacement packet link type mismatch".into());
    }

    capture.replace_bytes(position, packet.bytes().to_vec())
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<CaptureCollection>("CaptureCollection");
    crate::async_sniffer::register(engine);
    streaming::register(engine);

    engine.register_fn("rdpcap", |path: &str| -> ScriptResult<CaptureCollection> {
        CaptureCollection::read(Path::new(path)).map_err(error)
    });

    engine.register_fn(
        "rdpcap",
        |path: &str, count: INT| -> ScriptResult<CaptureCollection> { read(path, count) },
    );
    engine.register_fn("rdpcap", |path: &str, options: Map| {
        if options.keys().any(|key| key.as_str() != "count") {
            return Err(error("Unsupported rdpcap option"));
        }
        let count = options.get("count").map_or(Ok(-1), |value| {
            value.as_int().map_err(|_| error("Expected integer count"))
        })?;
        read(path, count)
    });
    engine.register_indexer_get(
        |capture: &mut CaptureCollection, position: INT| -> ScriptResult<NativePacket> {
            get_packet(capture, index(capture, position)?).map_err(error)
        },
    );

    register_writer(engine, "wrpcap", false);
    register_writer(engine, "wrpcapng", true);

    engine.register_get("length", |capture: &mut CaptureCollection| -> INT {
        capture.len() as INT
    });

    engine.register_get("bytes", |capture: &mut CaptureCollection| -> INT {
        capture.bytes() as INT
    });

    engine.register_fn(
        "get",
        |capture: &mut CaptureCollection, position: INT| -> ScriptResult<NativePacket> {
            get_packet(capture, index(capture, position)?).map_err(error)
        },
    );

    engine.register_fn(
        "replace",
        |capture: &mut CaptureCollection,
         position: INT,
         packet: NativePacket|
         -> ScriptResult<()> {
            let position = index(capture, position)?;
            replace_packet(capture, position, &packet).map_err(error)
        },
    );

    engine.register_fn("summary", |capture: &mut CaptureCollection| {
        capture.summary()
    });

    engine.register_fn("to_string", |capture: &mut CaptureCollection| {
        capture.summary()
    });

    engine.register_fn("to_debug", |capture: &mut CaptureCollection| {
        capture.summary()
    });
}

pub fn register_live(engine: &mut Engine, permission: LivePermission) {
    register_configured(engine, permission, Default::default());
}

pub(crate) fn register_configured(
    engine: &mut Engine,
    permission: LivePermission,
    config: crate::config::Config,
) {
    let capture = move |overrides: Option<(&str, &str, INT)>,
                        count: INT|
          -> ScriptResult<CaptureCollection> {
        if !permission.consume() {
            return Err(error("Live capture disabled. Use F12 in TUI."));
        }
        let count = usize::try_from(count).map_err(|_| error("Invalid count"))?;
        let mut settings = config.snapshot();
        if let Some((iface, filter, timeout)) = overrides {
            iface.clone_into(&mut settings.iface);
            filter.clone_into(&mut settings.filter);
            settings.timeout_ms = u64::try_from(timeout).map_err(|_| error("Invalid timeout"))?;
        }
        let capture = live::capture_configured(
            &settings.iface,
            &settings.filter,
            count,
            settings.timeout_ms,
            &AtomicBool::new(false),
            settings.snaplen,
            settings.monitor,
        )
        .map_err(error)?;
        Ok(capture.capture)
    };
    let configured = capture.clone();
    engine.register_fn("sniff", move |count: INT| configured(None, count));
    engine.register_fn(
        "sniff",
        move |iface: &str, filter: &str, count: INT, timeout: INT| {
            capture(Some((iface, filter, timeout)), count)
        },
    );
}
