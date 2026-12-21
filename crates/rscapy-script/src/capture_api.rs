use std::{path::Path, sync::atomic::AtomicBool};

use rhai::{Engine, EvalAltResult, INT};

use rscapy_pcap::{collection::CaptureCollection, live};

use crate::{native_packet::NativePacket, network_api::LivePermission};

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn index(value: INT) -> ScriptResult<usize> {
    usize::try_from(value).map_err(|_| error("Invalid capture index"))
}

use rscapy_packet::standard::catalog::Catalog;

pub fn get_packet(capture: &CaptureCollection, position: usize) -> Result<NativePacket, String> {
    NativePacket::from_capture(capture.get(position)?)
}

pub fn replace_packet(
    capture: &mut CaptureCollection,
    position: usize,
    packet: &NativePacket,
) -> Result<(), String> {
    let record = capture.get(position)?;

    if Catalog::current()?.capture_protocol(record.link_type, &record.data)? != packet.protocol() {
        return Err("Replacement packet link type mismatch".into());
    }

    capture.replace_bytes(position, packet.bytes().to_vec())
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<CaptureCollection>("CaptureCollection");
    crate::async_sniffer::register(engine);

    engine.register_fn("rdpcap", |path: &str| -> ScriptResult<CaptureCollection> {
        CaptureCollection::read(Path::new(path)).map_err(error)
    });

    engine.register_fn(
        "rdpcap",
        |path: &str, count: INT| -> ScriptResult<CaptureCollection> {
            if count == -1 {
                return CaptureCollection::read(Path::new(path)).map_err(error);
            }
            let count = usize::try_from(count).map_err(|_| error("Invalid capture count"))?;
            CaptureCollection::read_prefix(Path::new(path), count).map_err(error)
        },
    );
    engine.register_indexer_get(
        |capture: &mut CaptureCollection, position: INT| -> ScriptResult<NativePacket> {
            let position = if position < 0 {
                capture.len() as INT + position
            } else {
                position
            };
            get_packet(capture, index(position)?).map_err(error)
        },
    );

    engine.register_fn(
        "wrpcap",
        |path: &str, capture: CaptureCollection| -> ScriptResult<()> {
            let catalog = Catalog::current().map_err(error)?;
            capture
                .write_pcap_with_links(Path::new(path), catalog.link_types())
                .map_err(error)
        },
    );

    engine.register_fn(
        "wrpcapng",
        |path: &str, capture: CaptureCollection| -> ScriptResult<()> {
            let catalog = Catalog::current().map_err(error)?;
            capture
                .write_pcapng_with_links(Path::new(path), catalog.link_types())
                .map_err(error)
        },
    );

    engine.register_get("length", |capture: &mut CaptureCollection| -> INT {
        capture.len() as INT
    });

    engine.register_get("bytes", |capture: &mut CaptureCollection| -> INT {
        capture.bytes() as INT
    });

    engine.register_fn(
        "get",
        |capture: &mut CaptureCollection, position: INT| -> ScriptResult<NativePacket> {
            get_packet(capture, index(position)?).map_err(error)
        },
    );

    engine.register_fn(
        "replace",
        |capture: &mut CaptureCollection,
         position: INT,
         packet: NativePacket|
         -> ScriptResult<()> {
            replace_packet(capture, index(position)?, &packet).map_err(error)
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
    engine.register_fn(
        "sniff",
        move |interface: &str,
              filter: &str,
              count: INT,
              timeout_ms: INT|
              -> ScriptResult<CaptureCollection> {
            if !permission.consume() {
                return Err(error("Live capture disabled. Use F12 in TUI."));
            }

            let count = usize::try_from(count).map_err(|_| error("Invalid count"))?;

            let timeout_ms = u64::try_from(timeout_ms).map_err(|_| error("Invalid timeout"))?;

            let cancel = AtomicBool::new(false);

            let result =
                live::capture(interface, filter, count, timeout_ms, &cancel).map_err(error)?;

            Ok(result.capture)
        },
    );
}
