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

fn protocol(link_type: i32, data: &[u8]) -> Result<&'static str, String> {
    match link_type {
        1 => Ok("ethernet"),

        228 => Ok("ipv4"),

        229 => Ok("ipv6"),

        12 | 101 => match data.first().map(|byte| byte >> 4) {
            Some(4) => Ok("ipv4"),
            Some(6) => Ok("ipv6"),

            _ => Err("Unknown raw IP version".into()),
        },

        _ => Err("Capture link type not supported by packet decoder".into()),
    }
}

pub fn get_packet(capture: &CaptureCollection, position: usize) -> Result<NativePacket, String> {
    let record = capture.get(position)?;

    NativePacket::from_bytes(
        protocol(record.link_type, &record.data)?,
        record.data.clone(),
    )
}

pub fn replace_packet(
    capture: &mut CaptureCollection,
    position: usize,
    packet: &NativePacket,
) -> Result<(), String> {
    let record = capture.get(position)?;

    if protocol(record.link_type, &record.data)? != packet.protocol() {
        return Err("Replacement packet link type mismatch".into());
    }

    capture.replace_bytes(position, packet.bytes().to_vec())
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<CaptureCollection>("CaptureCollection");

    engine.register_fn("rdpcap", |path: &str| -> ScriptResult<CaptureCollection> {
        CaptureCollection::read(Path::new(path)).map_err(error)
    });

    engine.register_fn(
        "wrpcap",
        |path: &str, capture: CaptureCollection| -> ScriptResult<()> {
            capture.write_pcap(Path::new(path)).map_err(error)
        },
    );

    engine.register_fn(
        "wrpcapng",
        |path: &str, capture: CaptureCollection| -> ScriptResult<()> {
            capture.write_pcapng(Path::new(path)).map_err(error)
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
