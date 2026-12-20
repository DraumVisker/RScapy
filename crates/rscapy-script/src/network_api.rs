use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use rhai::{Array, Dynamic, Engine, EvalAltResult};

use rscapy_io::{
    backend::CaptureBackend,
    interface,
    memory::MemoryBackend,
    transmit::{
        LiveTransmitter,
        validated::{self, TransmissionReport, WireKind},
    },
};

use crate::native_packet::NativePacket;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

#[derive(Clone, Default)]
pub struct LivePermission {
    armed: Arc<AtomicBool>,
}

impl LivePermission {
    pub fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    pub fn revoke(&self) {
        self.armed.store(false, Ordering::SeqCst);
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::SeqCst)
    }

    pub fn consume(&self) -> bool {
        self.armed.swap(false, Ordering::SeqCst)
    }
}

pub fn memory_transmit(packet: &NativePacket) -> Result<String, String> {
    let kind = WireKind::from_protocol(packet.protocol())?;

    let mut backend = MemoryBackend::new(kind.link_type(), 1, validated::MAX_WIRE_BYTES);

    validated::transmit_one(&mut backend, kind, packet.bytes())?;

    let frame = backend
        .next_frame()?
        .ok_or("Memory transport produced no frame")?;

    if frame.data != packet.bytes() || frame.link_type != kind.link_type() {
        return Err("Memory transport mismatch".into());
    }

    Ok(TransmissionReport {
        mode: "MEMORY - no network transmission".into(),
        protocol: kind.name().into(),
        packets: 1,
        bytes: frame.data.len(),
    }
    .render())
}

pub fn register(engine: &mut Engine) {
    engine.register_fn("get_if_list", || -> ScriptResult<Array> {
        Ok(interface::list()
            .map_err(error)?
            .into_iter()
            .map(|item| Dynamic::from(item.name))
            .collect())
    });

    engine.register_fn("get_if_addr", |name: &str| -> ScriptResult<String> {
        interface::ipv4_address(name).map_err(error)
    });

    engine.register_fn("get_if_hwaddr", |name: &str| -> ScriptResult<String> {
        interface::hardware_address(name).map_err(error)
    });

    engine.register_fn(
        "send_preview",
        |packet: &mut NativePacket| -> ScriptResult<String> {
            let kind = WireKind::from_protocol(packet.protocol()).map_err(error)?;

            Ok(validated::preview(kind, packet.bytes())
                .map_err(error)?
                .render())
        },
    );

    engine.register_fn(
        "send_memory",
        |packet: &mut NativePacket| -> ScriptResult<String> {
            memory_transmit(packet).map_err(error)
        },
    );

    register_live(engine, LivePermission::default());
}

pub fn register_live(engine: &mut Engine, permission: LivePermission) {
    crate::capture_api::register_live(engine, permission.clone());

    let ipv4_permission = permission.clone();

    engine.register_fn(
        "send",
        move |packet: &mut NativePacket| -> ScriptResult<String> {
            if !ipv4_permission.consume() {
                return Err(error("Live transmission disabled. Use F12 in TUI."));
            }

            if packet.protocol() != "ipv4" {
                return Err(error("send currently requires raw IPv4"));
            }

            let plan = rscapy_io::transmit::ipv4::send_ipv4(packet.bytes())
                .map_err(|failure| error(failure.to_string()))?;

            Ok(TransmissionReport {
                mode: "LIVE - accepted by IPv4 kernel backend".into(),
                protocol: "ipv4".into(),
                packets: 1,
                bytes: plan.bytes,
            }
            .render())
        },
    );
    engine.register_fn(
        "sendp",
        move |packet: &mut NativePacket, name: &str| -> ScriptResult<String> {
            if !permission.consume() {
                return Err(error("Live transmission disabled. Use F12 in TUI."));
            }

            interface::validate_interface_name(name).map_err(error)?;

            let kind = WireKind::from_protocol(packet.protocol()).map_err(error)?;

            if kind != WireKind::Ethernet {
                return Err(error("sendp requires an Ethernet frame"));
            }

            validated::validate(kind, packet.bytes()).map_err(error)?;

            let mut backend =
                LiveTransmitter::open(name, validated::MAX_WIRE_BYTES).map_err(error)?;

            if backend.link_type() != kind.link_type() {
                return Err(error("Interface data-link type mismatch"));
            }

            validated::transmit_one(&mut backend, kind, packet.bytes()).map_err(error)?;

            Ok(TransmissionReport {
                mode: "LIVE - accepted by transmit backend".into(),
                protocol: kind.name().into(),
                packets: 1,
                bytes: packet.bytes().len(),
            }
            .render())
        },
    );
}
