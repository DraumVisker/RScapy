use std::borrow::Cow;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use rhai::{Array, Dynamic, Engine, EvalAltResult, Map};
use rscapy_packet::standard::composition::extended::LayerStack;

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
use crate::packet_list::{MAX_PACKETS, NativePacketList};

mod replay;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

#[derive(Clone, Default)]
pub struct LivePermission {
    armed: Arc<AtomicU8>,
}

impl LivePermission {
    const OFF: u8 = 0;
    const ONE_CALL: u8 = 1;
    const BACKGROUND_ONLY: u8 = 2;

    pub(crate) fn restrict_to_background(&self) {
        let _ = self.armed.compare_exchange(
            Self::ONE_CALL,
            Self::BACKGROUND_ONLY,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    pub fn arm(&self) {
        self.armed.store(Self::ONE_CALL, Ordering::SeqCst);
    }

    pub fn revoke(&self) {
        self.armed.store(Self::OFF, Ordering::SeqCst);
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::SeqCst) != Self::OFF
    }

    pub fn consume(&self) -> bool {
        self.consume_for(false)
    }

    fn consume_for(&self, background: bool) -> bool {
        let grant = self.armed.swap(Self::OFF, Ordering::SeqCst);
        grant == Self::ONE_CALL || (background && grant == Self::BACKGROUND_ONLY)
    }
}

pub(crate) fn check_capture(packet: &NativePacket) -> Result<(), String> {
    if packet
        .metadata()
        .wirelen
        .is_some_and(|len| len as usize > packet.original().len())
    {
        return Err("Cannot transmit a truncated capture".into());
    }
    Ok(())
}

pub fn memory_transmit(packet: &NativePacket) -> Result<String, String> {
    check_capture(packet)?;
    memory_bytes(WireKind::from_protocol(packet.protocol())?, packet.bytes())
}

fn memory_bytes(kind: WireKind, bytes: &[u8]) -> Result<String, String> {
    let mut backend = MemoryBackend::new(kind.link_type(), 1, validated::MAX_WIRE_BYTES);

    memory_round_trip(&mut backend, kind, bytes)?;
    Ok(TransmissionReport {
        mode: "MEMORY - no network transmission".into(),
        protocol: kind.name().into(),
        packets: 1,
        bytes: bytes.len(),
    }
    .render())
}

fn memory_round_trip(
    backend: &mut MemoryBackend,
    kind: WireKind,
    bytes: &[u8],
) -> Result<(), String> {
    validated::transmit_one(backend, kind, bytes)?;

    let frame = backend
        .next_frame()?
        .ok_or("Memory transport produced no frame")?;

    if frame.data != bytes || frame.link_type != kind.link_type() {
        return Err("Memory transport mismatch".into());
    }

    Ok(())
}

fn ethernet_queue() -> MemoryBackend {
    MemoryBackend::new(WireKind::Ethernet.link_type(), 1, validated::MAX_WIRE_BYTES)
}

fn forward_frame(
    source: &NativePacketList,
    index: usize,
    destination: &mut MemoryBackend,
    captured: &mut NativePacketList,
) -> ScriptResult<()> {
    let packet = source.get(index).map_err(error)?;
    validate_packet(&packet, WireKind::Ethernet).map_err(error)?;
    memory_round_trip(destination, WireKind::Ethernet, packet.bytes()).map_err(error)?;
    captured.push(packet).map_err(error)
}

fn sendpfast(input: NativePacketList) -> ScriptResult<NativePacketList> {
    let mut queue = ethernet_queue();
    let mut captured = NativePacketList::default();
    for index in 0..input.len() {
        forward_frame(&input, index, &mut queue, &mut captured)?;
    }
    Ok(captured)
}

fn bridge_and_sniff(
    left: NativePacketList,
    right: NativePacketList,
) -> ScriptResult<NativePacketList> {
    if left.len().saturating_add(right.len()) > MAX_PACKETS {
        return Err(error("Bridge exceeds PacketList capacity"));
    }
    let mut to_left = ethernet_queue();
    let mut to_right = ethernet_queue();
    let mut captured = NativePacketList::default();
    for index in 0..left.len().max(right.len()) {
        if index < left.len() {
            forward_frame(&left, index, &mut to_right, &mut captured)?;
        }
        if index < right.len() {
            forward_frame(&right, index, &mut to_left, &mut captured)?;
        }
    }
    Ok(captured)
}

pub fn register(engine: &mut Engine) {
    engine.register_fn("sendpfast", sendpfast);
    engine.register_fn("bridge_and_sniff", bridge_and_sniff);
    engine.register_fn("sendpfast", replay::scheduled);
    engine.register_fn("bridge_and_sniff", replay::bridge);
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

    register_transmission(engine, permission, transmit);
}

fn register_transmission(
    engine: &mut Engine,
    permission: LivePermission,
    backend: fn(&[u8], Option<&str>) -> Result<String, String>,
) {
    let slot = Arc::new(std::sync::Mutex::new(SendSlot::default()));
    register_senders::<NativePacket>(engine, &permission, &slot, backend);
    register_senders::<LayerStack>(engine, &permission, &slot, backend);
    engine.register_fn("send_status", move || -> ScriptResult<String> {
        Ok(slot
            .lock()
            .map_err(|_| error("Send state poisoned"))?
            .poll())
    });
}

trait SendInput: Clone + Send + Sync + 'static {
    fn packet(&self) -> Result<Cow<'_, NativePacket>, String>;
}

impl SendInput for NativePacket {
    fn packet(&self) -> Result<Cow<'_, NativePacket>, String> {
        Ok(Cow::Borrowed(self))
    }
}

impl SendInput for LayerStack {
    fn packet(&self) -> Result<Cow<'_, NativePacket>, String> {
        let built = self.build()?;
        NativePacket::from_bytes(&built.protocol, built.bytes).map(Cow::Owned)
    }
}

fn register_senders<T: SendInput>(
    engine: &mut Engine,
    permission: &LivePermission,
    slot: &Arc<std::sync::Mutex<SendSlot>>,
    backend: fn(&[u8], Option<&str>) -> Result<String, String>,
) {
    for (name, background) in [("send", false), ("send_async", true)] {
        let permission = permission.clone();
        let slot = slot.clone();
        engine.register_fn(name, move |packet: &mut T| -> ScriptResult<String> {
            submit(&permission, &slot, packet, None, background, backend).map_err(error)
        });
    }
    for (name, background) in [("sendp", false), ("sendp_async", true)] {
        let permission = permission.clone();
        let slot = slot.clone();
        engine.register_fn(
            name,
            move |packet: &mut T, iface: &str| -> ScriptResult<String> {
                submit(&permission, &slot, packet, Some(iface), background, backend).map_err(error)
            },
        );
    }
    for (name, background, kind) in [
        ("send", false, WireKind::Ipv4),
        ("send_async", true, WireKind::Ipv4),
        ("sendp", false, WireKind::Ethernet),
        ("sendp_async", true, WireKind::Ethernet),
    ] {
        let slot = slot.clone();
        engine.register_fn(
            name,
            move |input: &mut T, options: Map| -> ScriptResult<String> {
                if options.len() != 1
                    || options.get("memory").and_then(|v| v.as_bool().ok()) != Some(true)
                {
                    return Err(error("Expected exactly #{memory: true}"));
                }
                let packet = input.packet().map_err(error)?;
                validate_packet(&packet, kind).map_err(error)?;
                dispatch(&slot, packet.bytes(), background, move |bytes| {
                    memory_bytes(kind, bytes)
                })
                .map_err(error)
            },
        );
    }
}

type SendWorker = std::thread::JoinHandle<Result<String, String>>;

// One outstanding result per runtime. A new job cannot silently overwrite a failure.
#[derive(Default)]
struct SendSlot(Option<SendWorker>);

impl SendSlot {
    fn start(
        &mut self,
        job: impl FnOnce() -> Result<String, String> + Send + 'static,
    ) -> Result<String, String> {
        if self.0.is_some() {
            return Err("Send slot occupied; check send_status()".into());
        }
        self.0 = Some(
            std::thread::Builder::new()
                .name("rscapy-send".into())
                .spawn(job)
                .map_err(|e| e.to_string())?,
        );
        Ok("Submitted one packet; check send_status()".into())
    }

    fn poll(&mut self) -> String {
        if self.0.as_ref().is_some_and(|worker| !worker.is_finished()) {
            return "Pending".into();
        }
        let Some(worker) = self.0.take() else {
            return "Idle".into();
        };
        match worker.join() {
            Ok(Ok(report)) => report,
            Ok(Err(reason)) => format!("Failed: {reason}"),
            Err(_) => "Failed: send worker panicked".into(),
        }
    }
}

impl Drop for SendSlot {
    fn drop(&mut self) {
        if let Some(worker) = self.0.take() {
            let _ = worker.join();
        }
    }
}

fn submit(
    permission: &LivePermission,
    slot: &std::sync::Mutex<SendSlot>,
    input: &impl SendInput,
    iface: Option<&str>,
    background: bool,
    transmit: impl FnOnce(&[u8], Option<&str>) -> Result<String, String> + Send + 'static,
) -> Result<String, String> {
    if !permission.consume_for(background) {
        return Err("Live transmission disabled. Use F12 in TUI.".into());
    }
    let kind = if let Some(name) = iface {
        interface::validate_interface_name(name)?;
        WireKind::Ethernet
    } else {
        WireKind::Ipv4
    };
    let packet = input.packet()?;
    validate_packet(&packet, kind)?;
    let iface = iface.map(str::to_owned);
    dispatch(slot, packet.bytes(), background, move |bytes| {
        transmit(bytes, iface.as_deref())
    })
}

fn validate_packet(packet: &NativePacket, kind: WireKind) -> Result<(), String> {
    check_capture(packet)?;
    if kind == WireKind::Ethernet {
        if WireKind::from_protocol(packet.protocol())? != WireKind::Ethernet {
            return Err("sendp requires an Ethernet frame".into());
        }
        validated::validate(WireKind::Ethernet, packet.bytes())?;
    } else {
        if packet.protocol() != "ipv4" {
            return Err("send currently requires raw IPv4".into());
        }
        rscapy_io::transmit::ipv4::prepare_ipv4(packet.bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn dispatch(
    slot: &std::sync::Mutex<SendSlot>,
    bytes: &[u8],
    background: bool,
    transmit: impl FnOnce(&[u8]) -> Result<String, String> + Send + 'static,
) -> Result<String, String> {
    if !background {
        return transmit(bytes);
    }
    let bytes = bytes.to_vec();
    slot.lock()
        .map_err(|_| "Send state poisoned")?
        .start(move || transmit(&bytes))
}

fn transmit(bytes: &[u8], iface: Option<&str>) -> Result<String, String> {
    let (kind, mode) = if let Some(name) = iface {
        let kind = WireKind::Ethernet;
        let mut backend = LiveTransmitter::open(name, validated::MAX_WIRE_BYTES)?;
        if backend.link_type() != kind.link_type() {
            return Err("Interface data-link type mismatch".into());
        }
        validated::transmit_one(&mut backend, kind, bytes)?;
        (kind, "LIVE - accepted by transmit backend")
    } else {
        rscapy_io::transmit::ipv4::send_ipv4(bytes).map_err(|e| e.to_string())?;
        (WireKind::Ipv4, "LIVE - accepted by IPv4 kernel backend")
    };
    Ok(TransmissionReport {
        mode: mode.into(),
        protocol: kind.name().into(),
        packets: 1,
        bytes: bytes.len(),
    }
    .render())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_slot_preserves_failures_and_recovers() {
        let mut slot = SendSlot::default();
        let (tx, rx) = std::sync::mpsc::channel();
        slot.start(move || {
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            Err("offline failure".into())
        })
        .unwrap();
        assert_eq!(slot.poll(), "Pending");
        assert!(slot.start(|| Ok(String::new())).is_err());
        tx.send(()).unwrap();
        assert_eq!(finish(&mut slot), "Failed: offline failure");
        slot.start(|| panic!("synthetic failure")).unwrap();
        assert_eq!(finish(&mut slot), "Failed: send worker panicked");
        slot.start(|| Ok("done".into())).unwrap();
        assert_eq!(finish(&mut slot), "done");
    }

    fn finish(slot: &mut SendSlot) -> String {
        let start = std::time::Instant::now();
        loop {
            let result = slot.poll();
            if result != "Pending" {
                assert_eq!(slot.poll(), "Idle");
                return result;
            }
            assert!(start.elapsed().as_secs() < 5);
            std::thread::yield_now();
        }
    }

    #[test]
    fn background_submission_owns_validated_bytes_and_consumes_permission() {
        let mut engine = crate::evaluator::ScriptEngine::new();
        let mut packet = engine
            .eval(r#"(IP("192.0.2.1","192.0.2.2") / UDP(49152,9000)).build()"#)
            .unwrap()
            .cast::<NativePacket>();
        let permission = LivePermission::default();
        let mut slot = std::sync::Mutex::new(SendSlot::default());
        let original = packet.bytes().to_vec();
        let (tx, rx) = std::sync::mpsc::channel();
        permission.arm();
        permission.restrict_to_background();
        submit(
            &permission,
            &slot,
            &packet,
            None,
            true,
            move |bytes, iface| {
                rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
                assert!(iface.is_none());
                assert_eq!(bytes, original);
                memory_transmit(&NativePacket::from_bytes("ipv4", bytes.to_vec())?)
            },
        )
        .unwrap();
        assert!(!permission.is_armed());
        packet.set_field(1, "dport", 9001).unwrap();
        permission.arm();
        assert!(
            submit(&permission, &slot, &packet, None, true, |_, _| panic!(
                "busy slot"
            ))
            .unwrap_err()
            .contains("occupied")
        );
        assert!(!permission.is_armed());
        tx.send(()).unwrap();
        assert!(finish(slot.get_mut().unwrap()).contains("MEMORY"));
    }
    #[test]
    fn live_stacks_consume_permission_before_build_and_share_the_memory_slot() {
        let mut engine = Engine::new();
        crate::composition_api::register(&mut engine);
        let permission = LivePermission::default();
        register_transmission(&mut engine, permission.clone(), |_, _| {
            panic!("unexpected live dispatch")
        });
        for call in [
            "send(IP())",
            "send_async(IP())",
            r#"sendp(IP(), "test0")"#,
            r#"sendp_async(IP(), "test0")"#,
        ] {
            assert!(
                engine
                    .run(call)
                    .unwrap_err()
                    .to_string()
                    .contains("disabled")
            );
            permission.arm();
            assert!(
                engine
                    .run(call)
                    .unwrap_err()
                    .to_string()
                    .contains("Missing transport")
            );
            assert!(!permission.is_armed());
        }
        permission.arm();
        permission.restrict_to_background();
        engine
            .run("send_async(IP()/UDP(), #{memory:true})")
            .unwrap();
        assert!(permission.is_armed());
        assert!(
            engine
                .run(r#"sendp_async(Ether()/IP()/UDP(), "test0")"#)
                .unwrap_err()
                .to_string()
                .contains("occupied")
        );
        assert!(!permission.is_armed());
    }

    #[test]
    fn all_send_forms_use_the_checked_backend_once() {
        fn memory(bytes: &[u8], iface: Option<&str>) -> Result<String, String> {
            let root = match iface {
                Some("test0") => "ethernet",
                None => "ipv4",
                _ => return Err("Unexpected interface".into()),
            };
            memory_transmit(&NativePacket::from_bytes(root, bytes.to_vec())?)
        }
        let mut engine = Engine::new();
        crate::native_packet::register(&mut engine);
        crate::composition_api::register(&mut engine);
        let permission = LivePermission::default();
        register_transmission(&mut engine, permission.clone(), memory);
        let mut scope = rhai::Scope::new();
        engine
            .run_with_scope(
                &mut scope,
                r#"
            let ip = (IP("192.0.2.1","192.0.2.2")/UDP(1234,9000)/Raw("Hi")).build();
            let frame = (Ether()/IP()/UDP()/Raw(blob(32))).build();
        "#,
            )
            .unwrap();
        for (command, len) in [
            ("send(ip)", 30),
            ("send_async(ip)", 30),
            (r#"sendp(frame,"test0")"#, 74),
            (r#"sendp_async(frame,"test0")"#, 74),
        ] {
            permission.arm();
            let mut result = engine
                .eval_with_scope::<String>(&mut scope, command)
                .unwrap();
            assert!(!permission.is_armed());
            if command.contains("async") {
                assert!(result.starts_with("Submitted"));
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    result = engine.eval::<String>("send_status()").unwrap();
                    if result != "Pending" {
                        break;
                    }
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
            }
            assert!(
                result.contains("MEMORY") && result.contains(&format!("Bytes: {len}")),
                "{result}"
            );
            assert_eq!(engine.eval::<String>("send_status()").unwrap(), "Idle");
            assert!(
                engine
                    .run_with_scope(&mut scope, command)
                    .unwrap_err()
                    .to_string()
                    .contains("disabled")
            );
        }
    }
}
