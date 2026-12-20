use rhai::{Blob, Engine, EvalAltResult, INT};

use rscapy_packet::standard::{
    construction, dependency::ResolutionPolicy, dependency_ip::ExplicitIpv4Udp,
    lifecycle::PacketDocument, unified, workbench,
};

const MAX_PACKET: usize = 65535;
const MAX_DISPLAY: usize = 65536;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn unsigned(value: INT) -> ScriptResult<u128> {
    u128::try_from(value).map_err(|_| error("Negative field value"))
}

fn position(value: INT) -> ScriptResult<usize> {
    usize::try_from(value).map_err(|_| error("Invalid packet offset"))
}

fn bounded(mut text: String) -> String {
    if text.len() > MAX_DISPLAY {
        let mut end = MAX_DISPLAY;

        while !text.is_char_boundary(end) {
            end -= 1;
        }

        text.truncate(end);

        text.push_str(" [output truncated]");
    }

    text
}

#[derive(Debug, Clone)]
pub struct NativePacket {
    protocol: String,
    document: PacketDocument,
}

impl NativePacket {
    pub fn from_bytes(protocol: &str, data: Vec<u8>) -> Result<Self, String> {
        if data.is_empty() {
            return Err("Empty packet".into());
        }

        let document = PacketDocument::new(data, MAX_PACKET)?;

        let packet = unified::decode(protocol, document.bytes())?;

        if packet.layers.is_empty() {
            return Err("No recognized protocol layers".into());
        }

        Ok(Self {
            protocol: protocol.to_string(),
            document,
        })
    }

    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    pub fn bytes(&self) -> &[u8] {
        self.document.bytes()
    }

    pub fn summary(&self) -> Result<String, String> {
        let (_, report) = unified::inspect(&self.protocol, self.bytes())?;

        Ok(bounded(rscapy_packet::analysis::display::summary(&report)))
    }

    pub fn show(&self) -> Result<String, String> {
        let (_, report) = unified::inspect(&self.protocol, self.bytes())?;

        let mut result = rscapy_packet::analysis::display::summary(&report);

        result.push(char::from(10));

        result.push_str(&rscapy_packet::analysis::display::tree(&report));

        result.push(char::from(10));

        result.push_str(&rscapy_packet::analysis::display::diagnose(&report));

        Ok(bounded(result))
    }

    pub fn hexdump(&self) -> String {
        rscapy_packet::analysis::display::hexdump(self.bytes(), 4096)
    }

    pub fn to_hex(&self) -> String {
        construction::hex(self.bytes())
    }

    pub fn modified(&self) -> bool {
        self.document.is_modified()
    }

    pub fn clone_packet(&self) -> Self {
        self.clone()
    }

    pub fn get_field(&self, layer: usize, name: &str) -> Result<INT, String> {
        let packet = unified::decode(&self.protocol, self.bytes())?;

        let layer = packet.layers.get(layer).ok_or("Unknown layer index")?;

        let field = layer.fields.get(name).ok_or("Unknown field")?;

        match field {
            rscapy_fields::value::FieldValue::Unsigned(value) => {
                INT::try_from(*value).map_err(|_| "Field exceeds scripting integer range".into())
            }

            _ => Err("Expected an unsigned integer field".into()),
        }
    }

    pub fn set_field(&mut self, layer: usize, name: &str, value: u128) -> Result<(), String> {
        if !matches!(self.protocol.as_str(), "ipv4" | "ipv6") {
            return Err("Structured editing requires raw IP packet".into());
        }

        self.document.set_unsigned_ip(layer, name, value)
    }

    pub fn replace(&mut self, offset: usize, length: usize, data: &[u8]) -> Result<(), String> {
        self.document.replace(offset, length, data)
    }

    pub fn apply_structured_bytes(&mut self, bytes: Vec<u8>) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > MAX_PACKET {
            return Err("Invalid structured packet size".into());
        }

        let decoded = unified::decode(&self.protocol, &bytes)?;

        if decoded.layers.is_empty() {
            return Err("Structured edit produced no layers".into());
        }

        if bytes == self.bytes() {
            return Ok(());
        }

        let length = self.bytes().len();

        self.document.replace(0, length, &bytes)
    }

    pub fn normalize(&mut self) -> Result<(), String> {
        if !matches!(self.protocol.as_str(), "ipv4" | "ipv6") {
            return Err("Normalization requires raw IP".into());
        }
        self.document.normalize_ip()
    }

    pub fn resolve(&mut self) -> Result<(), String> {
        if self.protocol != "ipv4" {
            return Err("Current dependency resolver requires IPv4 UDP".into());
        }
        self.document.resolve_ipv4_udp_dependencies(
            ExplicitIpv4Udp::default(),
            ResolutionPolicy::Automatic,
        )?;

        Ok(())
    }

    pub fn undo(&mut self) -> bool {
        self.document.undo()
    }

    pub fn redo(&mut self) -> bool {
        self.document.redo()
    }

    pub fn reset(&mut self) -> Result<(), String> {
        self.document.reset()
    }
}

fn display(packet: &NativePacket) -> String {
    packet.summary().unwrap_or_else(|message| {
        format!(
            "Packet({}, {} bytes, inspection error: {})",
            packet.protocol(),
            packet.bytes().len(),
            message
        )
    })
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<NativePacket>("Packet");

    engine.register_fn(
        "packet",
        |protocol: &str, data: Blob| -> ScriptResult<NativePacket> {
            NativePacket::from_bytes(protocol, data).map_err(error)
        },
    );

    engine.register_fn(
        "packet_hex",
        |protocol: &str, data: &str| -> ScriptResult<NativePacket> {
            let bytes = workbench::parse_hex(data).map_err(error)?;

            NativePacket::from_bytes(protocol, bytes).map_err(error)
        },
    );

    engine.register_fn(
        "ipv4_udp",
        |source: &str,
         destination: &str,
         sport: INT,
         dport: INT,
         payload: Blob|
         -> ScriptResult<NativePacket> {
            let source = source.parse().map_err(|_| error("Invalid IPv4 source"))?;

            let destination = destination
                .parse()
                .map_err(|_| error("Invalid IPv4 destination"))?;

            let sport = u16::try_from(sport).map_err(|_| error("Invalid source port"))?;

            let dport = u16::try_from(dport).map_err(|_| error("Invalid destination port"))?;

            let bytes = construction::ipv4_udp(source, destination, sport, dport, &payload)
                .map_err(error)?;

            NativePacket::from_bytes("ipv4", bytes).map_err(error)
        },
    );

    engine.register_fn("to_string", |packet: &mut NativePacket| display(packet));

    engine.register_fn("to_debug", |packet: &mut NativePacket| display(packet));

    engine.register_fn("println", |packet: &mut NativePacket| {
        println!("{}", display(packet));
    });

    engine.register_fn("println", |text: &str| {
        println!("{text}");
    });

    engine.register_fn("println", |value: INT| {
        println!("{value}");
    });

    engine.register_fn(
        "summary",
        |packet: &mut NativePacket| -> ScriptResult<String> { packet.summary().map_err(error) },
    );

    engine.register_fn(
        "show",
        |packet: &mut NativePacket| -> ScriptResult<String> { packet.show().map_err(error) },
    );

    engine.register_fn("hexdump", |packet: &mut NativePacket| packet.hexdump());

    engine.register_fn("to_hex", |packet: &mut NativePacket| packet.to_hex());

    engine.register_fn("to_bytes", |packet: &mut NativePacket| -> Blob {
        packet.bytes().to_vec()
    });

    engine.register_fn("clone", |packet: &mut NativePacket| packet.clone_packet());

    engine.register_fn(
        "get",
        |packet: &mut NativePacket, layer: INT, name: &str| -> ScriptResult<INT> {
            packet.get_field(position(layer)?, name).map_err(error)
        },
    );

    engine.register_fn(
        "set",
        |packet: &mut NativePacket, layer: INT, name: &str, value: INT| -> ScriptResult<()> {
            packet
                .set_field(position(layer)?, name, unsigned(value)?)
                .map_err(error)
        },
    );

    engine.register_fn(
        "replace",
        |packet: &mut NativePacket, offset: INT, length: INT, data: Blob| -> ScriptResult<()> {
            packet
                .replace(position(offset)?, position(length)?, &data)
                .map_err(error)
        },
    );

    engine.register_fn(
        "normalize",
        |packet: &mut NativePacket| -> ScriptResult<()> { packet.normalize().map_err(error) },
    );

    engine.register_fn("resolve", |packet: &mut NativePacket| -> ScriptResult<()> {
        packet.resolve().map_err(error)
    });

    engine.register_fn("undo", |packet: &mut NativePacket| packet.undo());

    engine.register_fn("redo", |packet: &mut NativePacket| packet.redo());

    engine.register_fn("reset", |packet: &mut NativePacket| -> ScriptResult<()> {
        packet.reset().map_err(error)
    });

    engine.register_get("length", |packet: &mut NativePacket| -> INT {
        packet.bytes().len() as INT
    });

    engine.register_get("protocol", |packet: &mut NativePacket| {
        packet.protocol().to_string()
    });

    engine.register_get("modified", |packet: &mut NativePacket| packet.modified());
}
