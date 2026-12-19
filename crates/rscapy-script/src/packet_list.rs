use rhai::{Engine, EvalAltResult, INT};

use crate::native_packet::NativePacket;

pub const MAX_PACKETS: usize = 32;

#[derive(Debug, Default, Clone)]
pub struct NativePacketList {
    packets: Vec<NativePacket>,
}

impl NativePacketList {
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    pub fn push(&mut self, packet: NativePacket) -> Result<(), String> {
        if self.packets.len() >= MAX_PACKETS {
            return Err("PacketList capacity exceeded".into());
        }

        let independent = NativePacket::from_bytes(packet.protocol(), packet.bytes().to_vec())?;

        self.packets.push(independent);

        Ok(())
    }

    pub fn get(&self, index: usize) -> Result<NativePacket, String> {
        self.packets
            .get(index)
            .cloned()
            .ok_or_else(|| "PacketList index out of bounds".into())
    }

    pub fn remove(&mut self, index: usize) -> Result<NativePacket, String> {
        if index >= self.packets.len() {
            return Err("PacketList index out of bounds".into());
        }

        Ok(self.packets.remove(index))
    }

    pub fn clear(&mut self) {
        self.packets.clear();
    }

    pub fn summary(&self) -> String {
        let mut lines = Vec::new();

        lines.push(format!("PacketList: {} packets", self.len()));

        for (index, packet) in self.packets.iter().enumerate() {
            lines.push(format!(
                "{}: {}",
                index,
                packet
                    .summary()
                    .unwrap_or_else(|error| { format!("Inspection error: {error}") })
            ));
        }

        lines.join(&char::from(10).to_string())
    }
}

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn index(value: INT) -> ScriptResult<usize> {
    usize::try_from(value).map_err(|_| error("Invalid PacketList index"))
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<NativePacketList>("PacketList");

    engine.register_fn("PacketList", NativePacketList::default);

    engine.register_fn(
        "push",
        |list: &mut NativePacketList, packet: NativePacket| -> ScriptResult<()> {
            list.push(packet).map_err(error)
        },
    );

    engine.register_fn(
        "get",
        |list: &mut NativePacketList, position: INT| -> ScriptResult<NativePacket> {
            list.get(index(position)?).map_err(error)
        },
    );

    engine.register_fn(
        "remove",
        |list: &mut NativePacketList, position: INT| -> ScriptResult<NativePacket> {
            list.remove(index(position)?).map_err(error)
        },
    );

    engine.register_fn("clear", |list: &mut NativePacketList| {
        list.clear();
    });

    engine.register_fn("summary", |list: &mut NativePacketList| list.summary());

    engine.register_fn("to_string", |list: &mut NativePacketList| list.summary());

    engine.register_fn("to_debug", |list: &mut NativePacketList| list.summary());

    engine.register_get("length", |list: &mut NativePacketList| -> INT {
        list.len() as INT
    });

    engine.register_indexer_get(
        |list: &mut NativePacketList, position: INT| -> ScriptResult<NativePacket> {
            list.get(index(position)?).map_err(error)
        },
    );
}
