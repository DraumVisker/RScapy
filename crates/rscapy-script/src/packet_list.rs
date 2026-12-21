use rhai::{Array, Dynamic, Engine, EvalAltResult, FnPtr, INT, NativeCallContext};

use crate::{field_api::layer_map, native_packet::NativePacket};
use rscapy_packet::{field_engine, standard::unified};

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

        let independent = packet.snapshot_with_bytes(packet.bytes().to_vec())?;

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

    pub fn filter_layer(&self, name: &str) -> Result<Self, String> {
        let mut result = Self::default();
        for packet in &self.packets {
            if unified::decode(packet.protocol(), packet.bytes())?.haslayer(name) {
                result.packets.push(packet.clone());
            }
        }
        Ok(result)
    }

    fn render(
        &self,
        render_one: impl Fn(&NativePacket) -> Result<String, String>,
    ) -> Result<String, String> {
        let mut output = String::new();
        for (index, packet) in self.packets.iter().enumerate() {
            let text = render_one(packet)?;
            let line = format!("{index:04} {}\n", text.trim_end());
            if output.len() + line.len() > crate::interactive_runtime::MAX_OUTPUT {
                return Err("PacketList output limit exceeded".into());
            }
            output.push_str(&line);
        }
        Ok(output)
    }

    pub fn conversations(&self, format: &str) -> Result<String, String> {
        self.chart("conversations", "", format)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &NativePacket> {
        self.packets.iter()
    }

    pub fn from_capture(
        capture: &rscapy_pcap::collection::CaptureCollection,
    ) -> Result<Self, String> {
        if capture.len() > MAX_PACKETS {
            return Err("PacketList capacity exceeded".into());
        }
        let packets = (0..capture.len())
            .map(|index| {
                crate::capture_api::get_packet(capture, index)
                    .map_err(|reason| format!("Record {index}: {reason}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { packets })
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

impl IntoIterator for NativePacketList {
    type Item = NativePacket;
    type IntoIter = std::vec::IntoIter<NativePacket>;

    fn into_iter(self) -> Self::IntoIter {
        self.packets.into_iter()
    }
}

fn project(list: &NativePacketList, name: &str, occurrence: usize) -> ScriptResult<Array> {
    let mut result = Array::new();
    for packet in &list.packets {
        if let Some(layer) =
            field_engine::find_optional_layer(packet.protocol(), packet.bytes(), name, occurrence)
                .map_err(error)?
        {
            result.push(Dynamic::from(layer_map(layer)?));
        }
    }
    Ok(result)
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<NativePacketList>("PacketList");

    engine.register_iterator::<NativePacketList>();
    engine.register_fn("PacketList", NativePacketList::default);
    engine.register_fn(
        "PacketList",
        |capture: &mut rscapy_pcap::collection::CaptureCollection| {
            NativePacketList::from_capture(capture).map_err(error)
        },
    );
    engine.register_fn(
        "PacketList",
        |items: Array| -> ScriptResult<NativePacketList> {
            if items.len() > MAX_PACKETS {
                return Err(error("PacketList capacity exceeded"));
            }
            let mut list = NativePacketList::default();
            for item in items {
                let packet = item
                    .try_cast::<NativePacket>()
                    .ok_or_else(|| error("Expected Packet"))?;
                list.push(packet).map_err(error)?;
            }
            Ok(list)
        },
    );
    engine.register_fn("filter", |list: &mut NativePacketList, name: &str| {
        list.filter_layer(name).map_err(error)
    });
    engine.register_fn(
        "filter",
        |context: NativeCallContext,
         list: &mut NativePacketList,
         predicate: FnPtr|
         -> ScriptResult<NativePacketList> {
            let mut result = NativePacketList::default();
            for packet in &list.packets {
                if predicate.call_within_context::<bool>(&context, (packet.clone(),))? {
                    result.packets.push(packet.clone());
                }
            }
            Ok(result)
        },
    );
    engine.register_fn("getlayer", |list: &mut NativePacketList, name: &str| {
        project(list, name, 0)
    });
    engine.register_fn(
        "getlayer",
        |list: &mut NativePacketList, name: &str, occurrence: INT| -> ScriptResult<Array> {
            project(list, name, index(occurrence)?)
        },
    );
    engine.register_fn("conversations", |list: &mut NativePacketList| {
        list.conversations("text").map_err(error)
    });
    engine.register_fn(
        "conversations",
        |list: &mut NativePacketList, format: &str| list.conversations(format).map_err(error),
    );
    engine.register_fn("nsummary", |list: &mut NativePacketList| {
        list.render(NativePacket::summary).map_err(error)
    });
    engine.register_fn("show", |list: &mut NativePacketList| {
        list.render(NativePacket::show).map_err(error)
    });
    engine.register_fn("hexdump", |list: &mut NativePacketList| {
        list.render(|packet| Ok(packet.hexdump())).map_err(error)
    });
    engine.register_fn(
        "slice",
        |list: &mut NativePacketList, start: INT, end: INT| {
            let len = list.len() as INT;
            let bound = |v: INT| if v < 0 { (len + v).max(0) } else { v.min(len) } as usize;
            let start = bound(start);
            NativePacketList {
                packets: list.packets[start..bound(end).max(start)].to_vec(),
            }
        },
    );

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

    engine.register_indexer_get(|list: &mut NativePacketList, name: &str| {
        list.filter_layer(name).map_err(error)
    });
    engine.register_indexer_get(
        |list: &mut NativePacketList, position: INT| -> ScriptResult<NativePacket> {
            let position = if position < 0 {
                list.len() as INT + position
            } else {
                position
            };
            list.get(index(position)?).map_err(error)
        },
    );
}
