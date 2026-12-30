use rhai::{Array, Dynamic, Engine, EvalAltResult, FnPtr, INT, Map, NativeCallContext};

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

    fn slice(&self, start: Dynamic, end: Dynamic, step: INT) -> ScriptResult<Self> {
        if step == 0 {
            return Err(error("PacketList slice step cannot be zero"));
        }
        let len = self.len() as INT;
        let (first, stop) = if step > 0 { (0, len) } else { (len - 1, -1) };
        let bound = |value: Dynamic, open: INT| -> ScriptResult<INT> {
            // An omitted reverse stop is before index 0, not the explicit index -1.
            if value.is_unit() {
                return Ok(open);
            }
            let n = value
                .as_int()
                .map_err(|_| error("PacketList slice bounds must be integers or ()"))?;
            let n = if n < 0 { len + n } else { n };
            Ok(n.clamp(first.min(stop), first.max(stop)))
        };
        let mut i = bound(start, first)?;
        let end = bound(end, stop)?;
        let mut packets = Vec::new();
        while (step > 0 && i < end) || (step < 0 && i > end) {
            packets.push(self.packets[i as usize].clone());
            i = i.saturating_add(step);
        }
        Ok(Self { packets })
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
        context: &NativeCallContext,
        report: Report,
        mut options: Map,
    ) -> ScriptResult<String> {
        let filter = take_filter(&mut options)?;
        let prn = take::<FnPtr>(&mut options, "prn")?;
        let limit = if matches!(report, Report::Hexdump) {
            take::<INT>(&mut options, "limit")?.unwrap_or(4096)
        } else {
            4096
        };
        if !(0..=4096).contains(&limit) {
            return Err(error("PacketList hexdump limit must be 0..=4096"));
        }
        check_options(options)?;
        let mut output = String::new();
        for (index, packet) in self.packets.iter().enumerate() {
            if !matches_filter(context, packet, &filter)? {
                continue;
            }
            let text = match &prn {
                Some(callback) => {
                    callback.call_within_context::<String>(context, (packet.clone(),))?
                }
                None => match report {
                    Report::Summary => packet.summary().map_err(error)?,
                    Report::Show => packet.show().map_err(error)?,
                    Report::Hexdump => String::new(),
                },
            };
            append(&mut output, &format!("{index:04} "))?;
            append(&mut output, text.trim_end())?;
            if matches!(report, Report::Hexdump) {
                if prn.is_some() {
                    append(&mut output, "\n")?;
                }
                let dump =
                    rscapy_packet::analysis::display::hexdump(packet.bytes(), limit as usize);
                append(&mut output, dump.trim_end())?;
            }
            append(&mut output, "\n")?;
        }
        Ok(output)
    }

    pub fn conversations(&self, format: &str) -> Result<String, String> {
        self.chart("conversations", "", format)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &NativePacket> {
        self.packets.iter()
    }

    /// Only in-memory sources are accepted here. A string must never select a
    /// capture file or interface implicitly.
    pub(crate) fn from_input(input: Dynamic) -> ScriptResult<Self> {
        use rscapy_packet::standard::composition::extended::LayerStack;
        use rscapy_pcap::collection::CaptureCollection;

        if input.is::<Self>() {
            return Ok(input.cast());
        }
        if input.is::<CaptureCollection>() {
            return Self::from_capture(&input.cast()).map_err(error);
        }
        let packet = if input.is::<LayerStack>() {
            crate::composition_api::build(&input.cast())?
        } else {
            input
                .try_cast::<NativePacket>()
                .ok_or("Expected a packet, layer stack, PacketList or CaptureCollection")?
        };
        let mut list = Self::default();
        list.push(packet).map_err(error)?;
        Ok(list)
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

#[derive(Clone, Copy)]
enum Report {
    Summary,
    Show,
    Hexdump,
}

fn append(output: &mut String, text: &str) -> ScriptResult<()> {
    if text.len() > crate::interactive_runtime::MAX_OUTPUT - output.len() {
        return Err(error("PacketList output limit exceeded"));
    }
    output.push_str(text);
    Ok(())
}

pub(crate) fn take<T: Clone + 'static>(options: &mut Map, key: &str) -> ScriptResult<Option<T>> {
    options
        .remove(key)
        .map(|value| {
            value
                .try_cast::<T>()
                .ok_or_else(|| error(format!("Invalid type for option: {key}")))
        })
        .transpose()
}

pub(crate) fn check_options(options: Map) -> ScriptResult<()> {
    if let Some(key) = options.keys().next() {
        return Err(error(format!("Unknown option: {key}")));
    }
    Ok(())
}

enum Filter {
    Layer(String),
    Predicate(FnPtr),
}

fn take_filter(options: &mut Map) -> ScriptResult<Option<Filter>> {
    let Some(value) = options
        .remove("filter")
        .or_else(|| options.remove("lfilter"))
        .or_else(|| options.remove("flt"))
    else {
        return Ok(None);
    };
    if value.is_string() {
        Ok(Some(Filter::Layer(value.into_string().map_err(error)?)))
    } else {
        value
            .try_cast::<FnPtr>()
            .map(Filter::Predicate)
            .map(Some)
            .ok_or_else(|| error("Expected layer name or PacketList predicate"))
    }
}

fn matches_filter(
    context: &NativeCallContext,
    packet: &NativePacket,
    filter: &Option<Filter>,
) -> ScriptResult<bool> {
    match filter {
        None => Ok(true),
        Some(Filter::Layer(name)) => Ok(unified::decode(packet.protocol(), packet.bytes())
            .map_err(error)?
            .haslayer(name)),
        Some(Filter::Predicate(f)) => f.call_within_context(context, (packet.clone(),)),
    }
}

fn project(
    context: &NativeCallContext,
    list: &NativePacketList,
    name: &str,
    mut options: Map,
) -> ScriptResult<Array> {
    let occurrence = match (
        take::<INT>(&mut options, "occurrence")?,
        take::<INT>(&mut options, "nb")?,
    ) {
        (None, Some(n)) if n > 0 => index(n - 1)?,
        (n, None) => index(n.unwrap_or(0))?,
        _ => {
            return Err(error(
                "Use a positive nb or a zero-based occurrence, not both",
            ));
        }
    };
    let keep = take::<bool>(&mut options, "keep_missing")?.unwrap_or(false);
    let filter = take_filter(&mut options)?;
    check_options(options)?;
    let mut result = Array::new();
    for packet in &list.packets {
        if !matches_filter(context, packet, &filter)? {
            continue;
        }
        if let Some(layer) =
            field_engine::find_optional_layer(packet.protocol(), packet.bytes(), name, occurrence)
                .map_err(error)?
        {
            result.push(Dynamic::from(layer_map(layer)?));
        } else if keep {
            result.push(Dynamic::UNIT);
        }
    }
    Ok(result)
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<NativePacketList>("PacketList");

    engine.register_iterator::<NativePacketList>();
    engine.register_fn("PacketList", NativePacketList::default);
    engine.register_fn("PacketList", |list: &mut NativePacketList| list.clone());
    engine.register_fn(
        "PacketList",
        |packet: NativePacket| -> ScriptResult<NativePacketList> {
            let mut list = NativePacketList::default();
            list.push(packet).map_err(error)?;
            Ok(list)
        },
    );
    engine.register_fn("copy", |list: &mut NativePacketList| list.clone());
    engine.register_fn("len", |list: &mut NativePacketList| list.len() as INT);
    engine.register_fn("is_empty", |list: &mut NativePacketList| list.is_empty());
    engine.register_fn(
        "append",
        |list: &mut NativePacketList, packet: NativePacket| list.push(packet).map_err(error),
    );
    engine.register_fn(
        "extend",
        |list: &mut NativePacketList, other: NativePacketList| -> ScriptResult<()> {
            if other.len() > MAX_PACKETS - list.len() {
                return Err(error("PacketList capacity exceeded"));
            }
            list.packets.extend(other);
            Ok(())
        },
    );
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
    engine.register_fn(
        "getlayer",
        |ctx: NativeCallContext, list: &mut NativePacketList, name: &str| {
            project(&ctx, list, name, Map::new())
        },
    );
    engine.register_fn(
        "getlayer",
        |ctx: NativeCallContext, list: &mut NativePacketList, name: &str, occurrence: INT| {
            project(
                &ctx,
                list,
                name,
                Map::from_iter([("occurrence".into(), occurrence.into())]),
            )
        },
    );
    engine.register_fn(
        "getlayer",
        |ctx: NativeCallContext, list: &mut NativePacketList, name: &str, options: Map| {
            project(&ctx, list, name, options)
        },
    );
    engine.register_fn("conversations", |list: &mut NativePacketList| {
        list.conversations("text").map_err(error)
    });
    engine.register_fn(
        "conversations",
        |list: &mut NativePacketList, format: &str| list.conversations(format).map_err(error),
    );
    for (name, report) in [
        ("nsummary", Report::Summary),
        ("show", Report::Show),
        ("hexdump", Report::Hexdump),
    ] {
        engine.register_fn(
            name,
            move |ctx: NativeCallContext, list: &mut NativePacketList| {
                list.render(&ctx, report, Map::new())
            },
        );
        engine.register_fn(
            name,
            move |ctx: NativeCallContext, list: &mut NativePacketList, options: Map| {
                list.render(&ctx, report, options)
            },
        );
        engine.register_fn(
            name,
            move |ctx: NativeCallContext, list: &mut NativePacketList, prn: FnPtr| {
                list.render(
                    &ctx,
                    report,
                    Map::from_iter([("prn".into(), Dynamic::from(prn))]),
                )
            },
        );
        engine.register_fn(
            name,
            move |ctx: NativeCallContext,
                  list: &mut NativePacketList,
                  prn: FnPtr,
                  filter: FnPtr| {
                list.render(
                    &ctx,
                    report,
                    Map::from_iter([
                        ("prn".into(), Dynamic::from(prn)),
                        ("filter".into(), Dynamic::from(filter)),
                    ]),
                )
            },
        );
    }
    engine.register_fn(
        "hexdump",
        |ctx: NativeCallContext, list: &mut NativePacketList, limit: INT| {
            list.render(
                &ctx,
                Report::Hexdump,
                Map::from_iter([("limit".into(), limit.into())]),
            )
        },
    );
    engine.register_fn(
        "slice",
        |list: &mut NativePacketList, start: Dynamic, end: Dynamic| list.slice(start, end, 1),
    );
    engine.register_fn(
        "slice",
        |list: &mut NativePacketList, start: Dynamic, end: Dynamic, step: INT| {
            list.slice(start, end, step)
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

    engine.register_fn(
        "remove",
        |list: &mut NativePacketList, packet: NativePacket| -> ScriptResult<()> {
            // Compare the current wire image and root protocol, not capture or edit history.
            let position = list
                .iter()
                .position(|p| p.protocol() == packet.protocol() && p.bytes() == packet.bytes())
                .ok_or_else(|| error("Packet not found in PacketList"))?;
            list.packets.remove(position);
            Ok(())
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
