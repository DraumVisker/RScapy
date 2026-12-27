use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, INT, Map};

use rscapy_fields::value::FieldValue;

use rscapy_packet::{
    field_engine::{self, LayerSnapshot},
    standard::{
        layer_engine::{self, ExtensionType},
        unified,
    },
};

use crate::native_packet::NativePacket;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn index(value: INT) -> ScriptResult<usize> {
    usize::try_from(value).map_err(|_| error("Invalid layer index"))
}

fn dynamic(value: FieldValue, depth: usize) -> ScriptResult<Dynamic> {
    if depth > 16 {
        return Err(error("Field nesting limit exceeded"));
    }

    match value {
        FieldValue::Auto => Ok(Dynamic::from("Auto")),

        FieldValue::Null => Ok(Dynamic::UNIT),

        FieldValue::Unsigned(value) => INT::try_from(value)
            .map(Dynamic::from)
            .map_err(|_| error("Unsigned field exceeds Rhai integer range")),

        FieldValue::Signed(value) => INT::try_from(value)
            .map(Dynamic::from)
            .map_err(|_| error("Signed field exceeds Rhai integer range")),

        FieldValue::Float(value) => Ok(Dynamic::from(value)),

        FieldValue::Boolean(value) => Ok(Dynamic::from(value)),

        FieldValue::Text(value) => Ok(Dynamic::from(value)),

        FieldValue::Bytes(value) => Ok(Dynamic::from(value)),

        FieldValue::Sequence(values) => {
            let array = values
                .into_iter()
                .map(|value| dynamic(value, depth + 1))
                .collect::<Result<Array, _>>()?;

            Ok(Dynamic::from(array))
        }

        FieldValue::Structure(values) => {
            let mut map = Map::new();

            for (name, value) in values {
                map.insert(name.into(), dynamic(value, depth + 1)?);
            }

            Ok(Dynamic::from(map))
        }

        _ => Err(error("Unsupported field representation")),
    }
}

pub(crate) fn layer_map(layer: LayerSnapshot) -> ScriptResult<Map> {
    let mut fields = Map::new();

    for (name, value) in layer.fields {
        fields.insert(name.into(), dynamic(value, 0)?);
    }

    let mut map = Map::new();

    map.insert("protocol".into(), Dynamic::from(layer.protocol));

    map.insert("index".into(), Dynamic::from(layer.index as INT));

    map.insert("offset".into(), Dynamic::from(layer.offset as INT));

    map.insert("length".into(), Dynamic::from(layer.length as INT));

    map.insert("fields".into(), Dynamic::from(fields));

    Ok(map)
}

fn layer_by_index(packet: &mut NativePacket, position: INT) -> ScriptResult<Map> {
    let layer = field_engine::inspect_layer(packet.protocol(), packet.bytes(), index(position)?)
        .map_err(error)?;
    layer_map(layer)
}

fn named_layer(packet: &NativePacket, name: &str, occurrence: INT) -> ScriptResult<LayerSnapshot> {
    field_engine::find_layer(packet.protocol(), packet.bytes(), name, index(occurrence)?)
        .map_err(error)
}

fn layer_by_name(packet: &mut NativePacket, name: &str) -> ScriptResult<Map> {
    layer_map(named_layer(packet, name, 0)?)
}

fn named_field(
    packet: &mut NativePacket,
    protocol: &str,
    occurrence: INT,
    name: &str,
) -> ScriptResult<Dynamic> {
    let layer = named_layer(packet, protocol, occurrence)?;
    dynamic(layer.field(name).map_err(error)?.clone(), 0)
}

fn neighbor(packet: &mut NativePacket, position: INT, outer: bool) -> ScriptResult<Dynamic> {
    let position = index(position)?;
    let decoded = unified::decode(packet.protocol(), packet.bytes()).map_err(error)?;
    let layer = if outer {
        decoded.underlayer(position)
    } else {
        decoded.payload_of(position)
    };
    match layer {
        Some(layer) => Ok(Dynamic::from(layer_map(layer)?)),
        None => Ok(Dynamic::UNIT),
    }
}

pub fn register(engine: &mut Engine) {
    engine.register_get("payload", |packet: &mut NativePacket| {
        neighbor(packet, 0, false)
    });
    engine.register_fn("payload_of", |packet: &mut NativePacket, position: INT| {
        neighbor(packet, position, false)
    });
    engine.register_fn("underlayer", |packet: &mut NativePacket, position: INT| {
        neighbor(packet, position, true)
    });
    engine.register_fn(
        "sprintf",
        |packet: &mut NativePacket, template: &str| -> ScriptResult<String> {
            let decoded = unified::decode(packet.protocol(), packet.bytes()).map_err(error)?;
            decoded
                .sprintf_at(template, packet.metadata().time_micros)
                .map_err(error)
        },
    );
    engine.register_fn("getlayer", layer_by_index);
    engine.register_fn("getlayer", layer_by_name);
    engine.register_indexer_get(layer_by_index);
    engine.register_indexer_get(layer_by_name);
    engine.register_fn("firstlayer", |packet: &mut NativePacket| {
        layer_by_index(packet, 0)
    });
    engine.register_fn(
        "lastlayer",
        |packet: &mut NativePacket| -> ScriptResult<Map> {
            let decoded = unified::decode(packet.protocol(), packet.bytes()).map_err(error)?;
            layer_map(decoded.lastlayer().ok_or_else(|| error("Empty packet"))?)
        },
    );
    engine.register_fn(
        "getfieldval",
        |packet: &mut NativePacket, name: &str| -> ScriptResult<Dynamic> {
            let decoded = unified::decode(packet.protocol(), packet.bytes()).map_err(error)?;
            let value = decoded
                .getfieldval(name)
                .ok_or_else(|| error("Unknown public field"))?;
            dynamic(value, 0)
        },
    );

    // Inspect repeated protocol instances.

    engine.register_fn(
        "getlayer",
        |packet: &mut NativePacket, name: &str, occurrence: INT| -> ScriptResult<Map> {
            layer_map(named_layer(packet, name, occurrence)?)
        },
    );

    engine.register_fn("getfieldval", named_field);
    engine.register_fn(
        "getfieldval",
        |packet: &mut NativePacket, protocol: &str, name: &str| {
            named_field(packet, protocol, 0, name)
        },
    );

    engine.register_fn(
        "getfieldval",
        |packet: &mut NativePacket, position: INT, name: &str| -> ScriptResult<Dynamic> {
            let layer =
                field_engine::inspect_layer(packet.protocol(), packet.bytes(), index(position)?)
                    .map_err(error)?;
            dynamic(layer.field(name).map_err(error)?.clone(), 0)
        },
    );

    for command in ["set", "setfieldval"] {
        engine.register_fn(
            command,
            |packet: &mut NativePacket,
             protocol: &str,
             name: &str,
             value: INT|
             -> ScriptResult<()> {
                let layer = named_layer(packet, protocol, 0)?;
                packet
                    .set_field(
                        layer.index,
                        name,
                        u128::try_from(value).map_err(|_| error("Negative field value"))?,
                    )
                    .map_err(error)
            },
        );
        engine.register_fn(
            command,
            |packet: &mut NativePacket, name: &str, value: INT| -> ScriptResult<()> {
                let decoded = unified::decode(packet.protocol(), packet.bytes())?;
                let layer = decoded
                    .layers
                    .iter()
                    .position(|layer| layer.getfieldval(name).is_some())
                    .ok_or("Unknown public field")?;
                packet
                    .set_field(
                        layer,
                        name,
                        u128::try_from(value).map_err(|_| error("Negative field value"))?,
                    )
                    .map_err(error)
            },
        );
    }
    engine.register_fn(
        "setfieldval",
        |packet: &mut NativePacket, position: INT, name: &str, value: INT| -> ScriptResult<()> {
            packet
                .set_field(
                    index(position)?,
                    name,
                    u128::try_from(value).map_err(|_| error("Negative field value"))?,
                )
                .map_err(error)
        },
    );
    engine.register_fn(
        "get",
        |packet: &mut NativePacket, protocol: &str, name: &str| {
            named_field(packet, protocol, 0, name)
        },
    );
    engine.register_fn(
        "get",
        |packet: &mut NativePacket, name: &str| -> ScriptResult<Dynamic> {
            let packet = unified::decode(packet.protocol(), packet.bytes())?;
            dynamic(packet.getfieldval(name).ok_or("Unknown public field")?, 0)
        },
    );

    // Extract the exact decoded layer bytes.

    engine.register_fn(
        "layer_bytes",
        |packet: &mut NativePacket, position: INT| -> ScriptResult<Blob> {
            field_engine::layer_bytes(packet.protocol(), packet.bytes(), index(position)?)
                .map_err(error)
        },
    );

    // Existing IPv6 extension engine, with undo.

    engine.register_fn(
        "add_extension",
        |packet: &mut NativePacket, name: &str| -> ScriptResult<()> {
            let kind = match name {
                "hop" | "ipv6_hop" | "IPv6ExtHdrHopByHop" => ExtensionType::HopByHop,

                "destination" | "ipv6_destination" | "IPv6ExtHdrDestOpt" => {
                    ExtensionType::Destination
                }

                _ => {
                    return Err(error("Expected hop or destination"));
                }
            };

            packet
                .edit_ip(|ip, _| layer_engine::insert_empty_extension(ip, kind))
                .map_err(error)
        },
    );

    engine.register_fn(
        "remove_extension",
        |packet: &mut NativePacket, position: INT| -> ScriptResult<()> {
            let i = index(position)?;
            packet
                .edit_ip(|ip, _| layer_engine::remove_extension(ip, i))
                .map_err(error)
        },
    );
}
