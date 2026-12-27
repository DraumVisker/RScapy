use rhai::{Blob, Dynamic, Engine, EvalAltResult, INT, Map};

use rscapy_fields::value::{FieldValue, Fields};

use rscapy_packet::{generic_engine::PacketDraft, standard::catalog::Catalog, wire::WirePolicy};

use crate::native_packet::NativePacket;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn catalog() -> ScriptResult<std::sync::Arc<Catalog>> {
    Catalog::current().map_err(error)
}

fn add_payload(draft: &mut PacketDraft, suffix: &[u8]) -> ScriptResult<()> {
    use rscapy_packet::generic_engine::MAX_DRAFT_BYTES;

    if suffix.is_empty() {
        return Ok(());
    }
    if suffix.len() > MAX_DRAFT_BYTES.saturating_sub(draft.payload().len()) {
        return Err(error("Draft payload limit exceeded"));
    }
    let catalog = catalog()?;
    let mut candidate = draft.clone();
    candidate
        .set_payload(&catalog, [draft.payload(), suffix].concat())
        .map_err(error)?;
    if !candidate.layers().is_empty() {
        candidate
            .build(&catalog, WirePolicy::default())
            .map_err(error)?;
    }
    *draft = candidate;
    Ok(())
}

fn index(value: INT) -> ScriptResult<usize> {
    usize::try_from(value).map_err(|_| error("Invalid layer index"))
}

fn value(input: Dynamic) -> ScriptResult<FieldValue> {
    if let Some(value) = input.clone().try_cast::<INT>() {
        return Ok(if value >= 0 {
            FieldValue::Unsigned(value as u128)
        } else {
            FieldValue::Signed(i128::from(value))
        });
    }

    if let Some(value) = input.clone().try_cast::<Blob>() {
        return Ok(FieldValue::Bytes(value));
    }

    if let Some(value) = input.clone().try_cast::<bool>() {
        return Ok(FieldValue::Boolean(value));
    }

    if let Some(value) = input.clone().try_cast::<String>() {
        return Ok(FieldValue::Text(value));
    }

    if input.is_unit() {
        return Ok(FieldValue::Auto);
    }

    Err(error("Unsupported draft field type"))
}

fn fields(input: Map) -> ScriptResult<Fields> {
    if input.len() > 128 {
        return Err(error("Draft field count exceeded"));
    }

    input
        .into_iter()
        .map(|(name, item)| Ok((name.to_string(), value(item)?)))
        .collect()
}

pub(crate) fn policy(name: &str) -> ScriptResult<WirePolicy> {
    match name {
        "automatic" => Ok(WirePolicy::default()),

        "manual" => Ok(WirePolicy::manual()),

        _ => Err(error("Expected automatic or manual")),
    }
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<PacketDraft>("PacketDraft");

    engine.register_fn("PacketDraft", PacketDraft::new);
    engine.register_fn("add_layer", |d: &mut PacketDraft, name: &str| {
        d.push_layer(catalog()?.as_ref(), name, Fields::new())
            .map_err(error)
    });
    engine.register_fn("insert_layer", |d: &mut PacketDraft, i: INT, name: &str| {
        d.insert_layer(catalog()?.as_ref(), index(i)?, name, Fields::new())
            .map_err(error)
    });
    engine.register_fn(
        "replace_layer",
        |d: &mut PacketDraft, i: INT, name: &str| {
            d.replace_layer(catalog()?.as_ref(), index(i)?, name, Fields::new())
                .map_err(error)
        },
    );
    engine.register_fn("build_wire", |d: &mut PacketDraft| -> ScriptResult<Blob> {
        Ok(d.build(catalog()?.as_ref(), WirePolicy::default())?.bytes)
    });

    engine.register_fn(
        "packet_draft",
        |packet: &mut NativePacket| -> ScriptResult<PacketDraft> {
            PacketDraft::from_wire(catalog()?.as_ref(), packet.protocol(), packet.bytes())
                .map_err(error)
        },
    );

    engine.register_fn(
        "add_layer",
        |draft: &mut PacketDraft, protocol: &str, values: Map| -> ScriptResult<()> {
            draft
                .push_layer(catalog()?.as_ref(), protocol, fields(values)?)
                .map_err(error)
        },
    );

    engine.register_fn(
        "insert_layer",
        |draft: &mut PacketDraft, position: INT, protocol: &str, values: Map| -> ScriptResult<()> {
            draft
                .insert_layer(
                    catalog()?.as_ref(),
                    index(position)?,
                    protocol,
                    fields(values)?,
                )
                .map_err(error)
        },
    );

    engine.register_fn(
        "remove_layer",
        |draft: &mut PacketDraft, position: INT| -> ScriptResult<()> {
            draft
                .remove_layer(catalog()?.as_ref(), index(position)?)
                .map_err(error)
        },
    );

    engine.register_fn(
        "replace_layer",
        |draft: &mut PacketDraft, position: INT, protocol: &str, values: Map| -> ScriptResult<()> {
            draft
                .replace_layer(
                    catalog()?.as_ref(),
                    index(position)?,
                    protocol,
                    fields(values)?,
                )
                .map_err(error)
        },
    );

    engine.register_fn(
        "setfieldval",
        |draft: &mut PacketDraft, position: INT, name: &str, item: Dynamic| -> ScriptResult<()> {
            draft
                .set_field(catalog()?.as_ref(), index(position)?, name, value(item)?)
                .map_err(error)
        },
    );

    engine.register_fn(
        "set_payload",
        |draft: &mut PacketDraft, bytes: Blob| -> ScriptResult<()> {
            draft.set_payload(catalog()?.as_ref(), bytes).map_err(error)
        },
    );

    engine.register_fn(
        "set_payload",
        |draft: &mut PacketDraft, text: &str| -> ScriptResult<()> {
            draft
                .set_payload(catalog()?.as_ref(), text.as_bytes().to_vec())
                .map_err(error)
        },
    );

    engine.register_fn("add_payload", |draft: &mut PacketDraft, bytes: Blob| {
        add_payload(draft, &bytes)
    });
    engine.register_fn("add_payload", |draft: &mut PacketDraft, text: &str| {
        add_payload(draft, text.as_bytes())
    });

    engine.register_fn(
        "remove_payload",
        |draft: &mut PacketDraft| -> ScriptResult<()> {
            draft
                .set_payload(catalog()?.as_ref(), Vec::new())
                .map_err(error)
        },
    );

    engine.register_fn(
        "build",
        |draft: &mut PacketDraft| -> ScriptResult<NativePacket> {
            let result = draft
                .build(catalog()?.as_ref(), WirePolicy::default())
                .map_err(error)?;

            NativePacket::from_bytes(&result.protocol, result.bytes).map_err(error)
        },
    );

    engine.register_fn(
        "build_wire",
        |draft: &mut PacketDraft, mode: &str| -> ScriptResult<Blob> {
            let result = draft
                .build(catalog()?.as_ref(), policy(mode)?)
                .map_err(error)?;

            Ok(result.bytes)
        },
    );

    engine.register_fn(
        "apply_draft",
        |packet: &mut NativePacket, draft: PacketDraft| -> ScriptResult<()> {
            let result = draft
                .build(catalog()?.as_ref(), WirePolicy::default())
                .map_err(error)?;

            if result.protocol != packet.protocol() {
                return Err(error("Draft root protocol differs from packet"));
            }

            packet.apply_structured_bytes(result.bytes).map_err(error)
        },
    );

    engine.register_fn("ipv4_bytes", |address: &str| -> ScriptResult<Blob> {
        let address = address
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| error("Invalid IPv4 address"))?;

        Ok(address.octets().to_vec())
    });

    engine.register_fn("ipv6_bytes", |address: &str| -> ScriptResult<Blob> {
        let address = address
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| error("Invalid IPv6 address"))?;

        Ok(address.octets().to_vec())
    });

    engine.register_get("layer_count", |draft: &mut PacketDraft| -> INT {
        draft.layers().len() as INT
    });

    engine.register_fn("summary", |draft: &mut PacketDraft| draft.describe());

    engine.register_fn("to_string", |draft: &mut PacketDraft| draft.describe());

    engine.register_fn("to_debug", |draft: &mut PacketDraft| draft.describe());
}
