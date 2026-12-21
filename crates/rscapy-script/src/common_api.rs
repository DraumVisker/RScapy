use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult};

use crate::{api_inventory, native_packet::NativePacket};

use rscapy_packet::{
    analysis::display,
    standard::{lifecycle, unified, workbench},
};
use std::borrow::Cow;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: String) -> Box<EvalAltResult> {
    message.into()
}

fn packet_layers(packet: &mut NativePacket, include_raw: bool) -> ScriptResult<Array> {
    let decoded = unified::decode(packet.protocol(), packet.bytes()).map_err(error)?;
    let count = decoded.layers.len() + usize::from(include_raw);
    Ok(decoded
        .layers()
        .take(count)
        .map(|name| Dynamic::from(name.to_owned()))
        .collect())
}

pub(crate) fn register_dumps<T: Clone + Send + Sync + 'static>(
    engine: &mut Engine,
    bytes: fn(&T) -> ScriptResult<Cow<'_, [u8]>>,
) {
    engine.register_fn(
        "linehexdump",
        move |value: &mut T| -> ScriptResult<String> {
            Ok(display::linehexdump(&bytes(value)?, false, false))
        },
    );
    engine.register_fn(
        "linehexdump",
        move |value: &mut T, ascii: bool| -> ScriptResult<String> {
            Ok(display::linehexdump(&bytes(value)?, ascii, false))
        },
    );
    engine.register_fn(
        "linehexdump",
        move |value: &mut T, ascii: bool, hex: bool| -> ScriptResult<String> {
            Ok(display::linehexdump(&bytes(value)?, ascii, hex))
        },
    );
    engine.register_fn("chexdump", move |value: &mut T| -> ScriptResult<String> {
        let data = bytes(value)?;
        if data.len() > (crate::interactive_runtime::MAX_OUTPUT + 2) / 6 {
            return Err("C hex dump exceeds output limit".into());
        }
        Ok(display::chexdump(&data))
    });
    engine.register_fn("repr_hex", move |value: &mut T| -> ScriptResult<String> {
        Ok(display::repr_hex(&bytes(value)?))
    });
    engine.register_fn("bytes_hex", move |value: &mut T| -> ScriptResult<Blob> {
        Ok(display::repr_hex(&bytes(value)?).into_bytes())
    });
}

fn hex_bytes(input: &str) -> ScriptResult<Blob> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if input.len() > 2 * 65535 || !input.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Expected at most 65535 contiguous hexadecimal byte pairs".into());
    }
    workbench::parse_hex(input).map_err(error)
}

pub fn register(engine: &mut Engine) {
    register_dumps(engine, |packet: &NativePacket| {
        Ok(Cow::Borrowed(packet.bytes()))
    });
    register_dumps(engine, |data: &Blob| {
        if data.len() > 65535 {
            return Err("Blob exceeds packet limit".into());
        }
        Ok(Cow::Borrowed(data))
    });
    engine.register_fn("hex_bytes", hex_bytes);
    engine.register_fn("hex_bytes", |data: &mut Blob| -> ScriptResult<Blob> {
        hex_bytes(std::str::from_utf8(data).map_err(|_| error("Invalid hex text".into()))?)
    });
    engine.register_fn("hexdump", |data: &mut Blob| display::hexdump(data, 4096));
    let describe = |name: &str| -> ScriptResult<String> {
        let catalog = rscapy_packet::standard::catalog::Catalog::current().map_err(error)?;

        let id = rscapy_packet::payload::protocol_id(name);
        let metadata = catalog.protocol_metadata(&id).map_err(error)?;

        let mut lines = vec![
            format!("{} | {}", metadata.id, metadata.name),
            metadata.description,
        ];

        lines.extend(metadata.fields.iter().map(|field| {
            let bits = field
                .bit_width
                .map_or_else(|| "variable".into(), |bits| bits.to_string());

            format!(
                "{} | {:?} | bits: {} | required: {} | {}",
                field.name, field.kind, bits, field.required, field.description,
            )
        }));

        Ok(lines.join("\n"))
    };
    engine.register_fn("protocol_info", describe);
    engine.register_fn("ls", describe);
    engine.register_fn("ls", move |packet: &mut NativePacket| {
        describe(packet.protocol())
    });
    engine.register_fn("ls", || -> ScriptResult<String> {
        let registry = unified::registry().map_err(error)?;

        Ok(registry
            .list()
            .iter()
            .map(|metadata| metadata.id.as_str())
            .collect::<Vec<_>>()
            .join(&char::from(10).to_string()))
    });

    engine.register_fn("lsc", || -> ScriptResult<String> {
        api_inventory::callable().map_err(error)
    });

    engine.register_fn("help", || -> ScriptResult<String> {
        api_inventory::user_help().map_err(error)
    });

    engine.register_fn("help", |name: &str| -> ScriptResult<String> {
        api_inventory::user_help_topic(name).map_err(error)
    });

    engine.register_fn("api_inventory", || -> ScriptResult<String> {
        api_inventory::inventory().map_err(error)
    });

    engine.register_fn("api_counts", || -> ScriptResult<String> {
        api_inventory::counts().map_err(error)
    });

    engine.register_fn("api_status", |name: &str| -> ScriptResult<String> {
        let registry = api_inventory::registry().map_err(error)?;

        registry
            .get(name)
            .map(|entry| entry.status.as_str().to_string())
            .ok_or_else(|| error(format!("Unknown API: {name}")))
    });

    engine.register_fn("complete", |prefix: &str| -> ScriptResult<Array> {
        let registry = api_inventory::registry().map_err(error)?;

        Ok(registry
            .complete(prefix)
            .into_iter()
            .map(Dynamic::from)
            .collect())
    });

    engine.register_fn("hexstr", |packet: &mut NativePacket| packet.to_hex());

    engine.register_fn("raw", |packet: &mut NativePacket| -> Blob {
        packet.bytes().to_vec()
    });

    engine.register_fn("copy", |packet: &mut NativePacket| packet.clone_packet());

    engine.register_fn(
        "hexdiff",
        |first: &mut NativePacket, second: NativePacket| {
            let difference = lifecycle::compare(first.bytes(), second.bytes(), 256);

            lifecycle::render_difference(&difference)
        },
    );

    engine.register_fn(
        "haslayer",
        |packet: &mut NativePacket, protocol: &str| -> ScriptResult<bool> {
            let decoded = unified::decode(packet.protocol(), packet.bytes()).map_err(error)?;
            Ok(decoded.haslayer(protocol))
        },
    );

    engine.register_fn("layers", |packet: &mut NativePacket| {
        packet_layers(packet, false)
    });
    engine.register_fn("layers", packet_layers);
}
