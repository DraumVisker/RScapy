use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult};

use crate::{api_inventory, native_packet::NativePacket};

use rscapy_packet::standard::{lifecycle, unified};

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: String) -> Box<EvalAltResult> {
    message.into()
}

fn packet_layers(packet: &NativePacket) -> Result<Vec<String>, String> {
    let decoded = unified::decode(packet.protocol(), packet.bytes())?;

    Ok(decoded
        .layers
        .iter()
        .map(|layer| layer.protocol.as_str().to_string())
        .collect())
}

pub fn register(engine: &mut Engine) {
    engine.register_fn("protocol_info", |name: &str| -> ScriptResult<String> {
        let catalog = rscapy_packet::standard::catalog::Catalog::standard().map_err(error)?;

        let metadata = catalog.protocol_metadata(name).map_err(error)?;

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

        Ok(lines.join(&char::from(10).to_string()))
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
        api_inventory::callable().map_err(error)
    });

    engine.register_fn("help", |name: &str| -> ScriptResult<String> {
        api_inventory::help(name).map_err(error)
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
            let layers = packet_layers(packet).map_err(error)?;

            Ok(layers.iter().any(|layer| layer == protocol))
        },
    );

    engine.register_fn(
        "layers",
        |packet: &mut NativePacket| -> ScriptResult<Array> {
            Ok(packet_layers(packet)
                .map_err(error)?
                .into_iter()
                .map(Dynamic::from)
                .collect())
        },
    );
}
