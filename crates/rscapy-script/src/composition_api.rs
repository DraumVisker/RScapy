use rhai::{Blob, Engine, EvalAltResult, INT};

use rscapy_packet::standard::composition::{LayerSpec, LayerStack};

use crate::native_packet::NativePacket;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn port(value: INT) -> ScriptResult<u16> {
    u16::try_from(value).map_err(|_| error("Invalid transport port"))
}

fn mac(value: &str) -> ScriptResult<[u8; 6]> {
    let parts: Vec<_> = value.split(char::from(58)).collect();

    if parts.len() != 6 {
        return Err(error("Invalid MAC address"));
    }

    let mut result = [0; 6];

    for (index, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(error("Invalid MAC component"));
        }

        result[index] = u8::from_str_radix(part, 16).map_err(|_| error("Invalid MAC component"))?;
    }

    Ok(result)
}

fn single(layer: LayerSpec) -> ScriptResult<LayerStack> {
    LayerStack::new(layer).map_err(error)
}

fn build(stack: &LayerStack) -> ScriptResult<NativePacket> {
    let packet = stack.build().map_err(error)?;

    NativePacket::from_bytes(&packet.protocol, packet.bytes).map_err(error)
}

pub fn register(engine: &mut Engine) {
    engine.register_type_with_name::<LayerStack>("LayerStack");
    crate::common_api::register_dumps(engine, |stack: &LayerStack| {
        Ok(std::borrow::Cow::Owned(stack.build().map_err(error)?.bytes))
    });

    engine.register_fn(
        "IP",
        |source: &str, destination: &str| -> ScriptResult<LayerStack> {
            single(LayerSpec::Ipv4 {
                source: source.parse().map_err(|_| error("Invalid IPv4 source"))?,

                destination: destination
                    .parse()
                    .map_err(|_| error("Invalid IPv4 destination"))?,
            })
        },
    );

    engine.register_fn(
        "IPv6",
        |source: &str, destination: &str| -> ScriptResult<LayerStack> {
            single(LayerSpec::Ipv6 {
                source: source.parse().map_err(|_| error("Invalid IPv6 source"))?,

                destination: destination
                    .parse()
                    .map_err(|_| error("Invalid IPv6 destination"))?,
            })
        },
    );

    engine.register_fn(
        "Ether",
        |source: &str, destination: &str| -> ScriptResult<LayerStack> {
            single(LayerSpec::Ethernet {
                source: mac(source)?,
                destination: mac(destination)?,
            })
        },
    );

    engine.register_fn(
        "UDP",
        |source: INT, destination: INT| -> ScriptResult<LayerStack> {
            single(LayerSpec::Udp {
                source: port(source)?,
                destination: port(destination)?,
            })
        },
    );

    engine.register_fn(
        "TCP",
        |source: INT, destination: INT| -> ScriptResult<LayerStack> {
            single(LayerSpec::Tcp {
                source: port(source)?,
                destination: port(destination)?,
            })
        },
    );

    engine.register_fn("Raw", |data: &str| -> ScriptResult<LayerStack> {
        single(LayerSpec::Raw(data.as_bytes().to_vec()))
    });

    engine.register_fn("Raw", |data: Blob| -> ScriptResult<LayerStack> {
        single(LayerSpec::Raw(data))
    });

    engine.register_fn(
        "/",
        |left: LayerStack, right: LayerStack| -> ScriptResult<LayerStack> {
            left.compose(&right).map_err(error)
        },
    );

    engine.register_fn(
        "build",
        |stack: &mut LayerStack| -> ScriptResult<NativePacket> { build(stack) },
    );

    engine.register_fn("to_string", |stack: &mut LayerStack| stack.describe());

    engine.register_fn("to_debug", |stack: &mut LayerStack| stack.describe());

    engine.register_fn("show", |stack: &mut LayerStack| -> ScriptResult<String> {
        build(stack)?.show().map_err(error)
    });

    engine.register_fn("show2", |stack: &mut LayerStack| -> ScriptResult<String> {
        // Building the stack already resolves it into wire bytes for dissection.
        build(stack)?.show().map_err(error)
    });

    engine.register_fn(
        "summary",
        |stack: &mut LayerStack| -> ScriptResult<String> { build(stack)?.summary().map_err(error) },
    );

    engine.register_fn(
        "hexdump",
        |stack: &mut LayerStack| -> ScriptResult<String> { Ok(build(stack)?.hexdump()) },
    );

    engine.register_fn("hexstr", |stack: &mut LayerStack| -> ScriptResult<String> {
        Ok(build(stack)?.to_hex())
    });

    engine.register_fn("raw", |stack: &mut LayerStack| -> ScriptResult<Blob> {
        Ok(build(stack)?.bytes().to_vec())
    });

    engine.register_get("layer_count", |stack: &mut LayerStack| -> INT {
        stack.len() as INT
    });
}
