//! Explicit Scapy 2.8 plain-text adapters. Defaults are local to one Rhai
//! engine; the native API and the shared protocol catalog are not modified.
use crate::{native_packet::NativePacket, offline_tools};
use rhai::{Array, Blob, Dynamic, Engine, EvalAltResult, INT, ImmutableString, NativeCallContext};
use rscapy_packet::{
    analysis::{compare::scapy_hexdiff, display, scapy},
    byte_engine::MAX_PACKET_BYTES,
    standard::{boundary, composition::extended::LayerStack, unified},
};
use std::borrow::Cow;

type Result<T> = std::result::Result<T, Box<EvalAltResult>>;
type Bytes<T> = fn(&T) -> Result<Cow<'_, [u8]>>;

fn bounded(data: &[u8]) -> Result<Cow<'_, [u8]>> {
    if data.len() > MAX_PACKET_BYTES {
        return Err("Input exceeds packet limit".into());
    }
    Ok(Cow::Borrowed(data))
}

fn flag(value: Dynamic) -> Result<bool> {
    if let Ok(b) = value.as_bool() {
        return Ok(b);
    }
    match value.as_int() {
        Ok(0) => Ok(false),
        Ok(1) => Ok(true),
        _ => Err("Expected a boolean or 0/1 flag".into()),
    }
}

fn output(ctx: NativeCallContext, text: String, dump: bool) -> Result<Dynamic> {
    if dump {
        Ok(text.into())
    } else {
        // Use the host's print callback, never process stdout behind the TUI.
        ctx.call_fn::<()>("print", (text,))?;
        Ok(Dynamic::UNIT)
    }
}

fn c_dump(data: &[u8]) -> Result<String> {
    if data.len() > (crate::interactive_runtime::MAX_OUTPUT + 2) / 6 {
        return Err("C hex dump exceeds output limit".into());
    }
    Ok(display::chexdump(data))
}

fn diff(a: &Dynamic, b: &Dynamic, algorithm: &str, autojunk: bool) -> Result<String> {
    fn input(v: &Dynamic) -> Result<Blob> {
        if let Some(b) = v.read_lock::<Blob>() {
            Ok(bounded(&b)?.into_owned())
        } else if let Some(s) = v.read_lock::<ImmutableString>() {
            Ok(bounded(s.as_bytes())?.into_owned())
        } else if let Some(p) = v.read_lock::<NativePacket>() {
            Ok(p.bytes().to_vec())
        } else if let Some(s) = v.read_lock::<LayerStack>() {
            Ok(s.build()?.bytes)
        } else {
            Err("Expected packet, stack, blob or string".into())
        }
    }
    Ok(scapy_hexdiff(&input(a)?, &input(b)?, algorithm, autojunk)?)
}

fn layers(packet: &mut NativePacket) -> Result<Array> {
    let decoded = unified::decode(packet.protocol(), packet.bytes())?;
    let mut names = scapy::layer_names(&decoded)?;
    if has_padding(packet)? {
        names.push("Padding");
    }
    Ok(names.into_iter().map(Dynamic::from).collect())
}

pub(crate) fn has_padding(packet: &NativePacket) -> Result<bool> {
    Ok(boundary::locate(packet.protocol(), packet.bytes())?.is_some_and(|b| b.trailing_bytes != 0))
}

pub(crate) fn register(engine: &mut Engine) {
    register_displays(engine, |s: &ImmutableString| bounded(s.as_bytes()));
    engine.register_fn("hexstr", |s: &str| -> Result<String> {
        Ok(display::linehexdump(&bounded(s.as_bytes())?, false, false))
    });
    engine.register_fn("hexdump", |s: &str| -> Result<String> {
        Ok(scapy::hexdump(s.as_bytes())?)
    });
    engine.register_fn("raw", |b: &mut Blob| -> Result<Blob> {
        Ok(bounded(b)?.into_owned())
    });
    engine.register_fn("layers", |p: &mut NativePacket, mode: &str| {
        if mode != "scapy" {
            return Err("Expected layers(\"scapy\") or layers(include_raw)".into());
        }
        layers(p)
    });
    engine.register_fn("hexdiff", |a: Dynamic, b: Dynamic| {
        diff(&a, &b, "auto", false)
    });
    engine.register_fn("hexdiff", |a: Dynamic, b: Dynamic, algo: &str| {
        diff(&a, &b, algo, false)
    });
    engine.register_fn(
        "hexdiff",
        |a: Dynamic, b: Dynamic, algo: &str, autojunk: bool| diff(&a, &b, algo, autojunk),
    );
}

pub(crate) fn register_displays<T: Clone + 'static>(engine: &mut Engine, bytes: Bytes<T>) {
    engine.register_fn(
        "hexdump",
        move |ctx: NativeCallContext, v: &mut T, dump: bool| {
            output(ctx, scapy::hexdump(&bytes(v)?)?, dump)
        },
    );
    engine.register_fn("chexdump", move |v: &mut T| c_dump(&bytes(v)?));
    engine.register_fn(
        "chexdump",
        move |ctx: NativeCallContext, v: &mut T, dump: bool| output(ctx, c_dump(&bytes(v)?)?, dump),
    );
    engine.register_fn("repr_hex", move |v: &mut T| -> Result<String> {
        Ok(display::repr_hex(&bytes(v)?))
    });
    engine.register_fn("bytes_hex", move |v: &mut T| -> Result<Blob> {
        Ok(display::repr_hex(&bytes(v)?).into_bytes())
    });
    engine.register_fn("linehexdump", move |v: &mut T| -> Result<String> {
        Ok(display::linehexdump(&bytes(v)?, false, false))
    });
    for name in ["linehexdump", "hexstr"] {
        engine.register_fn(name, move |v: &mut T, ascii: Dynamic| -> Result<String> {
            Ok(display::linehexdump(&bytes(v)?, flag(ascii)?, false))
        });
        engine.register_fn(
            name,
            move |v: &mut T, ascii: Dynamic, hex: Dynamic| -> Result<String> {
                Ok(display::linehexdump(&bytes(v)?, flag(ascii)?, flag(hex)?))
            },
        );
    }
    engine.register_fn(
        "linehexdump",
        move |ctx: NativeCallContext, v: &mut T, ascii: Dynamic, hex: Dynamic, dump: bool| {
            output(
                ctx,
                display::linehexdump(&bytes(v)?, flag(ascii)?, flag(hex)?),
                dump,
            )
        },
    );
    engine.register_fn(
        "hexstr",
        move |v: &mut T, ascii: Dynamic, hex: Dynamic, _color: bool| -> Result<String> {
            // NoTheme renders both color settings as plain text.
            Ok(display::linehexdump(&bytes(v)?, flag(ascii)?, flag(hex)?))
        },
    );
}

fn defaults<T: Clone + Send + Sync + 'static>(engine: &mut Engine, bytes: Bytes<T>) {
    engine.register_fn("hexdump", move |v: &mut T| -> Result<String> {
        Ok(scapy::hexdump(&bytes(v)?)?)
    });
    engine.register_fn("hexstr", move |v: &mut T| -> Result<String> {
        Ok(display::linehexdump(&bytes(v)?, false, false))
    });
    engine.register_fn("hexdiff", move |a: &mut T, b: T| -> Result<String> {
        Ok(scapy_hexdiff(&bytes(a)?, &bytes(&b)?, "auto", false)?)
    });
    engine.register_fn("fletcher16_checkbytes", move |v: &mut T, offset: INT| {
        offline_tools::checkbytes(&bytes(v)?, offset, true)
    });
}

/// Override conflicting native defaults after registering the packet API.
/// Equivalent to `dump=True` for text views. This is not a Python interpreter.
pub fn register_scapy_views(engine: &mut Engine) {
    defaults(engine, |p: &NativePacket| bounded(p.bytes()));
    defaults(engine, |b: &Blob| bounded(b));
    defaults(engine, |s: &LayerStack| Ok(Cow::Owned(s.build()?.bytes)));
    offline_tools::register_pem(engine, true);
    engine.register_fn("lsc", || -> Result<String> {
        let registry = crate::api_inventory::registry()?;
        Ok(registry
            .callable()
            .iter()
            .map(|entry| format!("{:<22}: {}", entry.name, entry.description))
            .collect::<Vec<_>>()
            .join("\n"))
    });
    #[cfg(target_os = "linux")]
    engine.register_fn("get_if_list", || -> Result<Array> {
        Ok(rscapy_io::interface::system_names()?
            .into_iter()
            .map(Dynamic::from)
            .collect())
    });
    engine.register_fn("layers", layers);
    engine.register_fn("summary", |p: &mut NativePacket| -> Result<String> {
        Ok(p.scapy_summary()?)
    });
    engine.register_fn("show", |p: &mut NativePacket| -> Result<String> {
        Ok(p.scapy_show()?)
    });
}
