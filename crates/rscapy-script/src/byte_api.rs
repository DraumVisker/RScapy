use rhai::{Blob, Engine, EvalAltResult, INT};

use rscapy_packet::byte_engine::{ByteEdit, packet_slice};

use crate::native_packet::NativePacket;

type ScriptResult<T> = Result<T, Box<EvalAltResult>>;

fn error(message: impl Into<String>) -> Box<EvalAltResult> {
    let message: String = message.into();

    message.into()
}

fn offset(value: INT) -> ScriptResult<usize> {
    usize::try_from(value).map_err(|_| error("Invalid byte offset"))
}

fn edited_packet(packet: &NativePacket, edit: ByteEdit) -> ScriptResult<NativePacket> {
    let bytes = edit
        .apply(packet.bytes())
        .map_err(|failure| error(failure.to_string()))?;

    NativePacket::from_bytes(packet.protocol(), bytes).map_err(error)
}

pub fn register(engine: &mut Engine) {
    engine.register_fn(
        "insert_bytes",
        |packet: &mut NativePacket, position: INT, bytes: Blob| -> ScriptResult<NativePacket> {
            edited_packet(packet, ByteEdit::insert(offset(position)?, bytes))
        },
    );

    engine.register_fn(
        "remove_bytes",
        |packet: &mut NativePacket, position: INT, length: INT| -> ScriptResult<NativePacket> {
            edited_packet(packet, ByteEdit::remove(offset(position)?, offset(length)?))
        },
    );

    engine.register_fn(
        "replace_bytes",
        |packet: &mut NativePacket,
         position: INT,
         length: INT,
         bytes: Blob|
         -> ScriptResult<NativePacket> {
            edited_packet(
                packet,
                ByteEdit::replace(offset(position)?, offset(length)?, bytes),
            )
        },
    );

    engine.register_fn(
        "slice_bytes",
        |packet: &mut NativePacket, position: INT, length: INT| -> ScriptResult<Blob> {
            packet_slice(packet.bytes(), offset(position)?, offset(length)?)
                .map(|bytes| bytes.to_vec())
                .map_err(|failure| error(failure.to_string()))
        },
    );
}
