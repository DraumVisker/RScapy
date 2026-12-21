use rhai::{Blob, Engine, INT};

use rscapy_packet::standard::{
    construction, lifecycle, manipulation,
    normalize::{self, UdpChecksum},
    unified, workbench,
};

fn index(value: INT) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| "Invalid nonnegative index".into())
}

fn edit(original: Blob, offset: INT, length: INT, replacement: Blob) -> Result<Blob, String> {
    manipulation::replace_bytes(
        &original,
        index(offset)?,
        index(length)?,
        &replacement,
        65535,
    )
}

fn set_field(original: Blob, layer: INT, field: &str, value: INT) -> Result<Blob, String> {
    manipulation::edit_unsigned_ip(
        &original,
        index(layer)?,
        field,
        u128::try_from(value).map_err(|_| "Expected nonnegative field value")?,
    )
}

pub fn register(engine: &mut Engine) {
    crate::native_packet::register(engine);
    crate::common_api::register(engine);
    crate::composition_api::register(engine);
    crate::packet_list::register(engine);
    crate::visualization::register(engine);
    crate::network_api::register(engine);
    crate::response_api::register(engine);
    crate::capture_api::register(engine);
    crate::byte_api::register(engine);
    crate::field_api::register(engine);
    crate::generic_api::register(engine);

    engine.register_fn("packet_clone", |packet: Blob| -> Blob { packet.clone() });

    engine.register_fn("packet_compare", |before: Blob, after: Blob| -> String {
        lifecycle::render_difference(&lifecycle::compare(&before, &after, 256))
    });

    engine.register_fn(
        "packet_edit_hex",
        |original: Blob, offset: INT, length: INT, replacement: Blob| -> String {
            match edit(original, offset, length, replacement) {
                Ok(bytes) => construction::hex(&bytes),

                Err(error) => format!("ERROR: {error}"),
            }
        },
    );

    engine.register_fn(
        "packet_set_hex",
        |original: Blob, layer: INT, field: &str, value: INT| -> String {
            match set_field(original, layer, field, value) {
                Ok(bytes) => construction::hex(&bytes),

                Err(error) => format!("ERROR: {error}"),
            }
        },
    );

    engine.register_fn("packet_normalize_hex", |original: Blob| -> String {
        match normalize::normalize(&original, UdpChecksum::Calculate) {
            Ok(bytes) => construction::hex(&bytes),

            Err(error) => format!("ERROR: {error}"),
        }
    });

    engine.register_fn(
        "packet_inspect_unified",
        |protocol: &str, hex: &str| -> String {
            let result =
                workbench::parse_hex(hex).and_then(|bytes| unified::inspect(protocol, &bytes));

            match result {
                Ok((_, report)) => {
                    format!("{report:#?}")
                }

                Err(error) => {
                    format!("ERROR: {error}")
                }
            }
        },
    );
}
