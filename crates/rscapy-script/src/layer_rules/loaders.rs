use super::{Framework, Result, Rules};
use rhai::{Array, Blob, Engine, INT, Map};
use rscapy_core::{
    metadata::{FieldKind, FieldMetadata, ProtocolMetadata},
    types::ProtocolId,
};
use rscapy_fields::value::{FieldValue, Fields};
use rscapy_packet::{
    generic_engine::PacketDraft,
    standard::{extension::ProtocolExtension, fixed::FixedProtocol},
};

fn load(name: &str, declaration: Option<Array>, profile: Option<&str>) -> Result<Rules> {
    if name.is_empty() || name.len() > 128 {
        return Err("Invalid layer name length".into());
    }
    let mut framework = Framework::current()?;
    if declaration.is_some() || profile.is_some() {
        let mut catalog = framework.catalog().clone();
        if let Some(fields) = declaration {
            let codec = fixed(name, fields)?;
            catalog
                .install(ProtocolExtension::new(codec))
                .map_err(|e| e.to_string())?;
        }
        if let Some(text) = profile {
            if text.len() > 8192 || text.lines().count() > 33 {
                return Err("Layer profile exceeds 8192 bytes or 32 records".into());
            }
            catalog.apply_profile(text)?;
        }
        framework = Framework::new(catalog)?;
    }
    let root = framework.catalog().protocol_metadata(name)?.id.to_string();
    Ok(Rules {
        loaded: Some((framework, root)),
        selectors: Vec::new(),
    })
}

fn fixed(name: &str, declaration: Array) -> Result<FixedProtocol> {
    if !(1..=32).contains(&declaration.len()) {
        return Err("Expected 1 to 32 fixed fields".into());
    }
    let mut fields = Vec::with_capacity(declaration.len());
    for item in declaration {
        let pair = item.try_cast::<Array>().ok_or("Expected [field, bits]")?;
        let [key, width] = pair.as_slice() else {
            return Err("Expected [field, bits]".into());
        };
        let key = key
            .read_lock::<rhai::ImmutableString>()
            .ok_or("Expected field name")?;
        if key.is_empty()
            || key.len() > 64
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err("Invalid fixed field name".into());
        }
        let bits = width.as_int().map_err(|_| "Expected integer bit width")?;
        if !(1..=32).contains(&bits) {
            return Err("Expected 1 to 32 bits per unsigned field".into());
        }
        fields.push(FieldMetadata {
            name: key.to_string(),
            description: String::new(),
            kind: FieldKind::Unsigned,
            bit_width: Some(bits as usize),
            required: true,
        });
    }
    Ok(FixedProtocol::new(ProtocolMetadata {
        id: ProtocolId::new(name).map_err(|e| e.to_string())?,
        name: name.into(),
        description: "Script-local fixed header".into(),
        fields,
        references: Vec::new(),
    })
    .map_err(|e| e.to_string())?)
}

fn root(rules: &Rules) -> Result<&str> {
    rules
        .loaded
        .as_ref()
        .map(|(_, name)| name.as_str())
        .ok_or_else(|| "Expected a loaded layer".into())
}

pub(super) fn register(engine: &mut Engine) {
    engine.register_fn("load_layer", |name: &str| load(name, None, None));
    engine.register_fn("load_layer", |name: &str, profile: &str| {
        load(name, None, Some(profile))
    });
    engine.register_fn("load_contrib", |name: &str, fields: Array| {
        load(name, Some(fields), None)
    });
    engine.register_fn(
        "load_contrib",
        |name: &str, fields: Array, profile: &str| load(name, Some(fields), Some(profile)),
    );
    engine.register_fn(
        "packet_draft",
        |bytes: Blob, rules: Rules| -> Result<PacketDraft> {
            Ok(PacketDraft::from_wire(
                &rules.catalog()?,
                root(&rules)?,
                &bytes,
            )?)
        },
    );
    engine.register_fn(
        "packet_draft",
        |values: Map, rules: Rules| -> Result<PacketDraft> {
            if values.len() > 128 {
                return Err("Draft field count exceeded".into());
            }
            let mut fields = Fields::new();
            for (key, value) in values {
                let number: INT = value
                    .as_int()
                    .map_err(|_| "Expected unsigned field value")?;
                fields.insert(
                    key.to_string(),
                    FieldValue::Unsigned(
                        u128::try_from(number).map_err(|_| "Negative field value")?,
                    ),
                );
            }
            let mut draft = PacketDraft::new();
            draft.push_layer(&rules.catalog()?, root(&rules)?, fields)?;
            Ok(draft)
        },
    );
}
