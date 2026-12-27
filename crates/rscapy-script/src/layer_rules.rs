//! Explicit per-script selectors; never mutate the shared application catalog.
use crate::native_packet::NativePacket;
use rhai::{Array, Dynamic, Engine, EvalAltResult, INT};
use rscapy_packet::standard::{catalog::Catalog, framework::Framework};
mod loaders;

type Result<T> = std::result::Result<T, Box<EvalAltResult>>;

#[derive(Clone, PartialEq)]
struct Rule {
    parent: String,
    child: String,
    field: String,
    value: u128,
}

impl Rule {
    fn new(catalog: &Catalog, parent: &str, child: &str, field: &str, value: INT) -> Result<Self> {
        if [parent, child, field]
            .iter()
            .any(|s| s.is_empty() || s.len() > 128)
        {
            return Err("Expected bounded layer and field names".into());
        }

        let resolve = |name| catalog.resolve_id(name).map_err(|e| e.to_string());
        Ok(Self {
            parent: resolve(parent)?.to_string(),
            child: resolve(child)?.to_string(),
            field: field.to_owned(),
            value: u128::try_from(value).map_err(|_| "Negative selector")?,
        })
    }

    fn apply(&self, catalog: &mut Catalog) -> Result<()> {
        Ok(catalog.bind_layer(&self.parent, &self.field, self.value, &self.child)?)
    }
}

#[derive(Clone, Default)]
struct Rules {
    selectors: Vec<Rule>,
    loaded: Option<(Framework, String)>,
}

impl Rules {
    fn catalog(&self) -> Result<Catalog> {
        let mut catalog = match &self.loaded {
            Some((framework, _)) => framework.catalog().clone(),
            None => (*Catalog::current()?).clone(),
        };
        for rule in &self.selectors {
            rule.apply(&mut catalog)?;
        }
        Ok(catalog)
    }

    fn add(&mut self, parent: &str, child: &str, field: &str, value: INT) -> Result<()> {
        if self.selectors.len() >= 32 {
            return Err("Layer selector limit exceeded".into());
        }
        let mut catalog = self.catalog()?;
        let rule = Rule::new(&catalog, parent, child, field, value)?;
        rule.apply(&mut catalog)?;
        self.selectors.push(rule);
        Ok(())
    }

    fn remove(&mut self, parent: &str, child: &str, field: &str, value: INT) -> Result<()> {
        let rule = Rule::new(&self.catalog()?, parent, child, field, value)?;
        let index = self
            .selectors
            .iter()
            .position(|entry| entry == &rule)
            .ok_or("No matching local layer selector")?;
        self.selectors.remove(index);
        Ok(())
    }
}

pub(crate) fn register(engine: &mut Engine) {
    use rscapy_packet::generic_engine::PacketDraft;
    engine.register_fn(
        "packet_draft",
        |p: &mut NativePacket, rules: Rules| -> Result<PacketDraft> {
            Ok(PacketDraft::from_wire(
                &rules.catalog()?,
                p.protocol(),
                p.bytes(),
            )?)
        },
    );
    engine.register_fn(
        "build_wire",
        |draft: &mut PacketDraft, mode: &str, rules: Rules| -> Result<rhai::Blob> {
            Ok(draft
                .build(&rules.catalog()?, crate::generic_api::policy(mode)?)?
                .bytes)
        },
    );
    engine.register_fn(
        "apply_draft",
        |p: &mut NativePacket, draft: PacketDraft, rules: Rules| -> Result<()> {
            let built = draft.build(
                &rules.catalog()?,
                rscapy_packet::wire::WirePolicy::default(),
            )?;
            if built.protocol != p.protocol() {
                return Err("Draft root protocol differs from packet".into());
            }
            Ok(p.apply_structured_bytes(built.bytes)?)
        },
    );
    engine.register_type_with_name::<Rules>("LayerRules");
    loaders::register(engine);
    engine.register_fn(
        "bind_layers",
        |parent: &str, child: &str, field: &str, value: INT| -> Result<Rules> {
            let mut rules = Rules::default();
            rules.add(parent, child, field, value)?;
            Ok(rules)
        },
    );
    engine.register_fn("bind_layers", Rules::add);
    engine.register_fn("split_layers", Rules::remove);
    engine.register_fn(
        "layers",
        |p: &mut NativePacket, rules: Rules| -> Result<Array> {
            let decoded = rules.catalog()?.decode(p.protocol(), p.bytes())?;
            Ok(decoded
                .layers
                .iter()
                .map(|l| Dynamic::from(l.protocol.to_string()))
                .collect())
        },
    );
    engine.register_fn(
        "haslayer",
        |p: &mut NativePacket, name: &str, rules: Rules| -> Result<bool> {
            Ok(rules
                .catalog()?
                .decode(p.protocol(), p.bytes())?
                .haslayer(name))
        },
    );
}
