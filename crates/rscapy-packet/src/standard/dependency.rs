use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RULES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionPolicy {
    Automatic,
    PreserveExplicit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueOrigin {
    Automatic,
    Explicit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedValue {
    pub value: u128,
    pub origin: ValueOrigin,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FieldState {
    values: BTreeMap<String, ResolvedValue>,
}

impl FieldState {
    pub fn set_explicit(&mut self, name: impl Into<String>, value: u128) {
        self.values.insert(
            name.into(),
            ResolvedValue {
                value,
                origin: ValueOrigin::Explicit,
            },
        );
    }

    pub fn set_automatic(&mut self, name: impl Into<String>, value: u128) {
        self.values.insert(
            name.into(),
            ResolvedValue {
                value,
                origin: ValueOrigin::Automatic,
            },
        );
    }

    pub fn get(&self, name: &str) -> Option<ResolvedValue> {
        self.values.get(name).copied()
    }

    pub fn value(&self, name: &str) -> Result<u128, String> {
        self.get(name)
            .map(|field| field.value)
            .ok_or_else(|| format!("Missing field: {name}"))
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

pub type ComputeField = fn(&FieldState, &[u8]) -> Result<u128, String>;

#[derive(Debug, Clone)]
pub struct DependencyRule {
    pub target: String,
    pub dependencies: Vec<String>,
    pub bit_width: u8,
    pub compute: ComputeField,
}

impl DependencyRule {
    pub fn new(
        target: impl Into<String>,
        dependencies: Vec<String>,
        bit_width: u8,
        compute: ComputeField,
    ) -> Self {
        Self {
            target: target.into(),
            dependencies,
            bit_width,
            compute,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionReport {
    pub computed: Vec<String>,
    pub preserved: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct DependencyGraph {
    rules: BTreeMap<String, DependencyRule>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, 46 | 95 | 45))
}

fn fits(value: u128, width: u8) -> bool {
    width == 128 || value < (1u128 << width)
}

impl DependencyGraph {
    pub(crate) fn validate_for(
        &self,
        metadata: &rscapy_core::metadata::ProtocolMetadata,
    ) -> Result<(), String> {
        use rscapy_fields::value::FieldValue;
        use rscapy_registry::schema::validate_edit;
        let mut available = FieldState::default();
        for rule in self.rules.values() {
            let maximum = u128::MAX >> (128 - rule.bit_width);
            validate_edit(metadata, &rule.target, &FieldValue::Unsigned(maximum))?;
            for input in &rule.dependencies {
                validate_edit(metadata, input, &FieldValue::Unsigned(0))?;
                available.set_explicit(input, 0);
            }
        }
        self.order(&available).map(|_| ())
    }

    pub(crate) fn resolve_fields(
        &self,
        fields: &rscapy_fields::value::Fields,
        payload: &[u8],
    ) -> Result<rscapy_fields::value::Fields, String> {
        use rscapy_fields::value::FieldValue;
        let mut state = FieldState::default();
        for (name, value) in fields {
            match value {
                FieldValue::Unsigned(value) => state.set_explicit(name, *value),
                FieldValue::Auto => (),
                _ if self.rules.contains_key(name) => {
                    return Err(format!("Expected unsigned dependency target: {name}"));
                }
                _ => (),
            }
        }
        let report = self.resolve(&mut state, payload, ResolutionPolicy::PreserveExplicit)?;
        let mut resolved = fields.clone();
        for name in report.computed {
            let value = state.value(&name)?;
            resolved.insert(name, FieldValue::Unsigned(value));
        }
        Ok(resolved)
    }

    pub fn register(&mut self, rule: DependencyRule) -> Result<(), String> {
        if self.rules.len() >= MAX_RULES {
            return Err("Dependency rule limit exceeded".into());
        }

        if !valid_name(&rule.target) {
            return Err("Invalid dependency target".into());
        }

        if !(1..=128).contains(&rule.bit_width) {
            return Err("Invalid dependency field width".into());
        }

        if rule.dependencies.len() > MAX_RULES {
            return Err("Dependency input limit exceeded".into());
        }

        let mut unique = BTreeSet::new();

        for dependency in &rule.dependencies {
            if !valid_name(dependency) {
                return Err("Invalid dependency name".into());
            }

            if dependency == &rule.target {
                return Err("Self dependency rejected".into());
            }

            if !unique.insert(dependency) {
                return Err("Duplicate dependency rejected".into());
            }
        }

        if self.rules.contains_key(&rule.target) {
            return Err("Dependency target already registered".into());
        }

        self.rules.insert(rule.target.clone(), rule);

        Ok(())
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn order(&self, state: &FieldState) -> Result<Vec<String>, String> {
        let mut pending: BTreeSet<String> = self.rules.keys().cloned().collect();

        let mut completed = BTreeSet::new();
        let mut order = Vec::new();

        for rule in self.rules.values() {
            for dependency in &rule.dependencies {
                if !self.rules.contains_key(dependency) && state.get(dependency).is_none() {
                    return Err(format!("Unknown dependency: {dependency}"));
                }
            }
        }

        while !pending.is_empty() {
            let ready: Vec<String> = pending
                .iter()
                .filter(|name| {
                    self.rules[*name].dependencies.iter().all(|dependency| {
                        !self.rules.contains_key(dependency) || completed.contains(dependency)
                    })
                })
                .cloned()
                .collect();

            if ready.is_empty() {
                return Err("Cyclic dependency graph".into());
            }

            for name in ready {
                pending.remove(&name);
                completed.insert(name.clone());
                order.push(name);
            }
        }

        Ok(order)
    }

    pub fn resolve(
        &self,
        state: &mut FieldState,
        payload: &[u8],
        policy: ResolutionPolicy,
    ) -> Result<ResolutionReport, String> {
        if state.len() > 4096 || payload.len() > 16 * 1024 * 1024 {
            return Err("Dependency resource limit exceeded".into());
        }

        let order = self.order(state)?;

        let mut candidate = state.clone();

        let mut report = ResolutionReport {
            computed: Vec::new(),
            preserved: Vec::new(),
        };

        for name in order {
            let rule = &self.rules[&name];

            if policy == ResolutionPolicy::PreserveExplicit
                && candidate
                    .get(&name)
                    .is_some_and(|value| value.origin == ValueOrigin::Explicit)
            {
                let value = candidate.value(&name)?;

                if !fits(value, rule.bit_width) {
                    return Err(format!("Explicit value overflow: {name}"));
                }

                report.preserved.push(name);

                continue;
            }

            let value = (rule.compute)(&candidate, payload)?;

            if !fits(value, rule.bit_width) {
                return Err(format!("Computed value overflow: {name}"));
            }

            candidate.set_automatic(name.clone(), value);

            report.computed.push(name);
        }

        if candidate.len() > 4096 {
            return Err("Resolved field count exceeded".into());
        }

        *state = candidate;

        Ok(report)
    }
}
