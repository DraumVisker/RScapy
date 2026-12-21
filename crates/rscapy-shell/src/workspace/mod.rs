use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Workspace {
    pub variables: BTreeMap<String, Vec<u8>>,
    pub commands: usize,
    pub errors: usize,
}

impl Workspace {
    pub const MAX_VARIABLES: usize = 128;
    pub const MAX_BYTES: usize = 32 * 1024 * 1024;

    pub fn total_bytes(&self) -> usize {
        self.variables
            .values()
            .fold(0usize, |total, value| total.saturating_add(value.len()))
    }

    fn validate_name(name: &str) -> Result<(), String> {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err("Invalid variable name".into());
        }

        Ok(())
    }

    pub fn insert(&mut self, name: String, value: Vec<u8>) -> Result<(), String> {
        Self::validate_name(&name)?;

        if !self.variables.contains_key(&name) && self.variables.len() >= Self::MAX_VARIABLES {
            return Err("Variable limit exceeded".into());
        }

        let old_size = self.variables.get(&name).map_or(0, Vec::len);

        let new_size = self
            .total_bytes()
            .saturating_sub(old_size)
            .saturating_add(value.len());

        if new_size > Self::MAX_BYTES {
            return Err("Workspace memory limit exceeded".into());
        }

        self.variables.insert(name, value);

        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.variables.len() > Self::MAX_VARIABLES {
            return Err("Variable limit exceeded".into());
        }

        for name in self.variables.keys() {
            Self::validate_name(name)?;
        }

        if self.total_bytes() > Self::MAX_BYTES {
            return Err("Workspace memory limit exceeded".into());
        }

        Ok(())
    }
}
