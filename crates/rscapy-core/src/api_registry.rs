use std::collections::BTreeMap;

pub const MAX_APIS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiStatus {
    Implemented,
    Partial,
    Planned,
}

impl ApiStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Implemented => "implemented",
            Self::Partial => "partial",
            Self::Planned => "planned",
        }
    }

    pub fn callable(self) -> bool {
        matches!(self, Self::Implemented | Self::Partial)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiCategory {
    Discovery,
    Construction,
    Manipulation,
    Inspection,
    Serialization,
    NetworkIo,
    RequestResponse,
    Capture,
    PacketList,
    Protocol,
    Session,
    Utility,
}

impl ApiCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Construction => "construction",
            Self::Manipulation => "manipulation",
            Self::Inspection => "inspection",
            Self::Serialization => "serialization",
            Self::NetworkIo => "network-io",
            Self::RequestResponse => "request-response",
            Self::Capture => "capture",
            Self::PacketList => "packet-list",
            Self::Protocol => "protocol",
            Self::Session => "session",
            Self::Utility => "utility",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiEffect {
    Offline,
    ReadsLocalState,
    ReadsFiles,
    WritesFiles,
    NetworkCapture,
    NetworkTransmit,
    ExternalProcess,
}

impl ApiEffect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::ReadsLocalState => "reads-local-state",
            Self::ReadsFiles => "reads-files",
            Self::WritesFiles => "writes-files",
            Self::NetworkCapture => "network-capture",
            Self::NetworkTransmit => "network-transmit",
            Self::ExternalProcess => "external-process",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiMetadata {
    pub name: String,
    pub category: ApiCategory,
    pub status: ApiStatus,
    pub effect: ApiEffect,
    pub signature: String,
    pub returns: String,
    pub description: String,
}

impl ApiMetadata {
    pub fn render(&self) -> String {
        [
            format!("API: {}", self.name),
            format!("Category: {}", self.category.as_str()),
            format!("Status: {}", self.status.as_str()),
            format!("Effect: {}", self.effect.as_str()),
            format!("Signature: {}", self.signature),
            format!("Returns: {}", self.returns),
            format!("Description: {}", self.description),
        ]
        .join(&char::from(10).to_string())
    }
}

#[derive(Debug, Default, Clone)]
pub struct ApiRegistry {
    entries: BTreeMap<String, ApiMetadata>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ApiCounts {
    pub implemented: usize,
    pub partial: usize,
    pub planned: usize,
}

impl ApiCounts {
    pub fn total(self) -> usize {
        self.implemented + self.partial + self.planned
    }
}

impl ApiRegistry {
    pub fn register(&mut self, metadata: ApiMetadata) -> Result<(), String> {
        if self.entries.len() >= MAX_APIS {
            return Err("API registry limit exceeded".into());
        }

        if metadata.name.is_empty()
            || metadata.name.len() > 128
            || !metadata
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, 95 | 46))
        {
            return Err("Invalid API identifier".into());
        }

        if metadata.signature.is_empty()
            || metadata.signature.len() > 2048
            || metadata.returns.is_empty()
            || metadata.returns.len() > 256
            || metadata.description.is_empty()
            || metadata.description.len() > 4096
        {
            return Err("Invalid API metadata".into());
        }

        if self.entries.contains_key(&metadata.name) {
            return Err(format!("Duplicate API: {}", metadata.name));
        }

        self.entries.insert(metadata.name.clone(), metadata);

        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&ApiMetadata> {
        self.entries.get(name)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn list(&self) -> Vec<&ApiMetadata> {
        self.entries.values().collect()
    }

    pub fn callable(&self) -> Vec<&ApiMetadata> {
        self.entries
            .values()
            .filter(|entry| entry.status.callable())
            .collect()
    }

    pub fn complete(&self, prefix: &str) -> Vec<String> {
        self.entries
            .values()
            .filter(|entry| entry.status.callable() && entry.name.starts_with(prefix))
            .map(|entry| entry.name.clone())
            .collect()
    }

    pub fn counts(&self) -> ApiCounts {
        let mut counts = ApiCounts::default();

        for entry in self.entries.values() {
            match entry.status {
                ApiStatus::Implemented => {
                    counts.implemented += 1;
                }

                ApiStatus::Partial => {
                    counts.partial += 1;
                }

                ApiStatus::Planned => {
                    counts.planned += 1;
                }
            }
        }

        counts
    }
}
