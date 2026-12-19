use rscapy_core::metadata::ProtocolMetadata;

use crate::discovery::ProtocolRegistry;

pub fn search(registry: &ProtocolRegistry, query: &str) -> Vec<ProtocolMetadata> {
    let query = query.to_ascii_lowercase();

    registry
        .list()
        .into_iter()
        .filter(|metadata| {
            metadata.id.as_str().contains(&query)
                || metadata.name.to_ascii_lowercase().contains(&query)
                || metadata.description.to_ascii_lowercase().contains(&query)
        })
        .collect()
}

pub fn complete(registry: &ProtocolRegistry, prefix: &str) -> Vec<String> {
    let prefix = prefix.to_ascii_lowercase();

    registry
        .list()
        .into_iter()
        .filter(|metadata| metadata.id.as_str().starts_with(&prefix))
        .map(|metadata| metadata.id.to_string())
        .collect()
}
