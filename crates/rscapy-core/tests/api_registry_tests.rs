use rscapy_core::api_registry::{ApiCategory, ApiEffect, ApiMetadata, ApiRegistry, ApiStatus};

fn entry(name: &str) -> ApiMetadata {
    ApiMetadata {
        name: name.into(),
        category: ApiCategory::Inspection,
        status: ApiStatus::Implemented,
        effect: ApiEffect::Offline,
        signature: format!("{name}()"),
        returns: "String".into(),
        description: "Test API".into(),
    }
}

#[test]
fn empty_registry() {
    let registry = ApiRegistry::default();

    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
}

#[test]
fn register_api() {
    let mut registry = ApiRegistry::default();

    registry.register(entry("show")).unwrap();

    assert_eq!(registry.len(), 1);
    assert!(registry.get("show").is_some());
}

#[test]
fn duplicate_api_rejected() {
    let mut registry = ApiRegistry::default();

    registry.register(entry("show")).unwrap();

    assert!(registry.register(entry("show")).is_err());
}

#[test]
fn empty_identifier_rejected() {
    let mut registry = ApiRegistry::default();

    assert!(registry.register(entry("")).is_err());
}

#[test]
fn invalid_identifier_rejected() {
    let mut registry = ApiRegistry::default();

    assert!(registry.register(entry("invalid name")).is_err());
}

#[test]
fn metadata_render() {
    let metadata = entry("show");

    let text = metadata.render();

    assert!(text.contains("API: show"));
    assert!(text.contains("Status: implemented"));
    assert!(text.contains("Effect: offline"));
}

#[test]
fn missing_api_lookup() {
    let registry = ApiRegistry::default();

    assert!(registry.get("unknown").is_none());
}

#[test]
fn deterministic_inventory_order() {
    let mut registry = ApiRegistry::default();

    registry.register(entry("z")).unwrap();
    registry.register(entry("a")).unwrap();

    assert_eq!(registry.list()[0].name, "a",);
}

#[test]
fn planned_api_not_callable() {
    let mut registry = ApiRegistry::default();

    let mut planned = entry("send");

    planned.status = ApiStatus::Planned;

    registry.register(planned).unwrap();

    assert!(registry.callable().is_empty());
    assert!(registry.complete("se").is_empty());
}

#[test]
fn partial_api_callable() {
    let mut registry = ApiRegistry::default();

    let mut partial = entry("set");

    partial.status = ApiStatus::Partial;

    registry.register(partial).unwrap();

    assert_eq!(registry.callable().len(), 1);
}

#[test]
fn prefix_completion() {
    let mut registry = ApiRegistry::default();

    registry.register(entry("show")).unwrap();
    registry.register(entry("summary")).unwrap();

    assert_eq!(registry.complete("sh"), vec!["show"],);
}

#[test]
fn count_api_statuses() {
    let mut registry = ApiRegistry::default();

    registry.register(entry("show")).unwrap();

    let mut partial = entry("set");

    partial.status = ApiStatus::Partial;

    registry.register(partial).unwrap();

    let mut planned = entry("send");

    planned.status = ApiStatus::Planned;

    registry.register(planned).unwrap();

    let counts = registry.counts();

    assert_eq!(counts.implemented, 1);
    assert_eq!(counts.partial, 1);
    assert_eq!(counts.planned, 1);
    assert_eq!(counts.total(), 3);
}
