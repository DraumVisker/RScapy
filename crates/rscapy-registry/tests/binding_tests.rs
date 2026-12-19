use rscapy_core::types::ProtocolId;
use rscapy_registry::binding::{BindingKey, LayerBindings};

#[test]
fn binding_resolution() {
    let mut bindings = LayerBindings::default();

    let key = BindingKey {
        parent: ProtocolId::new("example-parent").unwrap(),
        field: "type".into(),
        value: 42,
    };

    let child = ProtocolId::new("example-child").unwrap();

    bindings.bind(key.clone(), child.clone());

    assert_eq!(bindings.resolve(&key), Some(&child));
}
