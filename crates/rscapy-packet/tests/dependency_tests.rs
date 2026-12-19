use rscapy_packet::standard::{
    dependency::{DependencyGraph, DependencyRule, FieldState, ResolutionPolicy, ValueOrigin},
    dependency_wire::{self, WireField},
};

fn constant(_state: &FieldState, _payload: &[u8]) -> Result<u128, String> {
    Ok(10)
}

fn derived(state: &FieldState, _payload: &[u8]) -> Result<u128, String> {
    Ok(state.value("a")? + 1)
}

fn payload_length(_state: &FieldState, payload: &[u8]) -> Result<u128, String> {
    Ok(payload.len() as u128)
}

fn reject(_state: &FieldState, _payload: &[u8]) -> Result<u128, String> {
    Err("Deliberate test failure".into())
}

fn graph() -> DependencyGraph {
    let mut graph = DependencyGraph::default();

    graph
        .register(DependencyRule::new("b", vec!["a".into()], 16, derived))
        .unwrap();

    graph
        .register(DependencyRule::new("a", Vec::new(), 16, constant))
        .unwrap();

    graph
}

#[test]
fn dependency_execution_order() {
    let graph = graph();

    let mut state = FieldState::default();

    let report = graph
        .resolve(&mut state, &[], ResolutionPolicy::Automatic)
        .unwrap();

    assert_eq!(report.computed, vec!["a", "b"],);

    assert_eq!(state.value("a").unwrap(), 10);
    assert_eq!(state.value("b").unwrap(), 11);
}

#[test]
fn explicit_value_preserved() {
    let graph = graph();

    let mut state = FieldState::default();

    state.set_explicit("a", 30);

    let report = graph
        .resolve(&mut state, &[], ResolutionPolicy::PreserveExplicit)
        .unwrap();

    assert_eq!(state.value("a").unwrap(), 30);
    assert_eq!(state.value("b").unwrap(), 31);
    assert_eq!(report.preserved, vec!["a"]);

    assert_eq!(state.get("a").unwrap().origin, ValueOrigin::Explicit,);
}

#[test]
fn automatic_overrides_explicit() {
    let graph = graph();

    let mut state = FieldState::default();

    state.set_explicit("a", 30);

    graph
        .resolve(&mut state, &[], ResolutionPolicy::Automatic)
        .unwrap();

    assert_eq!(state.value("a").unwrap(), 10);
    assert_eq!(state.value("b").unwrap(), 11);
}

#[test]
fn automatic_origin_recorded() {
    let graph = graph();

    let mut state = FieldState::default();

    graph
        .resolve(&mut state, &[], ResolutionPolicy::Automatic)
        .unwrap();

    assert_eq!(state.get("a").unwrap().origin, ValueOrigin::Automatic,);
}

#[test]
fn duplicate_target_rejected() {
    let mut graph = graph();

    assert!(
        graph
            .register(DependencyRule::new("a", Vec::new(), 16, constant,))
            .is_err()
    );
}

#[test]
fn self_dependency_rejected() {
    let mut graph = DependencyGraph::default();

    assert!(
        graph
            .register(DependencyRule::new("a", vec!["a".into()], 16, constant,))
            .is_err()
    );
}

#[test]
fn circular_dependency_rejected() {
    let mut graph = DependencyGraph::default();

    for (target, dependency) in [("a", "b"), ("b", "a")] {
        graph
            .register(DependencyRule::new(
                target,
                vec![dependency.into()],
                16,
                constant,
            ))
            .unwrap();
    }

    assert!(graph.order(&FieldState::default()).is_err());
}

#[test]
fn missing_dependency_rejected() {
    let mut graph = DependencyGraph::default();

    graph
        .register(DependencyRule::new("b", vec!["a".into()], 16, derived))
        .unwrap();

    assert!(graph.order(&FieldState::default()).is_err());
}

#[test]
fn external_dependency_accepted() {
    let mut graph = DependencyGraph::default();

    graph
        .register(DependencyRule::new("b", vec!["a".into()], 16, derived))
        .unwrap();

    let mut state = FieldState::default();

    state.set_explicit("a", 100);

    graph
        .resolve(&mut state, &[], ResolutionPolicy::Automatic)
        .unwrap();

    assert_eq!(state.value("b").unwrap(), 101);
}

#[test]
fn invalid_rule_width_rejected() {
    let mut graph = DependencyGraph::default();

    assert!(
        graph
            .register(DependencyRule::new("a", Vec::new(), 0, constant,))
            .is_err()
    );
}

#[test]
fn duplicate_dependency_rejected() {
    let mut graph = DependencyGraph::default();

    assert!(
        graph
            .register(DependencyRule::new(
                "b",
                vec!["a".into(), "a".into()],
                16,
                derived,
            ))
            .is_err()
    );
}

#[test]
fn computed_overflow_rejected() {
    let mut graph = DependencyGraph::default();

    graph
        .register(DependencyRule::new("a", Vec::new(), 3, constant))
        .unwrap();

    let mut state = FieldState::default();

    assert!(
        graph
            .resolve(&mut state, &[], ResolutionPolicy::Automatic,)
            .is_err()
    );

    assert!(state.is_empty());
}

#[test]
fn explicit_overflow_rejected() {
    let graph = graph();

    let mut state = FieldState::default();

    state.set_explicit("a", 65536);

    assert!(
        graph
            .resolve(&mut state, &[], ResolutionPolicy::PreserveExplicit,)
            .is_err()
    );
}

#[test]
fn resolution_failure_is_atomic() {
    let mut graph = graph();

    graph
        .register(DependencyRule::new("z", vec!["b".into()], 16, reject))
        .unwrap();

    let mut state = FieldState::default();

    state.set_explicit("unrelated", 99);

    let original = state.clone();

    assert!(
        graph
            .resolve(&mut state, &[], ResolutionPolicy::Automatic,)
            .is_err()
    );

    assert_eq!(state, original);
}

#[test]
fn payload_dependent_resolution() {
    let mut graph = DependencyGraph::default();

    graph
        .register(DependencyRule::new(
            "length",
            Vec::new(),
            16,
            payload_length,
        ))
        .unwrap();

    let mut state = FieldState::default();

    graph
        .resolve(&mut state, &[1, 2, 3, 4], ResolutionPolicy::Automatic)
        .unwrap();

    assert_eq!(state.value("length").unwrap(), 4,);
}

#[test]
fn wire_big_endian_field() {
    let mut state = FieldState::default();

    state.set_explicit("value", 0x1234);

    let bytes = dependency_wire::apply(
        &[0xff, 0, 0, 0xff],
        &state,
        &[WireField {
            name: "value".into(),
            bit_offset: 8,
            bit_width: 16,
        }],
    )
    .unwrap();

    assert_eq!(bytes, vec![0xff, 0x12, 0x34, 0xff],);
}

#[test]
fn wire_unaligned_field() {
    let mut state = FieldState::default();

    state.set_explicit("value", 5);

    let bytes = dependency_wire::apply(
        &[0],
        &state,
        &[WireField {
            name: "value".into(),
            bit_offset: 2,
            bit_width: 3,
        }],
    )
    .unwrap();

    assert_eq!(bytes, vec![0x28]);
}

#[test]
fn wire_preserves_other_bits() {
    let mut state = FieldState::default();

    state.set_explicit("value", 0);

    let bytes = dependency_wire::apply(
        &[0xff],
        &state,
        &[WireField {
            name: "value".into(),
            bit_offset: 2,
            bit_width: 3,
        }],
    )
    .unwrap();

    assert_eq!(bytes, vec![0xc7]);
}

#[test]
fn wire_out_of_bounds_rejected() {
    let mut state = FieldState::default();

    state.set_explicit("value", 1);

    assert!(
        dependency_wire::apply(
            &[0],
            &state,
            &[WireField {
                name: "value".into(),
                bit_offset: 7,
                bit_width: 2,
            }],
        )
        .is_err()
    );
}

#[test]
fn wire_overlap_rejected() {
    let mut state = FieldState::default();

    state.set_explicit("a", 1);
    state.set_explicit("b", 1);

    assert!(
        dependency_wire::apply(
            &[0, 0],
            &state,
            &[
                WireField {
                    name: "a".into(),
                    bit_offset: 0,
                    bit_width: 8,
                },
                WireField {
                    name: "b".into(),
                    bit_offset: 4,
                    bit_width: 8,
                },
            ],
        )
        .is_err()
    );
}
