use xform_core::model::{
    Format, Node, NodeId, PartialConfig, Presence, ProxyProtocol, Section, SourceInfo, TargetRef,
};
use xform_core::{MergePolicy, MergeStrategy, merge};

fn source(id: &str) -> SourceInfo {
    SourceInfo {
        id: id.to_owned(),
        format: Format::Uri,
        label: None,
        version: None,
    }
}

fn node(id: &str, name: &str, password: &str) -> Node {
    Node {
        id: NodeId(id.to_owned()),
        name: name.to_owned(),
        server: "edge.example".to_owned(),
        port: 443,
        protocol: ProxyProtocol::Trojan {
            password: password.to_owned(),
        },
        transport: Default::default(),
        security: Default::default(),
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: Default::default(),
        provenance: Vec::new(),
    }
}

#[test]
fn section_states_keep_absent_null_and_empty_distinct() {
    let absent: Section<Vec<Node>> = Section::Absent;
    let null: Section<Vec<Node>> = Section::ExplicitNull;
    let empty = Section::Present(Vec::new());
    assert_ne!(absent, null);
    assert_ne!(null, empty);
    assert_ne!(absent, empty);
}

#[test]
fn absent_layers_do_not_clear_prior_nodes_but_explicit_clear_does() {
    let mut first = PartialConfig::empty(source("first"));
    first.nodes = Section::Present(vec![node("node-1", "Edge", "a")]);
    let second = PartialConfig::empty(source("second"));
    let retained = merge(
        &[first.clone().into(), second.into()],
        &MergePolicy::default(),
    )
    .expect("merge");
    assert_eq!(retained.config.nodes.len(), 1);

    let mut clear = PartialConfig::empty(source("clear"));
    clear.nodes = Section::ExplicitNull;
    let policy = MergePolicy {
        nodes: MergeStrategy::ExplicitClear,
        ..MergePolicy::default()
    };
    let cleared = merge(&[first.into(), clear.into()], &policy).expect("explicit clear");
    assert!(cleared.config.nodes.is_empty());
}

#[test]
fn conflicting_credentials_are_not_silently_merged() {
    let mut first = PartialConfig::empty(source("first"));
    first.nodes = Section::Present(vec![node("shared-id", "Edge", "one")]);
    let mut second = PartialConfig::empty(source("second"));
    second.nodes = Section::Present(vec![node("shared-id", "Edge", "two")]);
    assert!(merge(&[first.into(), second.into()], &MergePolicy::default()).is_err());
}

#[test]
fn exact_duplicate_nodes_keep_both_sources() {
    let mut first = PartialConfig::empty(source("first"));
    let mut original = node("shared-id", "Edge", "same");
    original.provenance.push(xform_core::model::Provenance {
        source_id: "first".to_owned(),
        format: Format::Uri,
        source_path: None,
    });
    first.nodes = Section::Present(vec![original]);
    let mut second = PartialConfig::empty(source("second"));
    let mut duplicate = node("shared-id", "Edge", "same");
    duplicate.provenance.push(xform_core::model::Provenance {
        source_id: "second".to_owned(),
        format: Format::Uri,
        source_path: None,
    });
    second.nodes = Section::Present(vec![duplicate]);
    let result = merge(&[first.into(), second.into()], &MergePolicy::default()).expect("merge");
    assert_eq!(result.config.nodes.len(), 1);
    assert_eq!(result.config.nodes[0].provenance.len(), 2);
}

#[test]
fn protocol_fields_are_strongly_typed() {
    let config = ProxyProtocol::Vless {
        uuid: "id".to_owned(),
        encryption: Presence::Value("none".to_owned()),
        flow: None,
    };
    assert!(matches!(config, ProxyProtocol::Vless { .. }));
    let reference = TargetRef::Unresolved("Proxy".to_owned());
    assert_eq!(reference, TargetRef::Unresolved("Proxy".to_owned()));
}
