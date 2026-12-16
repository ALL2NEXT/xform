use std::collections::BTreeMap;
use xform_core::{
    ConversionMode, ConversionScope, ConvertOptions, Format, FragmentInput, Node, NodeId,
    ParseOptions, PolicyGroup, PolicyGroupKind, ProxyProtocol, TargetRef, TargetSpec,
    UnifiedConfig, convert_batch, generate, parse_fragment,
};

fn inputs(group_member: &str) -> Vec<FragmentInput> {
    vec![
        FragmentInput {
            input: "trojan://secret-a@a.example:443#A\ntrojan://secret-b@b.example:443#B"
                .to_owned(),
            options: ParseOptions {
                format_hint: Some(Format::Uri),
                source_id: Some("nodes".to_owned()),
                ..ParseOptions::default()
            },
        },
        FragmentInput {
            input: format!(
                "proxy-groups:\n  - name: Pool\n    type: select\n    proxies:\n      - A\n      - {group_member}\n"
            ),
            options: ParseOptions {
                format_hint: Some(Format::Mihomo),
                source_id: Some("groups".to_owned()),
                ..ParseOptions::default()
            },
        },
    ]
}

fn target() -> TargetSpec {
    TargetSpec {
        format: Format::Mihomo,
        scope: ConversionScope::Outbounds,
        version: None,
        client: None,
        build_features: Vec::new(),
    }
}

#[test]
fn merges_fragments_and_binds_group_members_to_node_ids() {
    let result = convert_batch(
        &inputs("B"),
        &target(),
        &ConvertOptions {
            mode: ConversionMode::Strict,
            ..ConvertOptions::default()
        },
    )
    .expect("conversion");
    let output = result.output.expect("strict output").text;
    assert!(output.contains("name: Pool"));
    assert!(output.contains("- A"));
    assert!(output.contains("- B"));
    assert_eq!(result.config.policy_groups[0].members.len(), 2);
    assert!(
        result.config.policy_groups[0]
            .members
            .iter()
            .all(|member| matches!(member, xform_core::TargetRef::Node(_)))
    );
}

#[test]
fn missing_group_members_are_skipped_in_best_effort_and_fail_strict() {
    let best_effort = convert_batch(&inputs("Missing"), &target(), &ConvertOptions::default())
        .expect("best-effort conversion");
    assert!(best_effort.output.is_some());
    assert_eq!(best_effort.nodes_summary.generated, 2);
    assert!(
        best_effort
            .diagnostics
            .iter()
            .any(|item| item.code == xform_core::DiagnosticCode::ReferenceDangling)
    );
    assert!(!best_effort.output.unwrap().text.contains("name: Pool"));

    let strict = convert_batch(
        &inputs("Missing"),
        &target(),
        &ConvertOptions {
            mode: ConversionMode::Strict,
            ..ConvertOptions::default()
        },
    )
    .expect("strict result");
    assert!(strict.output.is_none());
}

#[test]
fn mixed_node_group_cycles_are_removed_without_emitting_dangling_references() {
    let mut config = UnifiedConfig::default();
    let mut edge = Node {
        id: NodeId::from("edge"),
        name: "Edge".to_owned(),
        server: "edge.example".to_owned(),
        port: 443,
        protocol: ProxyProtocol::Trojan {
            password: "private-value".to_owned(),
        },
        transport: Default::default(),
        security: Default::default(),
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    };
    edge.dial.detour = Some(TargetRef::Group("pool".to_owned()));
    config.nodes.push(edge);
    config.policy_groups.push(PolicyGroup {
        id: "pool".to_owned(),
        name: "Pool".to_owned(),
        kind: PolicyGroupKind::Select,
        members: vec![TargetRef::Node(NodeId::from("edge"))],
        default: None,
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    });

    let result = generate(&config, &target(), &ConvertOptions::default()).expect("generate");
    let output = result.output.expect("best effort output");
    assert_eq!(result.nodes_summary.generated, 0);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|item| { item.code == xform_core::DiagnosticCode::DependencyCycle })
    );
    let reparsed = parse_fragment(
        &output.text,
        &ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
    )
    .expect("reparse generated output");
    assert!(
        matches!(reparsed.partial.nodes, xform_core::Section::Present(ref nodes) if nodes.is_empty())
    );
    match reparsed.partial.policy_groups {
        xform_core::Section::Absent => {}
        xform_core::Section::Present(groups) => assert!(groups.is_empty()),
        xform_core::Section::ExplicitNull => panic!("groups must not be explicit null"),
    }
    assert!(!output.text.contains("Pool"));
    assert!(!output.text.contains("Edge"));
}

#[test]
fn node_scope_ignores_cycles_in_excluded_policy_groups() {
    let mut config = UnifiedConfig::default();
    config.nodes.push(Node {
        id: NodeId::from("edge"),
        name: "Edge".to_owned(),
        server: "edge.example".to_owned(),
        port: 443,
        protocol: ProxyProtocol::Trojan {
            password: "private-value".to_owned(),
        },
        transport: Default::default(),
        security: Default::default(),
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    });
    config.policy_groups = vec![
        PolicyGroup {
            id: "first".to_owned(),
            name: "First".to_owned(),
            kind: PolicyGroupKind::Select,
            members: vec![TargetRef::Group("second".to_owned())],
            default: None,
            extensions: BTreeMap::new(),
            provenance: Vec::new(),
        },
        PolicyGroup {
            id: "second".to_owned(),
            name: "Second".to_owned(),
            kind: PolicyGroupKind::Select,
            members: vec![TargetRef::Group("first".to_owned())],
            default: None,
            extensions: BTreeMap::new(),
            provenance: Vec::new(),
        },
    ];
    let target = TargetSpec {
        scope: ConversionScope::Nodes,
        ..target()
    };

    let result = generate(&config, &target, &ConvertOptions::default()).expect("generate");
    assert_eq!(result.nodes_summary.generated, 1);
    assert!(result.output.expect("node output").text.contains("Edge"));
    assert!(
        !result
            .diagnostics
            .iter()
            .any(|item| item.code == xform_core::DiagnosticCode::DependencyCycle)
    );
}
