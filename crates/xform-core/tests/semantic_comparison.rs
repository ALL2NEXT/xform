use std::collections::BTreeMap;
use xform_core::{
    DnsConfig, DnsServer, ExtensionField, Format, Matcher, Node, NodeId, PolicyGroup,
    PolicyGroupKind, Provenance, ProxyProtocol, Rule, RuleAction, RuleExpr, RuleModel, Security,
    SemanticComparison, TargetRef, Transport, UnifiedConfig, compare_semantics,
};

fn node(id: &str, name: &str) -> Node {
    Node {
        id: NodeId::from(id),
        name: name.to_owned(),
        server: "edge.example".to_owned(),
        port: 443,
        protocol: ProxyProtocol::Trojan {
            password: "secret".to_owned(),
        },
        transport: Transport::Tcp,
        security: Security::None,
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    }
}

fn group(id: &str, member: &str) -> PolicyGroup {
    PolicyGroup {
        id: id.to_owned(),
        name: "Primary".to_owned(),
        kind: PolicyGroupKind::Select,
        members: vec![TargetRef::Node(NodeId::from(member))],
        default: Some(TargetRef::Node(NodeId::from(member))),
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    }
}

#[test]
fn node_and_group_ids_and_display_names_are_normalized() {
    let mut before = UnifiedConfig::default();
    before.nodes.push(node("node-a", "Edge"));
    before.policy_groups.push(group("group-a", "node-a"));

    let mut after = before.clone();
    after.nodes[0].id = NodeId::from("node-b");
    after.nodes[0].name = "Renamed Edge".to_owned();
    after.nodes[0].provenance.push(Provenance {
        source_id: "new-source".to_owned(),
        format: Format::Mihomo,
        source_path: Some("proxies[0]".to_owned()),
    });
    after.policy_groups[0].id = "group-b".to_owned();
    after.policy_groups[0].members = vec![TargetRef::Node(NodeId::from("node-b"))];
    after.policy_groups[0].default = Some(TargetRef::Node(NodeId::from("node-b")));

    let comparison = compare_semantics(&before, &after);
    assert_eq!(comparison.result, SemanticComparison::NormalizedEquivalent);
}

#[test]
fn routing_action_changes_are_not_hidden_by_equal_nodes() {
    let before = UnifiedConfig {
        rules: RuleModel {
            rules: vec![Rule {
                id: "rule-a".to_owned(),
                expression: RuleExpr::Match(Matcher::DomainSuffix(vec!["example.org".to_owned()])),
                action: RuleAction::Route(TargetRef::Builtin("DIRECT".to_owned())),
                no_resolve: false,
                continue_matching: false,
                extensions: BTreeMap::new(),
                provenance: Vec::new(),
            }],
            default: None,
        },
        ..UnifiedConfig::default()
    };
    let mut after = before.clone();
    after.rules.rules[0].action = RuleAction::Reject { method: None };

    let comparison = compare_semantics(&before, &after);
    assert_eq!(comparison.result, SemanticComparison::Different);
    assert_eq!(comparison.differences, vec!["rules"]);
}

#[test]
fn dns_server_ids_are_normalized_but_dns_behavior_is_compared() {
    let before = UnifiedConfig {
        dns: Some(DnsConfig {
            servers: vec![DnsServer {
                id: "dns-a".to_owned(),
                address: "tls://1.1.1.1".to_owned(),
                detour: None,
                extensions: BTreeMap::new(),
            }],
            rules: Vec::new(),
            default_servers: None,
            final_server: Some("dns-a".to_owned()),
            extensions: BTreeMap::new(),
        }),
        ..UnifiedConfig::default()
    };
    let mut renamed = before.clone();
    renamed.dns.as_mut().unwrap().servers[0].id = "dns-b".to_owned();
    renamed.dns.as_mut().unwrap().final_server = Some("dns-b".to_owned());

    assert_eq!(
        compare_semantics(&before, &renamed).result,
        SemanticComparison::NormalizedEquivalent
    );

    let mut changed = renamed;
    changed.dns.as_mut().unwrap().servers[0].address = "tls://8.8.8.8".to_owned();
    assert_eq!(
        compare_semantics(&before, &changed).result,
        SemanticComparison::Different
    );
}

#[test]
fn identical_profile_extensions_can_be_verified_but_changed_extensions_cannot() {
    let mut before = UnifiedConfig::default();
    before.extensions.push(ExtensionField {
        format: Format::Mihomo,
        scope: "profile".to_owned(),
        path: "experimental-option".to_owned(),
        value: serde_json::Value::Bool(true),
    });
    before.global.ipv6 = Some(true);
    let after = before.clone();

    assert_eq!(
        compare_semantics(&before, &after).result,
        SemanticComparison::Equivalent
    );

    let mut changed = after;
    changed.extensions[0].value = serde_json::Value::Bool(false);
    assert_eq!(
        compare_semantics(&before, &changed).result,
        SemanticComparison::Indeterminate
    );
}

#[test]
fn unresolved_rule_set_references_are_indeterminate() {
    let mut config = UnifiedConfig::default();
    config.rules.rules.push(Rule {
        id: "rule-a".to_owned(),
        expression: RuleExpr::Match(Matcher::RuleSet(vec!["outside".to_owned()])),
        action: RuleAction::Route(TargetRef::Builtin("DIRECT".to_owned())),
        no_resolve: false,
        continue_matching: false,
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    });

    assert_eq!(
        compare_semantics(&config, &config.clone()).result,
        SemanticComparison::Indeterminate
    );
}

#[test]
fn mixed_group_and_node_dependency_cycles_are_indeterminate() {
    let mut config = UnifiedConfig::default();
    let mut node = node("node-a", "Edge");
    node.dial.detour = Some(TargetRef::Group("group-a".to_owned()));
    config.nodes.push(node);
    config.policy_groups.push(group("group-a", "node-a"));

    assert_eq!(
        compare_semantics(&config, &config.clone()).result,
        SemanticComparison::Indeterminate
    );
}
