use std::collections::BTreeMap;
use xform_core::{
    ClientSpec, ConversionScope, Format, Node, NodeId, ProxyProtocol, Security, TargetRef,
    TargetSpec, TlsConfig, UnifiedConfig, analyze, validate,
};

fn node(id: &str) -> Node {
    Node {
        id: NodeId::from(id),
        name: format!("Edge {id}"),
        server: "edge.example".to_owned(),
        port: 443,
        protocol: ProxyProtocol::Trojan {
            password: "private-value".to_owned(),
        },
        transport: Default::default(),
        security: Security::None,
        dial: Default::default(),
        aliases: Vec::new(),
        extensions: BTreeMap::new(),
        provenance: Vec::new(),
    }
}

fn target(format: Format) -> TargetSpec {
    TargetSpec {
        format,
        scope: ConversionScope::Nodes,
        version: None,
        client: None,
        build_features: Vec::new(),
    }
}

#[test]
fn analyze_uses_the_same_field_checks_as_generation_and_marks_unknown_versions() {
    let mut config = UnifiedConfig::default();
    let mut edge = node("edge");
    edge.security = Security::Tls(TlsConfig {
        certificate_sha256: Some("pin-value".to_owned()),
        ..TlsConfig::default()
    });
    config.nodes.push(edge);

    let mut target = target(Format::Mihomo);
    target.version = Some(xform_core::CoreVersion {
        core: "mihomo".to_owned(),
        version: "1.0.0".to_owned(),
    });
    target.client = Some(ClientSpec {
        name: "Example client".to_owned(),
        version: "1.0.0".to_owned(),
    });
    let diagnostics = analyze(&config, &target);

    assert!(diagnostics.iter().any(|item| {
        item.code == xform_core::DiagnosticCode::SecuritySemanticLoss
            && item.field_path.as_deref() == Some("node.security")
    }));
    assert!(
        diagnostics
            .iter()
            .any(|item| item.code == xform_core::DiagnosticCode::CoreCapabilityUnknown)
    );
    assert!(
        diagnostics
            .iter()
            .any(|item| item.code == xform_core::DiagnosticCode::ClientCapabilityUnknown)
    );
    let serialized = serde_json::to_string(&diagnostics).unwrap();
    assert!(!serialized.contains("private-value"));
    assert!(!serialized.contains("pin-value"));
}

#[test]
fn validate_caps_repeated_reference_diagnostics() {
    let mut config = UnifiedConfig::default();
    for index in 0..300 {
        let mut edge = node(&format!("edge-{index}"));
        edge.dial.detour = Some(TargetRef::Unresolved(format!("missing-{index}")));
        config.nodes.push(edge);
    }

    let diagnostics = validate(&config);
    assert_eq!(diagnostics.len(), 256);
    assert_eq!(
        diagnostics.last().unwrap().code,
        xform_core::DiagnosticCode::DecodeLimitExceeded
    );
}
