use xform_core::{
    CapabilityEvidence, ClientSpec, ConversionScope, CoreVersion, Format, TargetSpec,
    get_capabilities, invoke,
};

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
fn capability_metadata_distinguishes_adapter_protocols_from_unverified_versions() {
    let mut target = target(Format::Xray);
    target.version = Some(CoreVersion {
        core: "xray".to_owned(),
        version: "1.0.0".to_owned(),
    });
    target.client = Some(ClientSpec {
        name: "Example client".to_owned(),
        version: "1.0.0".to_owned(),
    });
    target.build_features = vec!["quic".to_owned()];

    let capabilities = get_capabilities(&target);
    assert_eq!(capabilities.protocols.len(), 6);
    assert_eq!(
        capabilities.scopes,
        vec![
            ConversionScope::Nodes,
            ConversionScope::Outbounds,
            ConversionScope::Profile,
            ConversionScope::Fragment
        ]
    );
    assert_eq!(capabilities.core_version, CapabilityEvidence::Unknown);
    assert_eq!(capabilities.client, CapabilityEvidence::Unknown);
    assert_eq!(capabilities.build_features, CapabilityEvidence::Unknown);
    assert_eq!(capabilities.diagnostics.len(), 3);
}

#[test]
fn adapter_capability_query_does_not_claim_unverified_evidence() {
    let capabilities = get_capabilities(&target(Format::SingBox));
    assert_eq!(capabilities.core_version, CapabilityEvidence::NotRequested);
    assert_eq!(capabilities.client, CapabilityEvidence::NotRequested);
    assert_eq!(
        capabilities.build_features,
        CapabilityEvidence::NotRequested
    );
    assert!(capabilities.diagnostics.is_empty());
    assert!(capabilities.protocols.contains(&"hysteria2".to_owned()));
}

#[test]
fn routing_format_capabilities_include_the_fragment_scope() {
    let capabilities = get_capabilities(&target(Format::Mihomo));
    assert!(capabilities.scopes.contains(&ConversionScope::Fragment));
    let xray = get_capabilities(&target(Format::Xray));
    assert!(xray.scopes.contains(&ConversionScope::Fragment));
    let sing_box = get_capabilities(&target(Format::SingBox));
    assert!(sing_box.scopes.contains(&ConversionScope::Fragment));
    assert!(capabilities.scopes.contains(&ConversionScope::Profile));
    assert!(xray.scopes.contains(&ConversionScope::Profile));
    assert!(sing_box.scopes.contains(&ConversionScope::Profile));
}

#[test]
fn json_bridge_exposes_capability_queries() {
    let request = serde_json::json!({
        "method": "capabilities",
        "target": {
            "format": "mihomo",
            "scope": "nodes"
        }
    });
    let response: xform_core::ApiResponse =
        serde_json::from_str(&invoke(&request.to_string()).unwrap()).unwrap();
    assert_eq!(response.status, "complete");
    let result = response.result.expect("capabilities result");
    assert_eq!(result["format"], "mihomo");
    assert_eq!(result["core_version"], "not_requested");
}
