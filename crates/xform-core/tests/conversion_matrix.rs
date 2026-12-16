use xform_core::{
    ConversionMode, ConversionScope, ConvertOptions, Format, FragmentInput, ParseOptions,
    TargetSpec, convert, convert_batch, detect, generate, parse_fragment, roundtrip,
};

const URI: &str = "trojan://s3cret@example.org:443#Edge";
const XRAY: &str = r#"{
  "outbounds": [{
    "tag": "Edge",
    "protocol": "trojan",
    "settings": { "servers": [{ "address": "example.org", "port": 443, "password": "s3cret" }] }
  }]
}"#;
const SING_BOX: &str = r#"{
  "outbounds": [{ "type": "trojan", "tag": "Edge", "server": "example.org", "server_port": 443, "password": "s3cret" }]
}"#;
const MIHOMO: &str = "proxies:\n  - name: Edge\n    type: trojan\n    server: example.org\n    port: 443\n    password: s3cret\n";

fn target(format: Format) -> TargetSpec {
    TargetSpec {
        format,
        scope: ConversionScope::Nodes,
        version: None,
        client: None,
        build_features: Vec::new(),
    }
}

fn options() -> ConvertOptions {
    ConvertOptions {
        mode: ConversionMode::BestEffort,
        parse: ParseOptions::default(),
        max_output_bytes: None,
    }
}

#[test]
fn identifies_all_four_format_signatures() {
    for (input, expected) in [
        (URI, Format::Uri),
        (XRAY, Format::Xray),
        (SING_BOX, Format::SingBox),
        (MIHOMO, Format::Mihomo),
    ] {
        assert_eq!(detect(input).format, Some(expected));
    }
}

#[test]
fn converts_the_four_by_four_format_matrix() {
    let inputs = [
        (URI, Format::Uri),
        (XRAY, Format::Xray),
        (SING_BOX, Format::SingBox),
        (MIHOMO, Format::Mihomo),
    ];
    for (input, _) in inputs {
        for format in Format::ALL {
            let result = convert(input, &target(format), &options()).expect("convert");
            assert!(
                result.output.is_some(),
                "{} -> {format:?}: {:?}",
                input,
                result.diagnostics
            );
            assert_eq!(result.nodes_summary.generated, 1);
        }
    }
}

#[test]
fn reports_fields_from_the_generated_text_without_disclosing_credentials() {
    for format in Format::ALL {
        let result = convert(URI, &target(format), &options()).expect("convert");
        let protocol = result
            .fields
            .iter()
            .find(|field| field.path == "nodes[0].protocol")
            .expect("protocol field audit");
        assert_eq!(
            protocol.status,
            xform_core::FieldStatus::Preserved,
            "{format:?}"
        );
        let audit = serde_json::to_string(&result.fields).expect("serialize reports");
        assert!(!audit.contains("s3cret"), "{format:?} leaked a credential");
    }
}

#[test]
fn roundtrip_reparses_the_generated_text() {
    for format in Format::ALL {
        let result = roundtrip(URI, &target(format), &options()).expect("roundtrip");
        let comparison = result.comparison.expect("comparison after reparse");
        assert!(
            matches!(
                comparison.result,
                xform_core::api::SemanticComparison::Equivalent
                    | xform_core::api::SemanticComparison::NormalizedEquivalent
            ),
            "{format:?}: {comparison:?}"
        );
    }
}

#[test]
fn sing_box_profile_generation_preserves_nodes_route_and_dns() {
    let input = r#"{
      "outbounds": [{
        "type": "trojan", "tag": "Edge", "server": "example.org",
        "server_port": 443, "password": "s3cret"
      }],
      "route": {
        "rules": [{"domain_suffix": ["example.org"], "action": "route", "outbound": "Edge"}],
        "final": "Edge"
      },
      "dns": {
        "servers": [{"tag": "remote", "address": "tls://1.1.1.1"}],
        "final": "remote"
      }
    }"#;
    let target = TargetSpec {
        format: Format::SingBox,
        scope: ConversionScope::Profile,
        ..target(Format::SingBox)
    };
    let options = ConvertOptions {
        mode: ConversionMode::Strict,
        parse: ParseOptions {
            format_hint: Some(Format::SingBox),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };

    let result = convert(input, &target, &options).expect("profile conversion");
    let output = result
        .output
        .unwrap_or_else(|| panic!("profile diagnostics: {:?}", result.diagnostics));
    let value: serde_json::Value = serde_json::from_str(&output.text).expect("sing-box JSON");
    assert_eq!(value["outbounds"][0]["tag"], "Edge");
    assert_eq!(value["route"]["final"], "Edge");
    assert_eq!(value["route"]["rules"][0]["outbound"], "Edge");
    assert_eq!(value["dns"]["final"], "remote");
    assert_eq!(result.status, xform_core::ConversionStatus::Complete);
}

#[test]
fn sing_box_dns_rules_roundtrip_supported_actions_and_native_fields() {
    let input = r#"{
      "outbounds": [{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"secret"}],
      "dns": {
        "servers": [{"tag":"remote","address":"tls://1.1.1.1"}],
        "rules": [
          {"domain_suffix":["example.org"],"action":"route","server":"remote","disable_cache":true},
          {"domain":["ads.example"],"action":"reject","method":"default"},
          {"domain":["blocked.example"],"action":"predefined","rcode":"REFUSED"}
        ],
        "final":"remote"
      }
    }"#;
    let target = TargetSpec {
        format: Format::SingBox,
        scope: ConversionScope::Profile,
        ..target(Format::SingBox)
    };
    let options = ConvertOptions {
        mode: ConversionMode::Strict,
        parse: ParseOptions {
            format_hint: Some(Format::SingBox),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };

    let converted = convert(input, &target, &options).expect("sing-box DNS conversion");
    let output = converted
        .output
        .unwrap_or_else(|| panic!("diagnostics: {:?}", converted.diagnostics));
    let value: serde_json::Value = serde_json::from_str(&output.text).expect("sing-box JSON");
    assert_eq!(value["dns"]["rules"][0]["action"], "route");
    assert_eq!(value["dns"]["rules"][0]["server"], "remote");
    assert_eq!(value["dns"]["rules"][0]["disable_cache"], true);
    assert_eq!(value["dns"]["rules"][1]["action"], "reject");
    assert_eq!(value["dns"]["rules"][2]["action"], "predefined");
    assert_eq!(value["dns"]["rules"][2]["rcode"], "REFUSED");

    let comparison = roundtrip(input, &target, &options)
        .expect("sing-box DNS roundtrip")
        .comparison
        .expect("semantic comparison");
    assert!(
        matches!(
            comparison.result,
            xform_core::SemanticComparison::Equivalent
                | xform_core::SemanticComparison::NormalizedEquivalent
        ),
        "{comparison:?}"
    );
}

#[test]
fn mihomo_nameserver_policy_maps_exact_and_suffix_domains_to_sing_box() {
    let input = "proxies:\n  - name: Edge\n    type: trojan\n    server: example.org\n    port: 443\n    password: secret\ndns:\n  nameserver: [1.1.1.1]\n  nameserver-policy:\n    example.com: 8.8.8.8\n    +.example.org: tls://9.9.9.9\n";
    let options = ConvertOptions {
        mode: ConversionMode::Strict,
        parse: ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };
    let sing_box = convert(
        input,
        &TargetSpec {
            format: Format::SingBox,
            scope: ConversionScope::Profile,
            ..target(Format::SingBox)
        },
        &options,
    )
    .expect("Mihomo to sing-box DNS conversion");
    let sing_box_output = sing_box
        .output
        .unwrap_or_else(|| panic!("diagnostics: {:?}", sing_box.diagnostics));
    let sing_box_value: serde_json::Value =
        serde_json::from_str(&sing_box_output.text).expect("sing-box JSON");
    let sing_box_rules = sing_box_value["dns"]["rules"].as_array().unwrap();
    assert_eq!(sing_box_rules.len(), 2);
    assert!(
        sing_box_rules
            .iter()
            .any(|rule| rule["domain"] == serde_json::json!(["example.com"]))
    );
    assert!(
        sing_box_rules
            .iter()
            .any(|rule| rule["domain_suffix"] == serde_json::json!(["example.org"]))
    );
    let sing_box_servers = sing_box_value["dns"]["servers"].as_array().unwrap();
    let default_tag = sing_box_value["dns"]["final"].as_str().unwrap();
    assert!(
        sing_box_servers
            .iter()
            .any(|server| server["tag"] == default_tag && server["address"] == "1.1.1.1")
    );
    for (matcher, address) in [("domain", "8.8.8.8"), ("domain_suffix", "tls://9.9.9.9")] {
        let rule = sing_box_rules
            .iter()
            .find(|rule| rule.get(matcher).is_some())
            .unwrap();
        let server_tag = rule["server"].as_str().unwrap();
        assert!(
            sing_box_servers
                .iter()
                .any(|server| server["tag"] == server_tag && server["address"] == address)
        );
    }

    let mihomo_target = TargetSpec {
        format: Format::Mihomo,
        scope: ConversionScope::Profile,
        ..target(Format::Mihomo)
    };
    let comparison = roundtrip(input, &mihomo_target, &options)
        .expect("Mihomo DNS roundtrip")
        .comparison
        .expect("semantic comparison");
    assert!(
        matches!(
            comparison.result,
            xform_core::SemanticComparison::Equivalent
                | xform_core::SemanticComparison::NormalizedEquivalent
        ),
        "{comparison:?}"
    );
}

#[test]
fn sing_box_dns_rules_map_to_mihomo_policy_and_default_nameserver() {
    let input = r#"{
      "outbounds": [{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"secret"}],
      "dns": {
        "servers": [
          {"tag":"default","address":"udp://8.8.8.8"},
          {"tag":"remote","address":"tls://1.1.1.1"}
        ],
        "rules": [{"domain_suffix":["example.org"],"action":"route","server":"remote"}],
        "final":"default"
      }
    }"#;
    let converted = convert(
        input,
        &TargetSpec {
            format: Format::Mihomo,
            scope: ConversionScope::Profile,
            ..target(Format::Mihomo)
        },
        &ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        },
    )
    .expect("sing-box to Mihomo DNS conversion");
    let output = converted
        .output
        .unwrap_or_else(|| panic!("diagnostics: {:?}", converted.diagnostics));
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&output.text).expect("Mihomo YAML");
    assert_eq!(
        value["dns"]["nameserver"][0].as_str(),
        Some("udp://8.8.8.8")
    );
    assert_eq!(
        value["dns"]["nameserver-policy"]["+.example.org"].as_str(),
        Some("tls://1.1.1.1")
    );
    assert_eq!(converted.status, xform_core::ConversionStatus::Complete);
}

#[test]
fn mihomo_multiple_default_nameservers_are_not_collapsed_to_sing_box_final() {
    let input = "dns:\n  nameserver: [1.1.1.1, 8.8.8.8]\n";
    let converted = convert(
        input,
        &TargetSpec {
            format: Format::SingBox,
            scope: ConversionScope::Profile,
            ..target(Format::SingBox)
        },
        &ConvertOptions {
            mode: ConversionMode::BestEffort,
            parse: ParseOptions {
                format_hint: Some(Format::Mihomo),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        },
    )
    .expect("best-effort DNS conversion");
    let output = converted.output.expect("profile output");
    let value: serde_json::Value = serde_json::from_str(&output.text).expect("sing-box JSON");
    assert!(value.get("dns").is_none());
    assert!(converted.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("dns.default_servers")
    }));
}

#[test]
fn unsupported_mihomo_dns_policy_is_preserved_only_in_same_format() {
    let input = "dns:\n  nameserver: [1.1.1.1]\n  nameserver-policy:\n    +.example.org: [8.8.8.8, tls://9.9.9.9]\n";
    let options = ConvertOptions {
        mode: ConversionMode::BestEffort,
        parse: ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };
    let same_format = convert(
        input,
        &TargetSpec {
            format: Format::Mihomo,
            scope: ConversionScope::Profile,
            ..target(Format::Mihomo)
        },
        &options,
    )
    .expect("same-format Mihomo DNS conversion");
    let same_value: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&same_format.output.expect("same-format output").text)
            .expect("Mihomo YAML");
    assert_eq!(
        same_value["dns"]["nameserver-policy"]["+.example.org"][0].as_str(),
        Some("8.8.8.8")
    );

    let cross_format = convert(
        input,
        &TargetSpec {
            format: Format::SingBox,
            scope: ConversionScope::Profile,
            ..target(Format::SingBox)
        },
        &options,
    )
    .expect("best-effort cross-format DNS conversion");
    assert!(cross_format.output.is_some());
    assert!(cross_format.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("dns.extensions")
    }));
}

#[test]
fn mihomo_profile_generation_preserves_groups_rules_dns_and_globals() {
    let input = "proxies:\n  - name: Edge\n    type: trojan\n    server: example.org\n    port: 443\n    password: s3cret\nproxy-groups:\n  - name: Pool\n    type: select\n    proxies: [Edge]\nrules:\n  - DOMAIN-SUFFIX,example.org,Pool\ndns:\n  nameserver: [1.1.1.1]\nlog-level: info\nipv6: false\n";
    let target = TargetSpec {
        format: Format::Mihomo,
        scope: ConversionScope::Profile,
        ..target(Format::Mihomo)
    };
    let options = ConvertOptions {
        mode: ConversionMode::Strict,
        parse: ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };

    let result = convert(input, &target, &options).expect("profile conversion");
    let output = result
        .output
        .unwrap_or_else(|| panic!("profile diagnostics: {:?}", result.diagnostics));
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&output.text).expect("Mihomo YAML");
    assert_eq!(value["proxy-groups"][0]["name"], "Pool");
    assert_eq!(
        value["rules"][0].as_str(),
        Some("DOMAIN-SUFFIX,example.org,Pool")
    );
    assert_eq!(value["dns"]["nameserver"][0].as_str(), Some("1.1.1.1"));
    assert_eq!(value["log-level"].as_str(), Some("info"));
    assert_eq!(value["ipv6"].as_bool(), Some(false));
    assert_eq!(result.status, xform_core::ConversionStatus::Complete);
}

#[test]
fn profile_generation_maps_xray_socks_inbounds_to_sing_box() {
    let input = r#"{
      "inbounds": [{
        "tag": "local-socks",
        "listen": "127.0.0.1",
        "port": 1080,
        "protocol": "socks",
        "settings": {
          "auth": "password",
          "accounts": [{"user": "alice", "pass": "secret"}],
          "udp": true
        }
      }],
      "outbounds": [{
        "tag": "edge",
        "protocol": "trojan",
        "settings": {"servers": [{"address": "example.org", "port": 443, "password": "node-secret"}]}
      }]
    }"#;
    let result = convert(
        input,
        &TargetSpec {
            scope: ConversionScope::Profile,
            ..target(Format::SingBox)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("profile conversion");
    assert!(result.output.is_some(), "{:?}", result.diagnostics);
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("inbounds.local-socks.extensions")
    }));
    let output = result.output.expect("sing-box profile").text;
    assert!(output.contains("\"type\": \"socks\""));
    assert!(output.contains("\"listen_port\": 1080"));
    assert!(output.contains("\"username\": \"alice\""));
    assert!(result.fields.iter().any(|field| {
        field.path == "inbounds[0].password" && field.status == xform_core::FieldStatus::Preserved
    }));
    assert!(
        !serde_json::to_string(&result.fields)
            .expect("serialize field reports")
            .contains("secret")
    );
    let parsed = parse_fragment(
        &output,
        &ParseOptions {
            format_hint: Some(Format::SingBox),
            ..ParseOptions::default()
        },
    )
    .expect("generated sing-box profile reparses");
    match parsed.partial.inbounds {
        xform_core::Section::Present(inbounds) => {
            assert_eq!(inbounds.len(), 1);
            assert_eq!(inbounds[0].id, "local-socks");
            assert_eq!(inbounds[0].username.as_deref(), Some("alice"));
            assert_eq!(inbounds[0].password.as_deref(), Some("secret"));
        }
        _ => panic!("typed inbound was expected"),
    }
}

#[test]
fn android_profile_composes_socks_inbound_dns_uri_node_and_routing_rule() {
    let format_options = |format| ParseOptions {
        format_hint: Some(format),
        ..ParseOptions::default()
    };
    let inputs = [
        FragmentInput {
            input: r#"{"inbounds":[{"type":"socks","tag":"local-socks","listen":"127.0.0.1","listen_port":1080}],"outbounds":[]}"#.to_owned(),
            options: format_options(Format::SingBox),
        },
        FragmentInput {
            input: r#"{"dns":{"servers":[{"tag":"public-dns","address":"tls://1.1.1.1"}],"final":"public-dns"}}"#.to_owned(),
            options: format_options(Format::SingBox),
        },
        FragmentInput {
            input: URI.to_owned(),
            options: format_options(Format::Uri),
        },
        FragmentInput {
            input: r#"{"route":{"rules":[{"domain_suffix":["example.org"],"action":"route","outbound":"Edge"}]}}"#.to_owned(),
            options: format_options(Format::SingBox),
        },
    ];
    let converted = convert_batch(
        &inputs,
        &TargetSpec {
            scope: ConversionScope::Profile,
            ..target(Format::SingBox)
        },
        &ConvertOptions {
            mode: ConversionMode::Strict,
            ..options()
        },
    )
    .expect("Android host-composed profile");
    let output = converted
        .output
        .unwrap_or_else(|| panic!("composition diagnostics: {:?}", converted.diagnostics))
        .text;
    assert!(output.contains("\"tag\": \"local-socks\""));
    assert!(output.contains("\"address\": \"tls://1.1.1.1\""));
    assert!(output.contains("\"final\": \"public-dns\""));
    assert!(output.contains("\"server\": \"example.org\""));
    assert!(output.contains("\"domain_suffix\""));
    assert!(output.contains("\"outbound\": \"Edge\""));
    assert_eq!(converted.config.inbounds.len(), 1);
    assert_eq!(converted.config.nodes.len(), 1);
    assert_eq!(converted.config.rules.rules.len(), 1);
}

#[test]
fn same_format_profile_generation_preserves_sing_box_inbound_extensions() {
    let input = r#"{
      "inbounds": [{"type":"socks","tag":"local","listen":"127.0.0.1","listen_port":1080,"sniff":true}],
      "outbounds": []
    }"#;
    let converted = convert(
        input,
        &TargetSpec {
            scope: ConversionScope::Profile,
            ..target(Format::SingBox)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("native inbound roundtrip");
    let output = converted
        .output
        .unwrap_or_else(|| panic!("sing-box diagnostics: {:?}", converted.diagnostics))
        .text;
    assert!(output.contains("\"sniff\": true"));
    assert!(output.contains("\"listen_port\": 1080"));
}

#[test]
fn same_format_profile_generation_preserves_xray_inbound_settings() {
    let input = r#"{
      "inbounds": [{
        "tag": "local-http",
        "listen": "127.0.0.1",
        "port": 8080,
        "protocol": "http",
        "settings": {
          "accounts": [{"user": "alice", "pass": "secret"}],
          "userLevel": 2
        },
        "streamSettings": {"network": "tcp"}
      }],
      "outbounds": []
    }"#;
    let converted = convert(
        input,
        &TargetSpec {
            scope: ConversionScope::Profile,
            ..target(Format::Xray)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("native inbound roundtrip");
    let output = converted
        .output
        .unwrap_or_else(|| panic!("Xray diagnostics: {:?}", converted.diagnostics))
        .text;
    assert!(output.contains("\"userLevel\": 2"));
    assert!(output.contains("\"streamSettings\""));
    assert!(output.contains("\"port\": 8080"));
}

#[test]
fn same_format_profile_generation_keeps_an_explicit_empty_inbounds_section() {
    let converted = convert(
        r#"{"inbounds":[],"outbounds":[]}"#,
        &TargetSpec {
            scope: ConversionScope::Profile,
            ..target(Format::SingBox)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("profile conversion");
    let output = converted.output.expect("sing-box profile").text;
    assert!(output.contains("\"inbounds\": []"));
}

#[test]
fn profile_skips_rules_that_reference_an_unrepresentable_inbound() {
    let input = r#"{
      "inbounds": [{"type":"mixed","tag":"local-mixed","listen_port":2080}],
      "outbounds": [{"type":"trojan","tag":"edge","server":"example.org","server_port":443,"password":"secret"}],
      "route": {"rules": [{"inbound":["local-mixed"],"domain":["example.org"],"action":"route","outbound":"edge"}]}
    }"#;
    let converted = convert(
        input,
        &TargetSpec {
            scope: ConversionScope::Profile,
            ..target(Format::Xray)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("best-effort profile conversion");
    let output = converted
        .output
        .unwrap_or_else(|| panic!("Xray diagnostics: {:?}", converted.diagnostics))
        .text;
    assert!(!output.contains("\"inbounds\""));
    assert!(
        !output.contains("\"routing\""),
        "{output:?}; {:?}",
        converted.diagnostics
    );
    assert!(converted.diagnostics.iter().any(|diagnostic| {
        diagnostic.field_path.as_deref() == Some("inbounds.local-mixed.type")
    }));
    assert!(converted.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("rules[0]")
    }));
}

#[test]
fn same_format_profile_generation_retains_unmodeled_top_level_sections() {
    let cases = [
        (
            r#"{"outbounds":[{"protocol":"trojan","tag":"Edge","settings":{"servers":[{"address":"example.org","port":443,"password":"s3cret"}]}}],"inbounds":[{"tag":"local-socks","listen":"127.0.0.1","port":1080,"protocol":"socks","settings":{"udp":true}}]}"#,
            Format::Xray,
            "inbounds",
        ),
        (
            r#"{"outbounds":[{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"s3cret"}],"inbounds":[{"type":"socks","tag":"local-socks","listen":"127.0.0.1","listen_port":1080,"udp":true}]}"#,
            Format::SingBox,
            "inbounds",
        ),
        (
            "proxies:\n  - name: Edge\n    type: trojan\n    server: example.org\n    port: 443\n    password: s3cret\ntun:\n  enable: true\n  stack: system\n",
            Format::Mihomo,
            "tun",
        ),
    ];

    for (input, format, retained_key) in cases {
        let target = TargetSpec {
            scope: ConversionScope::Profile,
            ..target(format)
        };
        let options = ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(format),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        };
        let result = convert(input, &target, &options).expect("profile conversion");
        let output = result
            .output
            .unwrap_or_else(|| panic!("{format:?} profile diagnostics: {:?}", result.diagnostics));
        let document: serde_json::Value = if format == Format::Mihomo {
            serde_json::to_value(
                serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&output.text).expect("Mihomo YAML"),
            )
            .expect("serialize YAML value")
        } else {
            serde_json::from_str(&output.text).expect("core JSON")
        };
        assert!(document.get(retained_key).is_some(), "{format:?}");
        assert_eq!(
            result.status,
            xform_core::ConversionStatus::Complete,
            "{format:?}"
        );
    }
}

#[test]
fn same_format_profile_generation_retains_native_node_fields() {
    let cases = [
        (
            r#"{"outbounds":[{"tag":"Edge","protocol":"trojan","settings":{"servers":[{"address":"example.org","port":443,"password":"s3cret"}]},"mux":{"enabled":true}}]}"#,
            Format::Xray,
            "mux",
        ),
        (
            r#"{"outbounds":[{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"s3cret","multiplex":{"enabled":true}}]}"#,
            Format::SingBox,
            "multiplex",
        ),
        (
            "proxies:\n  - name: Edge\n    type: ss\n    server: example.org\n    port: 443\n    cipher: aes-128-gcm\n    password: secret\n    plugin: obfs\n    plugin-opts:\n      mode: tls\n",
            Format::Mihomo,
            "plugin",
        ),
    ];

    for (input, format, retained_key) in cases {
        let target = TargetSpec {
            scope: ConversionScope::Profile,
            ..target(format)
        };
        let options = ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(format),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        };
        let result = convert(input, &target, &options).expect("profile conversion");
        let output = result
            .output
            .unwrap_or_else(|| panic!("{format:?} profile diagnostics: {:?}", result.diagnostics));
        let document: serde_json::Value = if format == Format::Mihomo {
            serde_json::to_value(
                serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&output.text).expect("Mihomo YAML"),
            )
            .expect("serialize YAML value")
        } else {
            serde_json::from_str(&output.text).expect("core JSON")
        };
        let node_list_key = if format == Format::Mihomo {
            "proxies"
        } else {
            "outbounds"
        };
        assert!(
            document[node_list_key][0].get(retained_key).is_some(),
            "{format:?}"
        );
        assert_eq!(
            result.status,
            xform_core::ConversionStatus::Complete,
            "{format:?}"
        );
    }
}

#[test]
fn same_format_profile_generation_retains_native_group_fields() {
    let cases = [
        (
            r#"{"outbounds":[{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"s3cret"},{"type":"selector","tag":"Pool","outbounds":["Edge"],"interrupt_exist_connections":true}]}"#,
            Format::SingBox,
            "interrupt_exist_connections",
        ),
        (
            "proxies:\n  - name: Edge\n    type: trojan\n    server: example.org\n    port: 443\n    password: secret\nproxy-groups:\n  - name: Pool\n    type: select\n    proxies: [Edge]\n    hidden: true\n",
            Format::Mihomo,
            "hidden",
        ),
    ];

    for (input, format, retained_key) in cases {
        let target = TargetSpec {
            scope: ConversionScope::Profile,
            ..target(format)
        };
        let options = ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(format),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        };
        let result = convert(input, &target, &options).expect("profile conversion");
        let output = result
            .output
            .unwrap_or_else(|| panic!("{format:?} profile diagnostics: {:?}", result.diagnostics));
        let document: serde_json::Value = if format == Format::Mihomo {
            serde_json::to_value(
                serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&output.text).expect("Mihomo YAML"),
            )
            .expect("serialize YAML value")
        } else {
            serde_json::from_str(&output.text).expect("core JSON")
        };
        let groups_key = if format == Format::Mihomo {
            "proxy-groups"
        } else {
            "outbounds"
        };
        let group = document[groups_key]
            .as_array()
            .expect("group array")
            .iter()
            .find(|item| {
                item.get("tag").or_else(|| item.get("name")) == Some(&serde_json::json!("Pool"))
            })
            .expect("Pool group");
        assert!(group.get(retained_key).is_some(), "{format:?}");
        assert_eq!(
            result.status,
            xform_core::ConversionStatus::Complete,
            "{format:?}"
        );
    }
}

#[test]
fn cross_format_profile_generation_diagnoses_and_skips_native_node_fields() {
    let input = r#"{"outbounds":[{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"secret","multiplex":{"enabled":true}}]}"#;
    let target = TargetSpec {
        format: Format::Mihomo,
        scope: ConversionScope::Profile,
        ..target(Format::Mihomo)
    };
    let options = ConvertOptions {
        mode: ConversionMode::BestEffort,
        parse: ParseOptions {
            format_hint: Some(Format::SingBox),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };

    let result = convert(input, &target, &options).expect("profile conversion");
    let output = result.output.expect("best-effort profile output");
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&output.text).expect("Mihomo YAML");
    assert!(
        value["proxies"]
            .as_sequence()
            .expect("proxy list")
            .is_empty()
    );
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("node.extensions")
    }));
    assert_eq!(result.status, xform_core::ConversionStatus::Partial);
}

#[test]
fn profile_generation_excludes_dns_with_dangling_server_references() {
    let input = r#"{"outbounds":[{"type":"trojan","tag":"Edge","server":"example.org","server_port":443,"password":"secret"}],"dns":{"servers":[{"tag":"remote","address":"tls://1.1.1.1","detour":"Missing"}],"final":"remote"}}"#;
    let target = TargetSpec {
        format: Format::SingBox,
        scope: ConversionScope::Profile,
        ..target(Format::SingBox)
    };
    let options = ConvertOptions {
        mode: ConversionMode::BestEffort,
        parse: ParseOptions {
            format_hint: Some(Format::SingBox),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };

    let result = convert(input, &target, &options).expect("profile conversion");
    let output = result.output.expect("best-effort profile output");
    let value: serde_json::Value = serde_json::from_str(&output.text).expect("sing-box JSON");
    assert!(value.get("dns").is_none());
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::ReferenceDangling
            && diagnostic
                .field_path
                .as_deref()
                .is_some_and(|path| path.starts_with("dns."))
    }));
    assert_eq!(result.status, xform_core::ConversionStatus::Partial);
}

#[test]
fn roundtrip_compares_only_the_selected_generation_scope() {
    let input = "proxies:\n  - name: Edge\n    type: trojan\n    server: example.org\n    port: 443\n    password: s3cret\nrules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n";
    let result = roundtrip(input, &target(Format::Uri), &options()).expect("roundtrip");
    let comparison = result.comparison.expect("comparison after reparse");
    assert_eq!(
        comparison.result,
        xform_core::SemanticComparison::NormalizedEquivalent,
        "{comparison:?}"
    );
}

#[test]
fn roundtrip_ignores_dependencies_skipped_because_of_a_cycle() {
    let input = "proxies:\n  - name: Edge\n    type: trojan\n    server: example.org\n    port: 443\n    password: s3cret\n    dialer-proxy: Pool\nproxy-groups:\n  - name: Pool\n    type: select\n    proxies:\n      - Edge\n";
    let target = TargetSpec {
        scope: ConversionScope::Outbounds,
        ..target(Format::Mihomo)
    };
    let result = roundtrip(input, &target, &options()).expect("roundtrip");
    assert!(
        result
            .conversion
            .diagnostics
            .iter()
            .any(|item| { item.code == xform_core::DiagnosticCode::DependencyCycle })
    );
    assert_eq!(
        result.comparison.expect("comparison after reparse").result,
        xform_core::SemanticComparison::Equivalent
    );
}

#[test]
fn parses_an_explicit_partial_profile_without_inventing_nodes() {
    let parsed = parse_fragment(
        r#"{"route":{"final":"Proxy"}}"#,
        &ParseOptions {
            format_hint: Some(Format::SingBox),
            ..ParseOptions::default()
        },
    )
    .expect("partial profile");
    assert!(matches!(parsed.partial.nodes, xform_core::Section::Absent));
}

#[test]
fn converts_mihomo_rule_fragments_without_a_proxy_profile() {
    let input = "rules:\n  - DOMAIN-SUFFIX,example.org,DIRECT\n  - MATCH,REJECT\n";
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let options = ConvertOptions {
        parse: ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
        ..options()
    };

    let result = convert(input, &target, &options).expect("rule fragment conversion");
    let output = result.output.expect("generated Mihomo rule fragment");
    assert!(output.text.contains("DOMAIN-SUFFIX,example.org,DIRECT"));
    assert!(output.text.contains("MATCH,REJECT"));
    assert_eq!(result.status, xform_core::ConversionStatus::Complete);
    assert!(result.config.nodes.is_empty());
    assert_eq!(result.config.rules.rules.len(), 2);

    let roundtrip = roundtrip(input, &target, &options).expect("rule fragment roundtrip");
    assert_eq!(
        roundtrip.comparison.expect("semantic comparison").result,
        xform_core::SemanticComparison::Equivalent
    );
}

#[test]
fn mihomo_no_resolve_option_survives_its_fragment_roundtrip() {
    let input = "rules:\n  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve\n";
    let mihomo_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let no_resolve_options = ConvertOptions {
        mode: ConversionMode::Strict,
        parse: ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };
    let converted = convert(input, &mihomo_target, &no_resolve_options).expect("no-resolve rule");
    assert!(
        converted
            .output
            .as_ref()
            .unwrap()
            .text
            .contains("IP-CIDR,192.0.2.0/24,DIRECT,no-resolve")
    );
    let roundtripped =
        roundtrip(input, &mihomo_target, &no_resolve_options).expect("no-resolve roundtrip");
    assert!(matches!(
        roundtripped.comparison.expect("semantic comparison").result,
        xform_core::SemanticComparison::Equivalent
            | xform_core::SemanticComparison::NormalizedEquivalent
    ));

    let xray_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Xray)
    };
    let cross_format = convert(
        input,
        &xray_target,
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::Mihomo),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("unsupported cross-format no-resolve rule");
    assert!(cross_format.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("rules[0]")
    }));
}

#[test]
fn mihomo_src_option_is_mapped_to_distinct_source_ip_matchers() {
    let input = "rules:\n  - IP-CIDR,192.0.2.0/24,DIRECT,src\n  - GEOIP,CN,DIRECT,src\n";
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let options = ConvertOptions {
        mode: ConversionMode::Strict,
        parse: ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };
    let converted = convert(input, &target, &options).expect("source IP rules");
    let output = converted.output.expect("source IP output");
    assert!(output.text.contains("SRC-IP-CIDR,192.0.2.0/24,DIRECT"));
    assert!(output.text.contains("SRC-GEOIP,CN,DIRECT"));
    let roundtripped = roundtrip(input, &target, &options).expect("source IP roundtrip");
    assert!(matches!(
        roundtripped.comparison.expect("semantic comparison").result,
        xform_core::SemanticComparison::Equivalent
            | xform_core::SemanticComparison::NormalizedEquivalent
    ));
}

#[test]
fn parses_and_emits_mihomo_nested_routing_expressions() {
    let input = "rules:\n  - AND,((DOMAIN,example.org),(NETWORK,udp)),DIRECT\n  - NOT,((GEOIP,CN)),REJECT\n";
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let options = ConvertOptions {
        mode: ConversionMode::Strict,
        parse: ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
        max_output_bytes: None,
    };

    let result = convert(input, &target, &options).expect("composite rule conversion");
    let output = result.output.expect("composite rules are supported");
    assert!(
        output
            .text
            .contains("AND,((DOMAIN,example.org),(NETWORK,udp)),DIRECT")
    );
    assert!(output.text.contains("NOT,((GEOIP,CN)),REJECT"));
    let comparison = roundtrip(input, &target, &options)
        .expect("composite rule roundtrip")
        .comparison
        .expect("semantic comparison");
    assert_eq!(
        comparison.result,
        xform_core::SemanticComparison::Equivalent,
        "{comparison:?}"
    );
}

#[test]
fn mihomo_rule_fragments_allow_external_routes_in_strict_fragment_scope() {
    let input = "rules:\n  - DOMAIN-SUFFIX,example.org,Proxy\n";
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let parse = ParseOptions {
        format_hint: Some(Format::Mihomo),
        ..ParseOptions::default()
    };
    let best_effort = convert(
        input,
        &target,
        &ConvertOptions {
            parse: parse.clone(),
            ..options()
        },
    )
    .expect("best-effort rule fragment");
    assert!(best_effort.output.is_some());
    assert_eq!(best_effort.status, xform_core::ConversionStatus::Complete);
    assert!(
        best_effort
            .output
            .as_ref()
            .unwrap()
            .text
            .contains("DOMAIN-SUFFIX,example.org,Proxy")
    );

    let strict = convert(
        input,
        &target,
        &ConvertOptions {
            mode: ConversionMode::Strict,
            parse,
            max_output_bytes: None,
        },
    )
    .expect("strict rule fragment");
    assert!(strict.output.is_some());
    assert!(
        strict
            .output
            .unwrap()
            .text
            .contains("DOMAIN-SUFFIX,example.org,Proxy")
    );
}

#[test]
fn best_effort_rule_fragments_skip_only_unrepresentable_matchers() {
    let mut config = xform_core::UnifiedConfig::default();
    config.rules.rules = vec![
        xform_core::Rule {
            id: "complex".to_owned(),
            expression: xform_core::RuleExpr::Match(xform_core::Matcher::Protocol(vec![
                "tcp".to_owned(),
            ])),
            action: xform_core::RuleAction::Route(xform_core::TargetRef::Builtin(
                "DIRECT".to_owned(),
            )),
            no_resolve: false,
            continue_matching: false,
            extensions: Default::default(),
            provenance: Vec::new(),
        },
        xform_core::Rule {
            id: "simple".to_owned(),
            expression: xform_core::RuleExpr::Match(xform_core::Matcher::DomainSuffix(vec![
                "simple.example".to_owned(),
            ])),
            action: xform_core::RuleAction::Route(xform_core::TargetRef::Builtin(
                "DIRECT".to_owned(),
            )),
            no_resolve: false,
            continue_matching: false,
            extensions: Default::default(),
            provenance: Vec::new(),
        },
    ];
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };

    let result = generate(&config, &target, &options()).expect("best-effort generation");
    let output = result.output.expect("representable rule was emitted");
    assert!(output.text.contains("DOMAIN-SUFFIX,simple.example,DIRECT"));
    assert!(!output.text.contains("complex.example"));
    assert_eq!(result.status, xform_core::ConversionStatus::Partial);
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("rules[0]")
    }));
}

#[test]
fn xray_routing_rules_roundtrip_and_convert_to_mihomo_fragments() {
    let input = r#"{
      "routing": {
        "rules": [{
          "type": "field",
          "domain": ["full:example.org", "geosite:cn", "plain.example"],
          "network": "tcp,udp",
          "outboundTag": "DIRECT"
        }]
      }
    }"#;
    let parse = ParseOptions {
        format_hint: Some(Format::Xray),
        ..ParseOptions::default()
    };
    let xray_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Xray)
    };
    let same_format = roundtrip(
        input,
        &xray_target,
        &ConvertOptions {
            mode: ConversionMode::Strict,
            parse: parse.clone(),
            max_output_bytes: None,
        },
    )
    .expect("Xray fragment roundtrip");
    assert_eq!(
        same_format.comparison.expect("semantic comparison").result,
        xform_core::SemanticComparison::Equivalent
    );

    let mihomo_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let converted = convert(
        input,
        &mihomo_target,
        &ConvertOptions { parse, ..options() },
    )
    .expect("Xray to Mihomo routing fragment");
    let output = converted.output.expect("generated Mihomo rules");
    assert!(output.text.contains("OR,"));
    assert!(output.text.contains("GEOSITE,cn"));
    assert!(output.text.contains("DOMAIN,example.org"));
    assert!(output.text.contains("DOMAIN-KEYWORD,plain.example"));
    assert!(output.text.contains("NETWORK,tcp"));
    assert!(output.text.contains("NETWORK,udp"));
}

#[test]
fn strict_routing_fragments_allow_unbound_external_outbound_tags() {
    let input = r#"{"routing":{"rules":[{"domain":["domain:example.org"],"outboundTag":"provided-by-host"}]}}"#;
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let converted = convert(
        input,
        &target,
        &ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        },
    )
    .expect("fragment with host-provided route");
    assert_eq!(converted.status, xform_core::ConversionStatus::Complete);
    assert!(converted.output.unwrap().text.contains("provided-by-host"));
    let roundtripped = roundtrip(
        input,
        &target,
        &ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        },
    )
    .expect("external-route fragment roundtrip");
    assert!(matches!(
        roundtripped.comparison.expect("semantic comparison").result,
        xform_core::SemanticComparison::Equivalent
            | xform_core::SemanticComparison::NormalizedEquivalent
    ));
}

#[test]
fn xray_source_ip_is_preserved_without_becoming_a_destination_ip_matcher() {
    let input = r#"{"routing":{"rules":[{"sourceIP":["192.0.2.0/24"],"outboundTag":"DIRECT"},{"sourceIP":["geoip:private"],"outboundTag":"DIRECT"}]}}"#;
    let parsed = parse_fragment(
        input,
        &ParseOptions {
            format_hint: Some(Format::Xray),
            ..ParseOptions::default()
        },
    )
    .expect("Xray sourceIP rule");
    let config = xform_core::merge(
        &[xform_core::ConfigLayer::from(parsed.partial)],
        &xform_core::MergePolicy::default(),
    )
    .expect("merged Xray rules")
    .config;
    assert!(matches!(
        config.rules.rules[0].expression,
        xform_core::RuleExpr::Match(xform_core::Matcher::SourceIp(_))
    ));
    assert!(matches!(
        config.rules.rules[1].expression,
        xform_core::RuleExpr::Match(xform_core::Matcher::SourceGeoIp(_))
    ));
    assert!(
        !config.rules.rules[0]
            .extensions
            .contains_key("xray.field.sourceIP")
    );

    let xray_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Xray)
    };
    let converted = convert(input, &xray_target, &options()).expect("same-format Xray fragment");
    assert!(converted.output.unwrap().text.contains("sourceIP"));

    let mihomo_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let converted = convert(
        input,
        &mihomo_target,
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("cross-format fragment");
    assert!(converted.output.is_some());
    let output = converted.output.unwrap().text;
    assert!(output.contains("SRC-IP-CIDR,192.0.2.0/24,DIRECT"));
    assert!(output.contains("SRC-GEOIP,private,DIRECT"));
}

#[test]
fn xray_balancer_actions_keep_their_native_field() {
    let input =
        r#"{"routing":{"rules":[{"domain":["domain:example.org"],"balancerTag":"pool-a"}]}}"#;
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Xray)
    };
    let converted = convert(
        input,
        &target,
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("Xray balancer rule");
    let output = converted.output.expect("generated Xray fragment");
    assert!(output.text.contains("\"balancerTag\": \"pool-a\""));
    assert!(!output.text.contains("\"outboundTag\""));
}

#[test]
fn xray_routing_metadata_is_retained_and_cross_format_loss_is_reported() {
    let input = r#"{"routing":{"domainStrategy":"IPOnDemand","rules":[{"domain":["domain:example.org"],"outboundTag":"DIRECT"}]}}"#;
    let xray_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Xray)
    };
    let xray = convert(
        input,
        &xray_target,
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("Xray routing metadata");
    assert!(
        xray.output
            .unwrap()
            .text
            .contains("\"domainStrategy\": \"IPOnDemand\"")
    );

    let mihomo_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let mihomo = convert(
        input,
        &mihomo_target,
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("cross-format routing metadata");
    assert!(mihomo.output.is_some());
    assert!(mihomo.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("routing.domainStrategy")
    }));
}

#[test]
fn sing_box_route_fragment_roundtrips_logical_matchers_and_final_outbound() {
    let input = r#"{
      "route": {
        "rules": [{
          "domain": ["example.org"],
          "domain_suffix": ["example.net"],
          "ip_cidr": ["192.0.2.0/24"],
          "source_ip_cidr": ["198.51.100.0/24"],
          "port": [443],
          "port_range": ["1000:2000"],
          "action": "route",
          "outbound": "edge"
        }],
        "final": "fallback"
      }
    }"#;
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::SingBox)
    };
    let roundtripped = roundtrip(
        input,
        &target,
        &ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        },
    )
    .expect("sing-box routing fragment roundtrip");
    assert!(roundtripped.conversion.output.is_some());
    assert!(matches!(
        roundtripped.comparison.expect("semantic comparison").result,
        xform_core::SemanticComparison::Equivalent
            | xform_core::SemanticComparison::NormalizedEquivalent
    ));
    let output = roundtripped.conversion.output.unwrap().text;
    assert!(output.contains("\"final\": \"fallback\""));
    assert!(output.contains("\"type\": \"logical\""));
    assert!(output.contains("\"port_range\""));
    assert!(output.contains("1000:2000"));
}

#[test]
fn sing_box_source_ip_rules_convert_as_source_matchers() {
    let input = r#"{"route":{"rules":[
      {"domain":["example.org"],"source_ip_cidr":["192.0.2.0/24"],"action":"route","outbound":"edge"},
      {"source_geoip":["private"],"action":"route","outbound":"edge"}
    ],"final":"fallback"}}"#;
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::Mihomo)
    };
    let converted = convert(
        input,
        &target,
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("sing-box to Mihomo routing rules");
    let output = converted.output.expect("Mihomo rules").text;
    assert!(output.contains("SRC-IP-CIDR,192.0.2.0/24"));
    assert!(output.contains("SRC-GEOIP,private"));
    assert!(!output.contains("- IP-CIDR,192.0.2.0/24"));
}

#[test]
fn xray_bounded_port_ranges_map_to_sing_box_and_roundtrip() {
    let input = r#"{"routing":{"rules":[{"port":"1000-2000","outboundTag":"edge"}]}}"#;
    let target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::SingBox)
    };
    let roundtripped = roundtrip(
        input,
        &target,
        &ConvertOptions {
            mode: ConversionMode::Strict,
            parse: ParseOptions {
                format_hint: Some(Format::Xray),
                ..ParseOptions::default()
            },
            max_output_bytes: None,
        },
    )
    .expect("Xray to sing-box port range roundtrip");
    let output = roundtripped
        .conversion
        .output
        .expect("sing-box route fragment")
        .text;
    assert!(output.contains("\"port_range\""));
    assert!(output.contains("1000:2000"));
    assert!(matches!(
        roundtripped.comparison.expect("semantic comparison").result,
        xform_core::SemanticComparison::Equivalent
            | xform_core::SemanticComparison::NormalizedEquivalent
    ));
}

#[test]
fn sing_box_route_metadata_and_unmodeled_action_fields_are_retained() {
    let input = r#"{"route":{"auto_detect_interface":true,"rules":[
      {"domain":["example.org"],"action":"reject","method":"drop","no_drop":true}
    ]}}"#;
    let sing_box_target = TargetSpec {
        scope: ConversionScope::Fragment,
        ..target(Format::SingBox)
    };
    let native = convert(
        input,
        &sing_box_target,
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("native route action roundtrip");
    let output = native
        .output
        .unwrap_or_else(|| panic!("sing-box fragment diagnostics: {:?}", native.diagnostics))
        .text;
    assert!(output.contains("\"auto_detect_interface\": true"));
    assert!(output.contains("\"no_drop\": true"));

    let mihomo = convert(
        input,
        &TargetSpec {
            scope: ConversionScope::Fragment,
            ..target(Format::Mihomo)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("best-effort cross-format conversion");
    assert!(mihomo.output.is_some());
    assert!(mihomo.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("route.auto_detect_interface")
    }));
    assert!(mihomo.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
            && diagnostic.field_path.as_deref() == Some("rules[0]")
    }));
}

#[test]
fn sing_box_non_route_actions_keep_their_native_action_types() {
    let input = r#"{"route":{"rules":[
      {"domain":["example.org"],"action":"sniff","sniffer":["tls"]},
      {"protocol":["dns"],"action":"hijack-dns"},
      {"domain_suffix":["example.net"],"action":"resolve","server":""}
    ]}}"#;
    let converted = convert(
        input,
        &TargetSpec {
            scope: ConversionScope::Fragment,
            ..target(Format::SingBox)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("sing-box native rule actions");
    let output = converted.output.expect("sing-box route fragment").text;
    assert!(output.contains("\"action\": \"sniff\""));
    assert!(output.contains("\"action\": \"hijack-dns\""));
    assert!(output.contains("\"action\": \"resolve\""));
    assert!(output.contains("\"server\": \"\""));
    assert!(!output.contains("\"outbound\""));
}

#[test]
fn sing_box_private_matcher_and_port_range_are_not_falsely_converted() {
    let input = r#"{"route":{"rules":[
      {"port_range":["1000:"],"action":"route","outbound":"edge"},
      {"ip_is_private":true,"action":"route","outbound":"edge"}
    ]}}"#;
    let converted = convert(
        input,
        &TargetSpec {
            scope: ConversionScope::Fragment,
            ..target(Format::Mihomo)
        },
        &ConvertOptions {
            parse: ParseOptions {
                format_hint: Some(Format::SingBox),
                ..ParseOptions::default()
            },
            ..options()
        },
    )
    .expect("best-effort range conversion");
    assert!(
        converted
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.code == xform_core::DiagnosticCode::FieldUnrepresentable
                    && diagnostic
                        .field_path
                        .as_deref()
                        .is_some_and(|path| path.starts_with("rules["))
            })
            .count()
            >= 2
    );
}

#[test]
fn base64_uri_subscription_is_detected_and_decoded() {
    let wrapped = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        "trojan://s3cret@example.org:443#Edge",
    );
    assert_eq!(detect(&wrapped).format, Some(Format::Uri));
    let parsed = parse_fragment(&wrapped, &ParseOptions::default()).expect("subscription");
    match parsed.partial.nodes {
        xform_core::Section::Present(nodes) => assert_eq!(nodes.len(), 1),
        _ => panic!("decoded nodes were expected"),
    }
}
