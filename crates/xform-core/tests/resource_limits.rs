use std::fmt::Write;
use xform_core::{Format, ParseOptions, detect, parse_fragment};

#[test]
fn node_count_budget_is_enforced() {
    let input = "trojan://a@a.example:443#A\ntrojan://b@b.example:443#B";
    let result = parse_fragment(
        input,
        &ParseOptions {
            format_hint: Some(Format::Uri),
            max_nodes: Some(1),
            ..ParseOptions::default()
        },
    );
    assert!(matches!(
        result,
        Err(xform_core::XformError::InputLimitExceeded)
    ));
}

#[test]
fn nested_sing_box_route_rules_count_toward_item_budget() {
    let input = r#"{"route":{"rules":[{
      "type":"logical",
      "mode":"and",
      "rules":[{"domain":["example.org"]},{"network":["tcp"]}],
      "action":"route",
      "outbound":"edge"
    }]}}"#;
    let result = parse_fragment(
        input,
        &ParseOptions {
            format_hint: Some(Format::SingBox),
            max_nodes: Some(2),
            ..ParseOptions::default()
        },
    );
    assert!(matches!(
        result,
        Err(xform_core::XformError::InputLimitExceeded)
    ));
}

#[test]
fn diagnostic_budget_caps_repeated_unsupported_nodes() {
    let mut input = String::from("proxies:\n");
    for index in 0..12 {
        let _ = writeln!(
            input,
            "  - name: P{index}\n    type: unsupported-{index}\n    server: edge.example\n    port: 443"
        );
    }
    let result = parse_fragment(
        &input,
        &ParseOptions {
            format_hint: Some(Format::Mihomo),
            max_diagnostics: Some(3),
            ..ParseOptions::default()
        },
    )
    .expect("partial import");
    assert_eq!(result.diagnostics.len(), 3);
    assert_eq!(
        result.diagnostics.last().unwrap().code,
        xform_core::DiagnosticCode::DecodeLimitExceeded
    );
}

#[test]
fn yaml_alias_expansion_is_bounded() {
    let mut input = String::from("a0: &a0 [x]\n");
    for index in 1..=18 {
        let previous = index - 1;
        let _ = writeln!(input, "a{index}: &a{index} [*a{previous}, *a{previous}]");
    }
    let result = parse_fragment(
        &input,
        &ParseOptions {
            format_hint: Some(Format::Mihomo),
            ..ParseOptions::default()
        },
    );
    assert!(matches!(result, Err(xform_core::XformError::Parse)));
}

#[test]
fn format_detection_rejects_oversized_input_before_parsing() {
    let input = "x".repeat(2 * 1024 * 1024 + 1);
    let result = detect(&input);
    assert_eq!(result.format, None);
    assert_eq!(
        result.diagnostics[0].code,
        xform_core::DiagnosticCode::DecodeLimitExceeded
    );
}
