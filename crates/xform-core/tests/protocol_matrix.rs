use xform_core::{
    ConversionMode, ConversionScope, ConvertOptions, Format, ParseOptions, TargetSpec, convert,
    parse_fragment,
};

const VMESS: &str = "vmess://eyJhZGQiOiJlZGdlLmV4YW1wbGUiLCJwb3J0IjoiNDQzIiwiaWQiOiIxMTExMTExMS0yMjIyLTQzMzMtODQ0NC01NTU1NTU1NTU1NTUiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6InRjcCIsInBzIjoiRWRnZSJ9";

const CASES: [(&str, &str); 9] = [
    (
        "shadowsocks",
        "ss://aes-128-gcm:secret@edge.example:443#Edge",
    ),
    ("vmess", VMESS),
    (
        "vless",
        "vless://11111111-2222-4333-8444-555555555555@edge.example:443?encryption=none#Edge",
    ),
    ("trojan", "trojan://secret@edge.example:443#Edge"),
    ("socks", "socks5://user:secret@edge.example:1080#Edge"),
    ("http", "http://user:secret@edge.example:8080#Edge"),
    ("anytls", "anytls://secret@edge.example:443#Edge"),
    ("hysteria2", "hysteria2://secret@edge.example:443#Edge"),
    (
        "tuic",
        "tuic://11111111-2222-4333-8444-555555555555:secret@edge.example:443?congestion_control=bbr#Edge",
    ),
];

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
fn supported_protocols_encode_and_reparse_across_the_format_matrix() {
    for (protocol, input) in CASES {
        for format in Format::ALL {
            let options = ConvertOptions {
                mode: ConversionMode::Strict,
                parse: ParseOptions {
                    format_hint: Some(Format::Uri),
                    ..ParseOptions::default()
                },
                ..ConvertOptions::default()
            };
            let result = convert(input, &target(format), &options)
                .unwrap_or_else(|error| panic!("{protocol} to {format:?}: {error}"));
            let target_supports_protocol = format != Format::Xray
                || matches!(
                    protocol,
                    "shadowsocks" | "vmess" | "vless" | "trojan" | "socks" | "http"
                );
            if !target_supports_protocol {
                assert!(
                    result.output.is_none(),
                    "{protocol} unexpectedly encoded for {format:?}"
                );
                continue;
            }

            let output = result
                .output
                .unwrap_or_else(|| panic!("{protocol} to {format:?}: {:?}", result.diagnostics));
            let decoded = parse_fragment(
                &output.text,
                &ParseOptions {
                    format_hint: Some(format),
                    ..ParseOptions::default()
                },
            )
            .unwrap_or_else(|error| panic!("reparse {protocol} from {format:?}: {error}"));
            let xform_core::Section::Present(nodes) = decoded.partial.nodes else {
                panic!("{protocol} from {format:?} did not produce a node");
            };
            assert_eq!(nodes.len(), 1, "{protocol} from {format:?}");
        }
    }
}
