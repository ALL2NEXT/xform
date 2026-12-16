# Rust implementation report

This report describes the code currently in the repository. It does not claim completion of the full migration target. Version: `0.4.0-alpha.1`.

## Project layout

- `crates/xform-core`: strong IR, diagnostics, bounded input parsing, merge and reference binding, four format adapters, public conversion API.
- `crates/xform-wasm`: wasm-bindgen exports `invoke` (JSON string) and `invoke_value` (structured JavaScript values).
- `crates/xform-ffi`: UniFFI `invoke(String) -> String` bridge.
- `目标.md`: user-provided migration requirements; kept unchanged.
- TypeScript 0.3.0 sources and tests remain the migration baseline and compatibility reference.

## Implemented coverage

| Input / output adapter | Current executable mapping |
| --- | --- |
| URI / Base64 URI list | Decode and encode Shadowsocks, VMess, VLESS, Trojan, SOCKS, HTTP(S), AnyTLS, Hysteria2, and TUIC URI forms. |
| Xray | Decode and encode Shadowsocks, VMess, VLESS, Trojan, SOCKS, and HTTP outbounds; limited `Profile` output with basic SOCKS/HTTP inbounds and same-format top-level/native fields; decode and emit supported `routing.rules` entries as standalone JSON `Fragment`, preserving Xray-only match fields and actions for same-format generation. |
| sing-box | Decode and encode the nine listed node protocols; limited outbound policy groups; `Profile` output for nodes/groups/routes/basic DNS and SOCKS/HTTP/mixed inbounds, with same-format top-level, node, group, DNS, and inbound extensions; DNS rules cover route-to-server, reject, and predefined actions when their matchers are modeled; decode and emit supported route-rule fragments with logical expressions, native actions, `route.final`, and same-format route metadata. |
| Mihomo | Decode and encode the nine listed node protocols; limited proxy groups; `Profile` output for nodes/groups/rules, nameserver DNS and selected global settings, with same-format top-level, node, group, and DNS extensions; scalar `nameserver-policy` entries map exact domains and `+.` suffixes to DNS rules. Other policy patterns and array values remain same-format raw extensions. Decode and emit a matcher/action subset, including nested AND/OR/NOT, as standalone `Fragment` rule YAML. |

The DNS subset follows the current [sing-box DNS configuration](https://sing-box.sagernet.org/configuration/dns/), [sing-box DNS rule actions](https://sing-box.sagernet.org/configuration/dns/rule_action/), and [Mihomo DNS configuration](https://wiki.metacubex.one/en/config/dns/). Mihomo's multiple default nameservers are not collapsed into sing-box's single `final` server; the dependent DNS section is excluded for that conversion. Full resolver settings and DNS rule semantics remain incomplete.

The shared IR models TCP, WebSocket, gRPC, HTTP/XHTTP, HTTP Upgrade, KCP, and QUIC transports; TLS, Reality, dial options, policy groups, a rule AST, DNS, inbounds, global options, extensions, and provenance. Representation in the IR does not imply that every adapter can parse or emit the field. The generator skips unsafe or unsupported projections with structured diagnostics. WireGuard, OpenVPN, provider/resource fetching, and external rule-set downloads are not implemented in Rust.

The public API includes detection, single and batch parse, conversion, batch conversion, generation, validation, analysis, semantic comparison, text roundtrip, adapter protocol/scope capability queries, supported-format/protocol lists, and a JSON invocation bridge. Version, client, and build-feature capability evidence is explicitly reported as unknown; no version is claimed as verified. Input byte, batch fragment, node, field-report, diagnostic, YAML expansion, structural depth, and output size budgets are enforced in the implemented paths. A Node smoke script loads the generated wasm-bindgen module and calls both exported entry points.

Generated node, group, and profile text is decoded and merged again for semantic comparison. Node protocol, transport, security, dial, group, and basic inbound values receive partial leaf-path field audit; profile extension values are checked for exact same-format retention. Audit diagnostics and field reports contain paths/statuses but not credential values. `Profile` scope combines supported node, group, route, DNS, Mihomo global, and basic Xray/sing-box inbound projections. Xray's unmodeled top-level sections and Mihomo listeners/providers/tun and similar sections are retained as same-format raw extensions. Unmodeled native node/group/inbound fields are retained and emitted only by the original adapter; a cross-format attempt diagnoses and skips the affected field. The profile tests cover sing-box nodes/routes/DNS/inbounds, Mihomo groups/rules/DNS/globals, Xray-to-sing-box SOCKS inbound mapping, the strict Android-style composition of a SOCKS inbound + DNS + URI node + routing rule, and same-format native sections for all three core formats. Advanced inbound settings and RuleSet generation, Xray DNS mapping, full DNS rule semantics, and full profile cross-core mapping remain incomplete.

Mihomo `Fragment` scope emits domain, source/destination IP, GeoIP/GeoSite, rule-set, port, network, inbound-name, MATCH, and nested AND/OR/NOT routing rules with route or REJECT actions, preserving `src` and target-IP `no-resolve` options, based on the [Mihomo routing-rule syntax](https://github.com/MetaCubeX/Meta-Docs/blob/main/docs/config/rules/index.en.md). Xray `Fragment` scope supports common `routing.rules` match fields and `outboundTag`; `sourceIP` has distinct `SourceIp` and `SourceGeoIp` matchers and is not conflated with destination `ip`. Sing-box `Fragment` scope models the documented [route-rule](https://sing-box.sagernet.org/configuration/route/rule/) domain/source/destination IP, port, network, protocol, inbound, and rule-set matchers; AND/OR/invert logic; [route actions](https://sing-box.sagernet.org/configuration/route/rule_action/) for route, reject, sniff, hijack-DNS, and resolve; `route.final`; and same-format route metadata. Finite port ranges normalize across separators when converting; open-ended sing-box ranges remain native and are skipped for targets without an equivalent. Sing-box-only fields are retained for same-format output; cross-format generation skips rules with unsupported matchers or actions and reports lost route metadata. Xray-only fields such as `localIP`, `localPort`, `balancerTag`, `domainStrategy`, scripts, and balancers are preserved for Xray output but remain semantically opaque to cross-format generation. Unsupported matcher variants and AST entries are diagnosed and skipped in best-effort cross-format conversion. Missing route labels are retained as external references for host composition; strict mode rejects unrepresentable rules. Fragment rules receive semantic roundtrip comparison but do not yet have per-field audit reports.

The 4×4 format matrix test uses a synthetic Trojan sample. A second matrix exercises all nine URI protocols against all four output adapters, reparsing every supported output; Xray intentionally rejects the three protocols outside its adapter subset. These tests are not exhaustive field-level or real-core validation. The Rust core and bindings contain no async runtime, filesystem, or socket dependencies. Credentials still appear in IR and output strings and must not be written to logs.

## Not yet delivered

- Full Profile cross-core equivalence and complete same-format roundtrip for partially modeled source objects. The current Profile generator composes supported typed sections and preserves same-format raw/native extension values, but it does not model every section internally. URI `Profile` scope carries only URI nodes. Fragment generation currently covers only the Xray, sing-box, and Mihomo routing subsets described above; DNS, inbound, policy-group, RuleSet, and other fragment types remain incomplete.
- Full DNS, advanced inbound, global, policy-rule and RuleSet mapping and generation across adapters; the limited Mihomo rule fragment and supported Profile projection do not cover complete routing/DNS semantics.
- Core-version-specific and client-version-specific capability tables, with verified historical compatibility rules.
- Complete field-level audit coverage for every modeled section, and migration compatibility coverage from TypeScript.
- Real sing-box, Xray, and Mihomo configuration validation; client import tests; performance and memory benchmarks.
- Execution of the `wasm-bindgen-test` custom runner on Linux. Both WASM test functions compile; the Windows runner failed before executing them because its temporary JavaScript contained an unescaped drive path. The generated-module Node smoke test passed on Windows for JSON, structured JavaScript, capability queries, and Xray/Mihomo rule fragments.
- Kotlin/Swift host compilation and invocation tests for generated UniFFI bindings.
- Cross-platform native build and interoperability evidence.

No core or client version is marked as verified by the Rust alpha. `TargetSpec` can carry version/client information, but the implementation currently does not use a validated compatibility matrix to select format behavior.

## Validation run

The following commands were run on Windows using `stable-x86_64-pc-windows-msvc`:

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed after the DNS rule changes. |
| `cargo check --workspace --locked` | Passed after the DNS model changes. |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Passed. |
| `cargo test --workspace --locked` | The last full workspace run passed 67 native tests before the current DNS changes; it has not been rerun after them. The WASM-only tests compile separately and are not executed by this native run. |
| Targeted DNS and semantic comparison tests | The current `conversion_matrix` target passed 43 tests and `semantic_comparison` passed 6 tests. |
| Existing TypeScript `pnpm test` | 137 passed, 0 failed, 2 browser tests skipped because Chromium/WebKit were not configured in the earlier baseline run. |
| WASM compile/release build and Node smoke | WASM tests compile. Release build, `wasm-bindgen`, and Node smoke passed for JSON and structured JavaScript exports, capability queries, sing-box Profile generation with a typed SOCKS inbound, and Xray/Mihomo/sing-box rule fragments. The `wasm-bindgen-test` runner did not execute on Windows due to a generated Node script path-escaping error; the configured Linux runtime job has not run in this workspace. |
| UniFFI release build and binding generation | Windows release DLL built; Kotlin and Swift bindings generated. Automatic `ktlint` and `swift-format` were unavailable. Kotlin/Swift host compile and invocation remain unverified. |
| Real-core interoperability, benchmarks, client compatibility | Not verified. No Rust core or client version is marked verified. |

Native Rust validation was run on Windows. Linux CI is configured for WASM runtime tests and Kotlin/Swift binding generation; Windows and macOS CI jobs are configured for workspace check, lint, and tests. Those hosted jobs have not run from this local workspace.

Measured uncompressed release artifacts after typed inbound generation on this Windows build: raw WASM 2,406,530 bytes; wasm-bindgen output WASM 1,859,792 bytes plus 14,397-byte JavaScript glue; `xform_ffi.dll` 2,343,424 bytes. These sizes are not minified, wasm-opt optimized, or gzip-compressed. Generated Kotlin bindings were 42,844 bytes; the Swift module and headers totaled 40,701 bytes. UniFFI remains a `String -> String` JSON bridge, so the Kotlin/Swift schema did not change; generated files remain under ignored `.check/` output and CI regenerates them.

This report is intentionally conservative. Update the results and feature boundaries only when the corresponding build or test has actually run.
