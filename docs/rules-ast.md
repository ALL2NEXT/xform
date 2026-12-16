# Rules AST

Rules use `RuleExpr` rather than retaining only a format's serialized rule object. The current expression tree has match, all, any, and not nodes. Matchers include domains, IP CIDRs, source IP, GeoIP/GeoSite, ports, network, protocol, inbound names, and RuleSet names. Actions include route, reject, sniff, DNS hijack, DNS resolve, and opaque native values.

The implemented format subsets differ:

- Mihomo fragments support the documented matcher/action subset, including nested AND/OR/NOT and `no-resolve`/source options.
- Xray fragments support common `routing.rules` fields and outbound tags. `sourceIP` remains distinct from destination IP; Xray-only fields and actions are retained for same-format generation where modeled as native metadata.
- sing-box fragments support a route-rule subset, logical expressions, selected native actions, `route.final`, and same-format route metadata.

Profile generation reuses these subsets where the target adapter supports them. It diagnoses and skips unsupported rules. Full parity across formats, DNS rules, policy rules, RuleSet mapping, and per-field audit for every matcher/action are not implemented. External route labels are allowed only in fragment composition, not treated as verified profile targets.

See [`RuleExpr`, `Matcher`, and `RuleAction`](../crates/xform-core/src/model.rs), the [Xray adapter](../crates/xform-core/src/formats/xray_routing.rs), the [sing-box adapter](../crates/xform-core/src/formats/sing_box_route.rs), and the [Mihomo adapter](../crates/xform-core/src/formats/mihomo.rs).
