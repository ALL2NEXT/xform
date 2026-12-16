# References and binding

The IR uses `TargetRef` for route targets, group members, defaults, DNS detours, and related relationships. A reference may be a node, group, builtin, unresolved label, or external label.

Parsers can initially record a label without knowing which layer will provide its target. After merging, the binding pass resolves matching node/group labels and emits dangling, ambiguous, or dependency-cycle diagnostics. Generators validate that references required by a complete profile can be emitted.

Routing fragments have a narrower composition contract: supported Xray, sing-box, and Mihomo fragments may retain an external route label so a host can combine the fragment with separately supplied outbounds. This does not make the fragment a complete profile. Strict profile generation rejects unclosed references; best-effort generation skips affected objects and reports the loss.

The Rust implementation does not fetch external resources. Rule-set URLs and other resource identifiers are data only; see [resource mapping](resource-mapping.md).

See [`TargetRef`](../crates/xform-core/src/model.rs), the [binding pass](../crates/xform-core/src/engine/merge.rs), and [reference tests](../crates/xform-core/tests/reference_binding.rs).
