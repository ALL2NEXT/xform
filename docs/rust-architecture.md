# Rust architecture

This document describes the 0.4.0-alpha.1 Rust workspace. It is the architecture of the migration work in progress; the TypeScript 0.3.0 reference implementation remains in the repository.

## Workspace

```text
crates/
  xform-core/   model, diagnostics, merge engine, adapters, synchronous API
  xform-wasm/   wasm-bindgen JSON and structured JavaScript entry points
  xform-ffi/    UniFFI JSON entry point
```

The dependency direction is one way:

```text
xform-wasm ─┐
            ├──> xform-core ──> model / diagnostics / format adapters
xform-ffi ──┘                  └─> merge engine
```

Bindings only call the core. The core has no async runtime, host filesystem, socket, or network API. Its external crates provide parsing, serialization, Base64, URL handling, and errors. Format adapters consume source text into their format-specific partial model and write output directly; no other proxy format acts as an intermediate representation.

## Conversion path

1. Detect a URI list, Base64-wrapped URI list, or JSON/YAML signature within input and structural budgets.
2. Decode a single source to `PartialConfig`, preserving `Absent`, `Present`, and `ExplicitNull` section states, provenance, and decode diagnostics.
3. Merge partial sources with section-aware policies. Bind group, rule, DNS, and detour references after all layers are present.
4. Validate the requested scope and target projection. Best-effort mode removes invalid items and dependent references with diagnostics; strict mode rejects warning or error results.
5. Encode the supported node or outbound projection, a limited full-profile projection, or the supported Xray/sing-box/Mihomo routing fragment, then parse the generated text for semantic roundtrip comparison.

The public `FormatAdapter` contract is in `formats/contract.rs`; URI, Xray, sing-box, and Mihomo have separate adapter modules. JSON and YAML are parsed to a bounded generic value tree as an input parsing detail, then each adapter performs its own semantic mapping. `ConversionScope::Fragment` emits the supported Mihomo matcher/action subset, including nested AND/OR/NOT expressions; the supported Xray `routing.rules` subset; and sing-box route rules with logical groups, source and destination matchers, native actions, `route.final`, and same-format route metadata. `ConversionScope::Profile` combines nodes with supported groups, rules, part of DNS, basic Xray/sing-box inbounds, Mihomo log level/IPv6 fields, and same-format opaque top-level sections. Node, group, and inbound extensions can be emitted only by their source adapter; cross-format projections with unmodeled fields are diagnosed and skipped. Source IP uses distinct `SourceIp` and `SourceGeoIp` matchers. A format hint is required for standalone rules-only input because it has no unique format signature.

## Model and merge

`PartialConfig` records source facts and section presence. `UnifiedConfig` stores normalized nodes, groups, rules, rule sets, DNS, inbounds, global options, extensions, and provenance. Protocol, transport, security, group strategy, rule expression, rule action, and target references use Rust enums. `Presence<T>` distinguishes omitted, explicit null, and concrete protocol fields.

Merge behavior is selected by section through `MergePolicy`; it is not a recursive JSON object merge. The current strategies include first/last wins, conflict rejection, prepend/append, replacement, identity merge, member merge, and explicit clear. Exact semantic duplicate nodes retain source provenance and aliases. References are resolved after the layers merge; unresolved, missing, and ambiguous references remain diagnosable.

## Current implementation limits

The public generator accepts `nodes` and `outbounds` scopes for all four formats, limited `profile` scopes for all four formats, and routing `fragment` scopes for Xray, sing-box, and Mihomo. Profile generation currently combines nodes, sing-box/Mihomo groups, the supported rule subsets, sing-box DNS servers/final, Mihomo nameservers and selected globals, basic Xray SOCKS/HTTP inbounds, basic sing-box SOCKS/HTTP/mixed inbounds, plus same-format raw profile sections. Cross-format unsupported sections receive field diagnostics and are excluded; inbound protocol-specific settings beyond the modeled credentials are retained only when they are native to the target format. RuleSets are not yet generated. Mihomo supports domain, source/destination IP, GeoIP/GeoSite, rule-set, port, network, inbound-name, MATCH, and nested AND/OR/NOT rules with route or reject actions; `src` and target-IP `no-resolve` options are preserved. Xray supports `domain`, `ip`, `sourceIP`, `port`, `sourcePort`, `network`, `protocol`, `inboundTag`, `outboundTag`, and same-format preservation of Xray-specific rule fields. Sing-box supports the documented domain/IP/source-IP/port/network/protocol/inbound/rule-set intersection, logical AND/OR and inversion, route/reject/sniff/hijack-DNS/resolve actions, and `route.final`. Unsupported sing-box rule fields and route-level settings remain same-format extensions; cross-format output skips rules whose meaning is not represented. Source IP uses distinct `SourceIp` and `SourceGeoIp` matchers and is never mapped to destination IP; `balancerTag` remains an opaque Xray action. Fragment route labels absent from the current inputs are retained as external references for the host to combine. Group output is limited to supported select and URL-test projections in sing-box and the currently mapped Mihomo subset. DNS is only partially modeled; Xray DNS, DNS rules, cross-core server policies, advanced inbound fields, and Mihomo listener mapping remain incomplete. Version and client fields are accepted by `TargetSpec`, but there is no verified version-specific capability matrix in this alpha.

See the [implementation report](rust-implementation-report.md) for protocol coverage and validation results.
