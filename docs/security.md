# Security and resource limits

The core is synchronous and Sans-I/O. It does not fetch subscriptions or RuleSets, open files, create sockets, execute scripts, or start an async runtime. Network and storage responsibilities belong to the host.

Input parsing enforces byte, structural-depth, YAML expansion, item, and output budgets. The public API also caps batch size, aggregate input bytes, nodes, diagnostics, and field reports. Exact limits are maintained in [`api.rs`](../crates/xform-core/src/api.rs) and [`shared.rs`](../crates/xform-core/src/formats/shared.rs).

Credentials are represented in the IR and therefore appear in generated configuration text. Diagnostics and field reports identify paths and statuses without copying credential values. Native extensions can contain arbitrary source data, including secrets; hosts should treat parsed IR, extensions, requests, and output as sensitive and avoid logging them.

Best-effort conversion may skip fields that cannot be represented. Strict mode rejects lossy or unverified projections. Neither mode is a substitute for validating the generated configuration with the selected core and reviewing its security-sensitive settings. Real-core validation and fuzzing remain outstanding; see the [implementation report](rust-implementation-report.md).
