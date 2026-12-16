# Resource mapping

The Rust alpha does not download or resolve RuleSets, providers, subscriptions, certificates, or other external resources. `RuleSet` can hold an identifier, name, kind, optional source string, and opaque extensions; this is storage for host-supplied metadata, not a fetch interface or a verified mapping.

Rule expressions can refer to RuleSet names in the supported routing subsets, but typed RuleSet generation and full cross-format mapping are not implemented. A missing resource must not be replaced with a fabricated URL or silently treated as an empty set.

A future host-side mapper should pass resolved, bounded content into the core as data and preserve provenance. The core should remain Sans-I/O: no network, filesystem, async runtime, or automatic resource fetching. At present, callers should keep resource acquisition and policy outside xform and should not assume that a RuleSet reference is executable by itself.

See [`RuleSet`](../crates/xform-core/src/model.rs) and the [implementation report](rust-implementation-report.md).
