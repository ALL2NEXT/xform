# Merge policy

`merge` combines parsed `PartialConfig` layers into a `UnifiedConfig`. It merges typed sections and their identities; it does not recursively merge arbitrary JSON or YAML trees.

Default strategies are:

| Section | Default |
| --- | --- |
| Nodes | `MergeByIdentity` |
| Policy groups | `RejectConflict` |
| Rules | `Append` |
| RuleSets | `MergeByIdentity` |
| DNS | `MergeByIdentity` |
| Inbounds | `MergeByIdentity` |
| Globals | `LastWins` |

Callers can supply a `MergePolicy` to select the supported strategies, including first/last wins, append/prepend, replace, member merging, conflict rejection, and explicit clearing. A missing section does not erase a previous layer. Explicit null is accepted only where the selected policy permits it. Conflicting credentials or incompatible values are not silently combined.

Rules retain layer order. References are bound after all layers have been merged so a fragment can refer to a node or group supplied later. Merge conflicts return an error; successful results include structured diagnostics and provenance.

See [`MergePolicy` and `merge`](../crates/xform-core/src/engine/merge.rs) and the [merge tests](../crates/xform-core/tests/merge_semantics.rs).
