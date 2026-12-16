# Partial configuration

`PartialConfig` records the facts present in one parsed input. It is the input to the merge engine; it does not claim that the document is a complete runnable profile.

Each section uses `Section<T>`:

- `Absent`: the input did not specify this section. Merging leaves earlier layers alone.
- `Present(value)`: the section was present, including an explicitly empty list or object.
- `ExplicitNull`: the input explicitly cleared the section. The selected merge policy must allow clearing.

The current section types cover nodes, policy groups, rules, RuleSets, DNS, inbounds, globals, extensions, and decode diagnostics. Format adapters populate only the fields they understand. Same-format native fields can be retained as extensions; unsupported sections may remain opaque or be reported as excluded.

The parser bounds input bytes, structural depth, YAML expansion, collection sizes, and diagnostic output. See [the shared model](../crates/xform-core/src/model.rs) and [`parse_fragment`](../crates/xform-core/src/api.rs).

`PartialConfig` supports composition of separately supplied fragments, but the Rust adapters do not yet decode every field in any full-profile format. In particular, complete DNS, RuleSet, inbound, and global mappings remain incomplete.
