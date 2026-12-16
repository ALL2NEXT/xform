use crate::diagnostics::{Diagnostic, DiagnosticCode, DiagnosticStage, Severity};
use crate::error::XformError;
use crate::model::{
    DnsAction, DnsConfig, Inbound, Node, NodeId, PartialConfig, PolicyGroup, Provenance,
    RuleAction, RuleModel, RuleSet, Section, TargetRef, UnifiedConfig,
};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug)]
pub struct ConfigLayer {
    pub partial: PartialConfig,
}

impl From<PartialConfig> for ConfigLayer {
    fn from(partial: PartialConfig) -> Self {
        Self { partial }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MergeStrategy {
    FirstWins,
    LastWins,
    RejectConflict,
    Append,
    Prepend,
    Replace,
    MergeByIdentity,
    MergeMembers,
    ExplicitClear,
}

#[derive(Clone, Debug)]
pub struct MergePolicy {
    pub nodes: MergeStrategy,
    pub policy_groups: MergeStrategy,
    pub rules: MergeStrategy,
    pub rule_sets: MergeStrategy,
    pub dns: MergeStrategy,
    pub inbounds: MergeStrategy,
    pub global: MergeStrategy,
}

impl Default for MergePolicy {
    fn default() -> Self {
        Self {
            nodes: MergeStrategy::MergeByIdentity,
            policy_groups: MergeStrategy::RejectConflict,
            rules: MergeStrategy::Append,
            rule_sets: MergeStrategy::MergeByIdentity,
            dns: MergeStrategy::MergeByIdentity,
            inbounds: MergeStrategy::MergeByIdentity,
            global: MergeStrategy::LastWins,
        }
    }
}

#[derive(Clone, Debug)]
pub struct MergeResult {
    pub config: UnifiedConfig,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn merge(layers: &[ConfigLayer], policy: &MergePolicy) -> Result<MergeResult, XformError> {
    let mut config = UnifiedConfig::default();
    let mut diagnostics = Vec::new();
    let mut saw_dns = false;

    for layer in layers {
        let partial = &layer.partial;
        config.schema_version = config.schema_version.max(partial.schema_version);
        diagnostics.extend(partial.diagnostics.iter().cloned());
        apply_nodes(&mut config.nodes, &partial.nodes, policy.nodes)?;
        apply_identified(
            &mut config.policy_groups,
            &partial.policy_groups,
            policy.policy_groups,
            |item: &PolicyGroup| item.id.clone(),
            |left: &PolicyGroup, right: &PolicyGroup| {
                left.name == right.name
                    && left.kind == right.kind
                    && (policy.policy_groups == MergeStrategy::MergeMembers
                        || left.members == right.members)
                    && left.default == right.default
                    && left.extensions == right.extensions
            },
            |left: &mut PolicyGroup, right: &PolicyGroup| {
                if policy.policy_groups == MergeStrategy::MergeMembers {
                    for member in &right.members {
                        if !left.members.contains(member) {
                            left.members.push(member.clone());
                        }
                    }
                }
                merge_provenance(&mut left.provenance, right.provenance.iter().cloned());
            },
        )?;
        apply_rules(&mut config.rules, &partial.rules, policy.rules)?;
        apply_identified(
            &mut config.rule_sets,
            &partial.rule_sets,
            policy.rule_sets,
            |item: &RuleSet| item.id.clone(),
            |left: &RuleSet, right: &RuleSet| left == right,
            |_, _| {},
        )?;
        match &partial.dns {
            Section::Absent => {}
            Section::ExplicitNull => {
                if policy.dns != MergeStrategy::ExplicitClear {
                    return Err(XformError::MergeConflict);
                }
                config.dns = None;
                saw_dns = true;
            }
            Section::Present(incoming) => {
                if !saw_dns || policy.dns == MergeStrategy::Replace {
                    config.dns = Some(incoming.clone());
                } else if let Some(current) = &mut config.dns {
                    merge_dns(current, incoming, policy.dns)?;
                }
                saw_dns = true;
            }
        }
        apply_identified(
            &mut config.inbounds,
            &partial.inbounds,
            policy.inbounds,
            |item: &Inbound| item.id.clone(),
            |left: &Inbound, right: &Inbound| left == right,
            |_, _| {},
        )?;
        match &partial.global {
            Section::Absent => {}
            Section::ExplicitNull => {
                if policy.global != MergeStrategy::ExplicitClear {
                    return Err(XformError::MergeConflict);
                }
                config.global = Default::default();
            }
            Section::Present(value) => match policy.global {
                MergeStrategy::FirstWins if config.global != Default::default() => {}
                MergeStrategy::RejectConflict
                    if config.global != Default::default() && config.global != *value =>
                {
                    return Err(XformError::MergeConflict);
                }
                MergeStrategy::Append | MergeStrategy::Prepend | MergeStrategy::MergeByIdentity => {
                    config.global.extensions.extend(value.extensions.clone());
                    if value.log_level.is_some() {
                        config.global.log_level = value.log_level.clone();
                    }
                    if value.ipv6.is_some() {
                        config.global.ipv6 = value.ipv6;
                    }
                }
                _ => config.global = value.clone(),
            },
        }
        config.extensions.extend(partial.extensions.iter().cloned());
        config.provenance.push(Provenance {
            source_id: partial.source.id.clone(),
            format: partial.source.format,
            source_path: None,
        });
    }

    deduplicate_provenance(&mut config.provenance);
    bind_references(&mut config, &mut diagnostics);
    report_duplicate_labels(&config, &mut diagnostics);

    Ok(MergeResult {
        config,
        diagnostics,
    })
}

fn apply_nodes(
    output: &mut Vec<Node>,
    section: &Section<Vec<Node>>,
    strategy: MergeStrategy,
) -> Result<(), XformError> {
    match section {
        Section::Absent => Ok(()),
        Section::ExplicitNull if strategy == MergeStrategy::ExplicitClear => {
            output.clear();
            Ok(())
        }
        Section::ExplicitNull => Err(XformError::MergeConflict),
        Section::Present(incoming) => match strategy {
            MergeStrategy::Replace => {
                *output = incoming.clone();
                Ok(())
            }
            MergeStrategy::Append | MergeStrategy::Prepend => {
                if incoming
                    .iter()
                    .enumerate()
                    .any(|(index, node)| incoming[..index].iter().any(|prior| prior.id == node.id))
                {
                    return Err(XformError::MergeConflict);
                }
                if strategy == MergeStrategy::Append {
                    output.extend(incoming.iter().cloned());
                } else {
                    let mut items = incoming.clone();
                    items.append(output);
                    *output = items;
                }
                Ok(())
            }
            MergeStrategy::ExplicitClear => {
                *output = incoming.clone();
                Ok(())
            }
            _ => {
                for node in incoming {
                    if let Some(existing) = output.iter_mut().find(|item| item.id == node.id) {
                        if !existing.semantic_eq(node) {
                            if strategy == MergeStrategy::LastWins {
                                *existing = node.clone();
                                continue;
                            }
                            return Err(XformError::MergeConflict);
                        }
                        merge_node_sources(existing, node);
                        continue;
                    }
                    if let Some(existing) = output.iter_mut().find(|item| item.semantic_eq(node)) {
                        merge_node_sources(existing, node);
                        continue;
                    }
                    if strategy == MergeStrategy::FirstWins
                        && output.iter().any(|item| item.name == node.name)
                    {
                        continue;
                    }
                    output.push(node.clone());
                }
                Ok(())
            }
        },
    }
}

fn merge_node_sources(output: &mut Node, incoming: &Node) {
    if output.name != incoming.name && !output.aliases.contains(&incoming.name) {
        output.aliases.push(incoming.name.clone());
    }
    for alias in &incoming.aliases {
        if alias != &output.name && !output.aliases.contains(alias) {
            output.aliases.push(alias.clone());
        }
    }
    merge_provenance(&mut output.provenance, incoming.provenance.iter().cloned());
}

fn report_duplicate_labels(config: &UnifiedConfig, diagnostics: &mut Vec<Diagnostic>) {
    let mut labels = BTreeMap::<String, usize>::new();
    for node in &config.nodes {
        *labels.entry(node.name.clone()).or_default() += 1;
    }
    for (name, count) in labels {
        if count > 1 {
            diagnostics.push(
                Diagnostic::new(
                    DiagnosticCode::ReferenceAmbiguous,
                    Severity::Warning,
                    DiagnosticStage::Merge,
                    "Different nodes share the same label; references to this label need an explicit binding.",
                )
                .at_field(format!("nodes.label:{name}")),
            );
        }
    }
}

fn bind_references(config: &mut UnifiedConfig, diagnostics: &mut Vec<Diagnostic>) {
    let mut nodes: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();
    for node in &config.nodes {
        for name in std::iter::once(&node.name).chain(node.aliases.iter()) {
            nodes.entry(name.clone()).or_default().push(node.id.clone());
        }
    }
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for group in &config.policy_groups {
        groups
            .entry(group.name.clone())
            .or_default()
            .push(group.id.clone());
        if group.id != group.name {
            groups
                .entry(group.id.clone())
                .or_default()
                .push(group.id.clone());
        }
    }

    for node in &mut config.nodes {
        if let Some(reference) = &mut node.dial.detour {
            bind_reference(
                reference,
                &nodes,
                &groups,
                diagnostics,
                format!("nodes.{}.dial.detour", node.id.0),
            );
        }
    }
    for group in &mut config.policy_groups {
        for (index, reference) in group.members.iter_mut().enumerate() {
            bind_reference(
                reference,
                &nodes,
                &groups,
                diagnostics,
                format!("policy_groups.{}.members[{index}]", group.id),
            );
        }
        if let Some(reference) = &mut group.default {
            bind_reference(
                reference,
                &nodes,
                &groups,
                diagnostics,
                format!("policy_groups.{}.default", group.id),
            );
        }
    }
    for (index, rule) in config.rules.rules.iter_mut().enumerate() {
        if let RuleAction::Route(reference) = &mut rule.action {
            bind_reference(
                reference,
                &nodes,
                &groups,
                diagnostics,
                format!("rules[{index}].action"),
            );
        }
    }
    if let Some(RuleAction::Route(reference)) = &mut config.rules.default {
        bind_reference(
            reference,
            &nodes,
            &groups,
            diagnostics,
            "rules.default".to_owned(),
        );
    }
    if let Some(dns) = &mut config.dns {
        for server in &mut dns.servers {
            if let Some(reference) = &mut server.detour {
                bind_reference(
                    reference,
                    &nodes,
                    &groups,
                    diagnostics,
                    format!("dns.servers.{}.detour", server.id),
                );
            }
        }
        let server_ids = dns
            .servers
            .iter()
            .map(|server| server.id.clone())
            .collect::<HashSet<_>>();
        if let Some(default_servers) = &dns.default_servers {
            for (index, server) in default_servers.iter().enumerate() {
                if !server_ids.contains(server) {
                    diagnostics.push(reference_diagnostic(
                        DiagnosticCode::ReferenceDangling,
                        format!("dns.default_servers[{index}]"),
                        "A default DNS server reference was not provided.",
                    ));
                }
            }
        }
        for (index, rule) in dns.rules.iter_mut().enumerate() {
            if let DnsAction::UseServer(server) = &rule.action {
                if !server_ids.contains(server) {
                    diagnostics.push(reference_diagnostic(
                        DiagnosticCode::ReferenceDangling,
                        format!("dns.rules[{index}].action"),
                        "A DNS rule refers to a server that was not provided.",
                    ));
                }
            }
        }
        if let Some(final_server) = &dns.final_server {
            if !server_ids.contains(final_server) {
                diagnostics.push(reference_diagnostic(
                    DiagnosticCode::ReferenceDangling,
                    "dns.final".to_owned(),
                    "The final DNS server reference was not provided.",
                ));
            }
        }
    }

    detect_group_cycles(config, diagnostics);
    detect_node_cycles(config, diagnostics);
}

fn bind_reference(
    reference: &mut TargetRef,
    nodes: &BTreeMap<String, Vec<NodeId>>,
    groups: &BTreeMap<String, Vec<String>>,
    diagnostics: &mut Vec<Diagnostic>,
    path: String,
) {
    match reference {
        TargetRef::Unresolved(name) if is_builtin(name) => {
            *reference = TargetRef::Builtin(name.clone());
        }
        TargetRef::Unresolved(name) => {
            let node_matches = nodes.get(name).map(Vec::as_slice).unwrap_or_default();
            let group_matches = groups.get(name).map(Vec::as_slice).unwrap_or_default();
            match (node_matches, group_matches) {
                ([node], []) => *reference = TargetRef::Node(node.clone()),
                ([], [group]) => *reference = TargetRef::Group(group.clone()),
                ([], []) => diagnostics.push(reference_diagnostic(
                    DiagnosticCode::ReferenceDangling,
                    path,
                    "A reference could not be bound to a node, group, or built-in target.",
                )),
                _ => diagnostics.push(reference_diagnostic(
                    DiagnosticCode::ReferenceAmbiguous,
                    path,
                    "A reference matches multiple nodes or groups and requires an explicit binding.",
                )),
            }
        }
        TargetRef::Node(id) if !config_has_node(nodes, id) => {
            diagnostics.push(reference_diagnostic(
                DiagnosticCode::ReferenceDangling,
                path,
                "A node reference points to an ID that was not provided.",
            ))
        }
        TargetRef::Group(id) if !groups.values().any(|ids| ids.contains(id)) => {
            diagnostics.push(reference_diagnostic(
                DiagnosticCode::ReferenceDangling,
                path,
                "A group reference points to an ID that was not provided.",
            ))
        }
        _ => {}
    }
}

fn config_has_node(nodes: &BTreeMap<String, Vec<NodeId>>, id: &NodeId) -> bool {
    nodes.values().any(|ids| ids.contains(id))
}

fn is_builtin(value: &str) -> bool {
    matches!(
        value.to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "BLOCK" | "PASS" | "GLOBAL" | "COMPATIBLE"
    )
}

fn reference_diagnostic(code: DiagnosticCode, path: String, message: &'static str) -> Diagnostic {
    Diagnostic::new(code, Severity::Warning, DiagnosticStage::Merge, message).at_field(path)
}

fn detect_group_cycles(config: &UnifiedConfig, diagnostics: &mut Vec<Diagnostic>) {
    let mut edges = BTreeMap::<String, Vec<String>>::new();
    for group in &config.policy_groups {
        for reference in &group.members {
            if let TargetRef::Group(target) = reference {
                edges
                    .entry(group.id.clone())
                    .or_default()
                    .push(target.clone());
            }
        }
    }
    let mut visited = HashSet::new();
    let mut active = HashSet::new();
    for start in edges.keys() {
        if visit_cycle(start, &edges, &mut visited, &mut active) {
            diagnostics.push(reference_diagnostic(
                DiagnosticCode::DependencyCycle,
                format!("policy_groups.{start}"),
                "A cycle exists in the nested policy group references.",
            ));
        }
    }
}

fn visit_cycle(
    current: &str,
    edges: &BTreeMap<String, Vec<String>>,
    visited: &mut HashSet<String>,
    active: &mut HashSet<String>,
) -> bool {
    if active.contains(current) || active.len() >= 256 {
        return true;
    }
    if !visited.insert(current.to_owned()) {
        return false;
    }
    active.insert(current.to_owned());
    let cycle = edges
        .get(current)
        .into_iter()
        .flatten()
        .any(|next| visit_cycle(next, edges, visited, active));
    active.remove(current);
    cycle
}

fn detect_node_cycles(config: &UnifiedConfig, diagnostics: &mut Vec<Diagnostic>) {
    let mut edges = BTreeMap::<String, Vec<String>>::new();
    for node in &config.nodes {
        if let Some(TargetRef::Node(target)) = &node.dial.detour {
            edges
                .entry(node.id.0.clone())
                .or_default()
                .push(target.0.clone());
        }
    }
    let mut visited = HashSet::new();
    let mut active = HashSet::new();
    for start in edges.keys() {
        if visit_cycle(start, &edges, &mut visited, &mut active) {
            diagnostics.push(reference_diagnostic(
                DiagnosticCode::DependencyCycle,
                format!("nodes.{start}.dial.detour"),
                "A cycle exists in the node detour references.",
            ));
        }
    }
}

fn apply_identified<T, K, ID, EQ, MERGE>(
    output: &mut Vec<T>,
    section: &Section<Vec<T>>,
    strategy: MergeStrategy,
    id: ID,
    equal: EQ,
    merge_equal: MERGE,
) -> Result<(), XformError>
where
    T: Clone,
    K: PartialEq,
    ID: Fn(&T) -> K,
    EQ: Fn(&T, &T) -> bool,
    MERGE: Fn(&mut T, &T),
{
    match section {
        Section::Absent => Ok(()),
        Section::ExplicitNull => {
            if strategy == MergeStrategy::ExplicitClear {
                output.clear();
                Ok(())
            } else {
                Err(XformError::MergeConflict)
            }
        }
        Section::Present(incoming) => match strategy {
            MergeStrategy::Replace => {
                *output = incoming.clone();
                Ok(())
            }
            MergeStrategy::FirstWins => {
                for item in incoming {
                    if !output.iter().any(|existing| id(existing) == id(item)) {
                        output.push(item.clone());
                    }
                }
                Ok(())
            }
            MergeStrategy::LastWins => {
                for item in incoming {
                    let key = id(item);
                    if let Some(index) = output.iter().position(|existing| id(existing) == key) {
                        output[index] = item.clone();
                    } else {
                        output.push(item.clone());
                    }
                }
                Ok(())
            }
            MergeStrategy::Append | MergeStrategy::Prepend => {
                if incoming
                    .iter()
                    .enumerate()
                    .any(|(i, item)| incoming[..i].iter().any(|prior| id(prior) == id(item)))
                {
                    return Err(XformError::MergeConflict);
                }
                if strategy == MergeStrategy::Append {
                    output.extend(incoming.iter().cloned());
                } else {
                    let mut combined = incoming.clone();
                    combined.append(output);
                    *output = combined;
                }
                Ok(())
            }
            MergeStrategy::MergeByIdentity
            | MergeStrategy::MergeMembers
            | MergeStrategy::RejectConflict => {
                for original in incoming {
                    let item = original.clone();
                    let key = id(&item);
                    if let Some(existing) = output.iter_mut().find(|existing| id(existing) == key) {
                        if equal(existing, &item) {
                            merge_equal(existing, &item);
                        } else if strategy == MergeStrategy::LastWins {
                            *existing = item;
                        } else {
                            return Err(XformError::MergeConflict);
                        }
                    } else if output.iter().any(|existing| id(existing) == key) {
                        return Err(XformError::MergeConflict);
                    } else {
                        output.push(item);
                    }
                }
                Ok(())
            }
            MergeStrategy::ExplicitClear => {
                output.clear();
                output.extend(incoming.iter().cloned());
                Ok(())
            }
        },
    }
}

fn apply_rules(
    output: &mut RuleModel,
    section: &Section<RuleModel>,
    strategy: MergeStrategy,
) -> Result<(), XformError> {
    match section {
        Section::Absent => Ok(()),
        Section::ExplicitNull if strategy == MergeStrategy::ExplicitClear => {
            *output = RuleModel::default();
            Ok(())
        }
        Section::ExplicitNull => Err(XformError::MergeConflict),
        Section::Present(incoming) => match strategy {
            MergeStrategy::Replace => {
                *output = incoming.clone();
                Ok(())
            }
            MergeStrategy::FirstWins => {
                if output.rules.is_empty() && output.default.is_none() {
                    *output = incoming.clone();
                }
                Ok(())
            }
            MergeStrategy::RejectConflict
                if !output.rules.is_empty() && output.rules != incoming.rules =>
            {
                Err(XformError::MergeConflict)
            }
            MergeStrategy::Prepend => {
                let mut all = incoming.rules.clone();
                all.append(&mut output.rules);
                output.rules = all;
                if incoming.default.is_some() {
                    output.default = incoming.default.clone();
                }
                Ok(())
            }
            MergeStrategy::ExplicitClear => {
                *output = incoming.clone();
                Ok(())
            }
            _ => {
                output.rules.extend(incoming.rules.iter().cloned());
                if incoming.default.is_some() {
                    output.default = incoming.default.clone();
                }
                Ok(())
            }
        },
    }
}

fn merge_dns(
    current: &mut DnsConfig,
    incoming: &DnsConfig,
    strategy: MergeStrategy,
) -> Result<(), XformError> {
    match strategy {
        MergeStrategy::Replace => *current = incoming.clone(),
        MergeStrategy::FirstWins => {}
        MergeStrategy::RejectConflict if current != incoming => {
            return Err(XformError::MergeConflict);
        }
        MergeStrategy::ExplicitClear => *current = incoming.clone(),
        _ => {
            for server in &incoming.servers {
                if let Some(existing) = current.servers.iter().find(|item| item.id == server.id) {
                    if existing != server {
                        return Err(XformError::MergeConflict);
                    }
                } else {
                    current.servers.push(server.clone());
                }
            }
            current.rules.extend(incoming.rules.iter().cloned());
            if incoming.final_server.is_some() {
                current.final_server.clone_from(&incoming.final_server);
            }
            current.extensions.extend(incoming.extensions.clone());
        }
    }
    Ok(())
}

fn merge_provenance(output: &mut Vec<Provenance>, values: impl Iterator<Item = Provenance>) {
    for value in values {
        if !output.contains(&value) {
            output.push(value);
        }
    }
}

fn deduplicate_provenance(items: &mut Vec<Provenance>) {
    let mut unique = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        if !unique.contains(&item) {
            unique.push(item);
        }
    }
    *items = unique;
}
