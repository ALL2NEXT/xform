import type { Predicate, RuleIR } from "./profile.js";

export function rulePredicate(rule: RuleIR): Predicate | undefined {
  if (rule.predicate) return rule.predicate;
  if (rule.match === "MATCH") return { op: "all" };
  if (["AND", "OR", "NOT"].includes(rule.match)) return;
  return {
    op: "match",
    field: rule.match,
    values: rule.args,
    noResolve: rule.flags.includes("no-resolve"),
  };
}
