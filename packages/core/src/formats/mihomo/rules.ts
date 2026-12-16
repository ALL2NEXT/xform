import type { Predicate, RuleIR } from "../../model/profile.js";
import { str } from "../../codecs/values.js";

const simple = [
  "DOMAIN",
  "DOMAIN-SUFFIX",
  "DOMAIN-KEYWORD",
  "IP-CIDR",
  "IP-CIDR6",
  "GEOIP",
  "GEOSITE",
  "NETWORK",
  "DST-PORT",
  "SRC-PORT",
  "RULE-SET",
];
function parts(text: string) {
  let depth = 0,
    start = 0;
  const result: string[] = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "(") depth++;
    else if (text[i] === ")") depth--;
    else if (text[i] === "," && !depth) {
      result.push(text.slice(start, i));
      start = i + 1;
    }
    if (depth < 0 || depth > 64) throw Error("PROFILE_LOSS");
  }
  if (depth !== 0) throw Error("PROFILE_LOSS");
  result.push(text.slice(start));
  if (result.some((k) => !k || /[\r\n]/.test(k))) throw Error("PROFILE_LOSS");
  return result;
}
function inner(s: string) {
  if (!s.startsWith("(") || !s.endsWith(")")) throw Error("PROFILE_LOSS");
  return s.slice(1, -1);
}
function predicate(input: string[], noResolve = false): Predicate {
  const [field, value] = input;
  if (input.length === 1 && field === "MATCH" && !noResolve)
    return { op: "all" };
  if (input.length !== 2) throw Error("PROFILE_LOSS");
  if (simple.includes(field) && !/[()]/.test(value))
    return { op: "match", field, values: [value], noResolve };
  if (!["AND", "OR", "NOT"].includes(field) || noResolve)
    throw Error("PROFILE_LOSS");
  const terms = parts(inner(value)).map((v) => predicate(parts(inner(v))));
  if (
    (field === "NOT" && terms.length !== 1) ||
    terms.some((t) => t.op === "all")
  )
    throw Error("PROFILE_LOSS");
  return { op: field === "AND" ? "and" : field === "OR" ? "or" : "not", terms };
}
export function readRule(raw: string): RuleIR {
  const tokens = parts(raw);
  const flags =
    tokens[tokens.length - 1] === "no-resolve" ? [str(tokens.pop())] : [];
  const action = str(tokens.pop());
  return {
    action,
    match: tokens[0],
    args: tokens.slice(1),
    flags,
    raw,
    sourceFormat: "mihomo",
    predicate: predicate(tokens, !!flags.length),
  };
}
export function logical(p?: Predicate) {
  return p?.op === "and" || p?.op === "or" || p?.op === "not";
}
export function renderPredicate(p: Predicate): string {
  if (p.op === "all") return "MATCH";
  if (p.op === "match") {
    if (
      !simple.includes(p.field) ||
      p.noResolve ||
      p.values.length !== 1 ||
      /[,()\r\n]/.test(p.values[0])
    )
      throw Error("PROFILE_LOSS");
    return p.field + "," + p.values[0];
  }
  return (
    p.op.toUpperCase() +
    ",(" +
    p.terms.map((t) => "(" + renderPredicate(t) + ")").join(",") +
    ")"
  );
}
