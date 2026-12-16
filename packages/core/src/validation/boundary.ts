import { inspect, requireValue } from "../codecs/objects.js";
export { inspect, requireValue } from "../codecs/objects.js";
import type { DocumentIR } from "../model/document.js";
import {
  defaults,
  type FormatId,
  type Options,
  type Target,
  type TargetSpec,
} from "../model/target.js";
import { list, obj, str } from "../codecs/values.js";
import type { Obj } from "../model/value.js";
export const formats: FormatId[] = [
  "uri",
  "base64",
  "sing-box",
  "mihomo",
  "xray",
  "wireguard",
  "openvpn",
  "surge",
  "loon",
  "quantumult-x",
];
export function optionsOK(o: Options) {
  inspect(o, defaults.decoded);
  obj(o);
  requireValue(
    !Object.keys(o).some(
      (k) =>
        ![
          "format",
          "mode",
          "deduplicate",
          "profile",
          "limits",
          "hydrate",
          "source",
        ].includes(k),
    ),
  );
  if (o.format !== undefined) requireValue(formats.includes(o.format));
  if (o.mode !== undefined)
    requireValue(["strict", "best-effort"].includes(o.mode));
  if (o.profile !== undefined)
    requireValue(["first", "last", "hydrate", "strict"].includes(o.profile));
  if (o.deduplicate !== undefined)
    requireValue(typeof o.deduplicate === "boolean");
  if (o.limits !== undefined)
    for (const [key, v] of Object.entries(obj(o.limits)))
      requireValue(
        Object.keys(defaults).includes(key) &&
          typeof v === "number" &&
          Number.isSafeInteger(v) &&
          v >= 0 &&
          v <=
            (key === "depth"
              ? 256
              : key === "unwrap"
                ? 32
                : defaults[key as keyof typeof defaults] * 8),
      );
  if (o.hydrate !== undefined) {
    if (o.hydrate.version !== undefined) metadata(o.hydrate.version);
    obj(o.hydrate.config);
    requireValue(formats.includes(o.hydrate.format));
  }
  if (o.source !== undefined) {
    requireValue(
      Object.keys(o.source).every((k) => k === "version" || k === "dialect"),
    );
    obj(o.source);
    for (const v of Object.values(o.source)) metadata(v);
  }
}
function metadata(v: unknown) {
  requireValue(/^[a-zA-Z0-9_.+ -]{1,64}$/.test(str(v)));
}
export function targetOK(t: Target): TargetSpec {
  inspect(t, 4096);
  const target =
    typeof t === "string" ? { format: t, scope: "nodes" as const } : t;
  requireValue(
    formats.includes(target.format) &&
      ["nodes", "profile", "outbounds"].includes(target.scope),
  );
  for (const k of Object.keys(target))
    requireValue(["format", "scope", "client", "core"].includes(k));
  for (const spec of [target.core, target.client])
    if (spec !== undefined) {
      metadata(spec.name);
      if (spec.version !== undefined) metadata(spec.version);
      for (const k of Object.keys(spec))
        requireValue(["name", "version", "features"].includes(k));
    }
  if (target.core !== undefined) {
    metadata(target.core.version);
    if (target.core.features !== undefined)
      list(target.core.features).forEach(metadata);
  }
  return target;
}
function predicateOK(value: unknown, depth = 0) {
  requireValue(depth <= 64, "DECODE_LIMIT_EXCEEDED");
  const p = obj(value);
  if (p.op === "all") {
    requireValue(Object.keys(p).length === 1);
    return;
  }
  if (p.op === "match") {
    requireValue(
      /^[A-Z][A-Z0-9_-]*$/.test(str(p.field)) &&
        typeof p.noResolve === "boolean",
    );
    const args = list(p.values).map(str);
    requireValue(
      args.length && args.every((arg) => !!arg && !/[\r\n]/.test(arg)),
    );
    return;
  }
  requireValue(p.op === "and" || p.op === "or" || p.op === "not");
  const children = list(p.terms);
  requireValue(children.length && (p.op !== "not" || children.length === 1));
  for (const term of children) predicateOK(term, depth + 1);
}

export function documentOK(d: DocumentIR, o: Options = {}) {
  inspect(
    d,
    (o.limits?.decoded ?? defaults.decoded) * 8,
    (o.limits?.depth ?? defaults.depth) + 12,
  );
  requireValue(
    d.schemaVersion === 1 &&
      Number.isSafeInteger(d.duplicateNodes) &&
      d.duplicateNodes >= 0,
  );
  list(d.profiles);
  for (const p of d.profiles) {
    if (p.sourceVersion !== undefined) metadata(p.sourceVersion);
    obj(p.extensions);
    list(p.groups);
    list(p.rules);
    list(p.ruleSets);
    list(p.nodeIds).forEach(str);
    for (const g of p.groups) {
      list(g.members).forEach(str);
      obj(g.options);
      str(g.type);
    }
    for (const r of p.rules) {
      str(r.action);
      str(r.match);
      list(r.args).forEach(str);
      list(r.flags).forEach(str);
      if (r.predicate !== undefined) predicateOK(r.predicate);
    }
  }
  list(d.diagnostics);
  for (const di of d.diagnostics) {
    str(di.code);
    str(di.stage);
    str(di.fieldPath);
    requireValue(
      /^[A-Z_]{1,64}$/.test(di.code) &&
        ["warning", "info", "error"].includes(di.severity),
    );
  }

  list(d.sources);
  requireValue(
    list(d.nodes).length <= (o.limits?.nodes ?? defaults.nodes),
    "DECODE_LIMIT_EXCEEDED",
  );
  const ids = new Set<string>();
  for (const n of [...d.nodes, ...d.profiles.flatMap((p) => p.groups)]) {
    requireValue(
      !ids.has(str(n.id)) && n.id && !n.id.startsWith("@") && n.id !== "?",
      "FIELD_CONFLICT",
    );
    ids.add(n.id);
    str(n.name);
  }
  for (const n of d.nodes) {
    list(n.dependencies).forEach(str);
    list(n.origins);
    obj(n.extensions);
    str(n.sourceId);
    if (n.kind === "proxy") {
      str(n.server);
      str(n.protocol);
      for (const [k, v] of Object.entries(n))
        if (
          v !== undefined &&
          [
            "checkSeconds",
            "timeoutSeconds",
            "minIdle",
            "alterId",
            "upMbps",
            "downMbps",
            "hopSeconds",
          ].includes(k)
        )
          requireValue(
            typeof v === "number" && Number.isSafeInteger(v) && v >= 0,
          );
      for (const v of [n.udp, n.fastOpen])
        if (v !== undefined) requireValue(typeof v === "boolean");
      obj(n.security);
      obj(n.transport);
      for (const v of [
        n.security.sni,
        n.security.fingerprint,
        n.security.pin,
        n.security.publicKey,
        n.security.shortId,
        n.transport.path,
        n.transport.host,
        n.transport.serviceName,
        n.transport.mode,
      ])
        if (v !== undefined) str(v);
      if (n.security.certificates !== undefined)
        list(n.security.certificates).forEach(str);
      for (const values of [
        n.security.certificateSha256,
        n.security.verifyNames,
      ])
        if (values !== undefined) list(values).forEach(str);
      if (n.security.ech !== undefined) {
        obj(n.security.ech);
        requireValue(
          Object.keys(n.security.ech).every((k) =>
            ["enabled", "config"].includes(k),
          ),
        );
        if (n.security.ech.config !== undefined)
          list(n.security.ech.config).forEach(str);
        if (n.security.ech.enabled !== undefined)
          requireValue(typeof n.security.ech.enabled === "boolean");
      }
      if (n.transport.headers)
        for (const [key, v] of Object.entries(obj(n.transport.headers))) {
          requireValue(!/[\r\n]/.test(key));
          for (const value of Array.isArray(v) ? v : [v])
            requireValue(!/[\r\n]/.test(str(value)));
        }
      requireValue(["tls", "none", "reality"].includes(n.security.kind));
      if (["vless", "vmess", "tuic"].includes(n.protocol))
        str((n as unknown as Obj).uuid);
      if (
        ["ss", "ssr", "trojan", "anytls", "tuic", "hysteria2"].includes(
          n.protocol,
        )
      )
        str((n as unknown as Obj).password);
      if (n.protocol === "hysteria2" && n.ports !== undefined)
        list(n.ports).forEach(str);
      if (n.protocol === "naive") {
        if (n.username !== undefined) str(n.username);
        if (n.password !== undefined) str(n.password);
        if (n.quic !== undefined) requireValue(typeof n.quic === "boolean");
      }
      if (n.protocol === "socks" && n.version !== undefined)
        requireValue(["4", "4a", "5"].includes(n.version));
      if (n.security.insecure !== undefined)
        requireValue(typeof n.security.insecure === "boolean");
      if (n.security.alpn !== undefined) list(n.security.alpn).forEach(str);
    } else
      requireValue(
        (n.kind === "opaque" && n.protocol === "opaque") ||
          (n.kind === "endpoint" &&
            ["wireguard", "openvpn"].includes(n.protocol) &&
            (n.protocol === "wireguard"
              ? n.dependencies.length <= 1
              : !n.dependencies.length)),
      );
  }
}
export { errorCode } from "../diagnostics/diagnostic.js";
