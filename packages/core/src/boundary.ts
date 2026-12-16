import {
  type DocumentIR,
  defaults,
  type FormatId,
  list,
  type Obj,
  type Options,
  obj,
  str,
  type Target,
  type TargetSpec,
} from "./ir.js";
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
export function requireValue(ok: unknown, code = "INVALID_FIELD"): asserts ok {
  if (!ok) throw Error(code);
}
// Inspect descriptors first. Never invoke accessors on caller-provided data.
export function inspect(value: unknown, max = defaults.decoded, depth = 64) {
  let remaining = max;
  const active = new Set<object>();
  function walk(v: unknown, d: number) {
    requireValue(d <= depth && --remaining >= 0, "DECODE_LIMIT_EXCEEDED");
    if (v === undefined || v === null || typeof v === "boolean") return;
    if (typeof v === "string") {
      remaining -= v.length;
      requireValue(remaining >= 0, "DECODE_LIMIT_EXCEEDED");
      return;
    }
    if (typeof v === "number") {
      requireValue(
        Number.isFinite(v) && (!Number.isInteger(v) || Number.isSafeInteger(v)),
      );
      return;
    }
    requireValue(typeof v === "object" && !active.has(v));
    const proto = Object.getPrototypeOf(v);
    requireValue(
      Array.isArray(v)
        ? proto === Array.prototype && v.length <= remaining
        : proto === Object.prototype || proto === null,
    );
    active.add(v);
    for (const k of Object.getOwnPropertyNames(v)) {
      if (Array.isArray(v) && k === "length") continue;
      requireValue(
        !["__proto__", "constructor", "prototype", "toJSON"].includes(k),
      );
      remaining -= k.length;
      const desc = Object.getOwnPropertyDescriptor(v, k);
      requireValue(desc?.enumerable && "value" in desc);
      walk(desc.value, d + 1);
    }
    active.delete(v);
  }
  walk(value, 0);
}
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
            !n.dependencies.length),
      );
  }
}
export function errorCode(e: unknown) {
  return e instanceof Error &&
    [
      "DECODE_LIMIT_EXCEEDED",
      "FIELD_CONFLICT",
      "REFERENCE_DANGLING",
      "GROUP_EMPTY",
      "DEPENDENCY_CYCLE",
      "SECURITY_SEMANTIC_LOSS",
      "FIELD_UNREPRESENTABLE",
    ].includes(e.message)
    ? e.message
    : "INVALID_FIELD";
}
