import assert from "node:assert/strict";
import { test } from "node:test";
import * as x from "../../packages/core/dist/index.js";
import { wg } from "../fixtures/protocols.js";

const id = "11111111-2222-4333-8444-555555555555",
  v = "vless://" + id + "@example.org:443",
  trojan = "trojan://demo@example.org:443#A",
  any = "anytls://demo@example.org:443?";
const chain =
  "proxies:\n - {name: A, type: trojan, server: a, port: 443, password: demo, dialer-proxy: B}\n - {name: B, type: trojan, server: b, port: 443, password: demo}\n - {name: C, type: trojan, server: c, port: 443, password: demo}";
const target = { format: "sing-box", scope: "profile" };
const sb = (version) => ({ ...target, core: { name: "sing-box", version } });
const profile = (config) =>
  x.convert(trojan, target, { hydrate: { format: "sing-box", config } });
test("failure after preflight invalidates inbound edges including earlier rows", () => {
  const a = x.adapters["sing-box"],
    write = a.encode;
  try {
    a.encode = (n) => {
      if (n.name === "B") throw Error("untrusted");
      return write(n);
    };
    const r = x.convert(chain, "sing-box");
    assert.deepEqual(
      JSON.parse(r.output).outbounds.map((n) => n.tag),
      ["C"],
    );
    assert.ok(r.diagnostics.some((d) => d.code === "REFERENCE_DANGLING"));
    assert.ok(!JSON.stringify(r.diagnostics).includes("untrusted"));
    const grouped =
      chain + "\nproxy-groups: [{type: select, name: G, proxies: [A]}]";
    assert.equal(x.convert(grouped, target).output, null);
  } finally {
    a.encode = write;
  }
});
test("actual encoder omission blocks unsafe output", () => {
  const a = x.adapters["sing-box"],
    write = a.encode;
  try {
    a.encode = (n) => {
      const r = write(n);
      delete r.tls.insecure;
      return r;
    };
    const result = x.convert(trojan.replace("#", "?insecure=0#"), "sing-box");
    assert.equal(result.output, null);
    assert.ok(
      result.diagnostics.some((d) => d.code === "SECURITY_SEMANTIC_LOSS"),
    );
  } finally {
    a.encode = write;
  }
});
test("policy error excluded only when unrelated", () => {
  for (const suffix of [
    "\nrules: ['BAD,a,b']",
    "\nproxy-groups: [{name: G, type: select, proxies: []}]",
    "\nrules: ['MATCH,missing']",
  ]) {
    const s = chain + suffix;
    assert.equal(
      x.convert(s, "sing-box", { mode: "strict" }).status,
      "complete",
    );
    assert.equal(x.convert(s, target).output, null);
  }
  assert.equal(
    x.convert(chain.replace("proxy: B", "proxy: X"), "sing-box", {
      mode: "strict",
    }).output,
    null,
  );
});
test("final hydration checks route, DNS, duplicate tag, local listener and active data", () => {
  for (const config of [
    { route: { final: "missing" } },
    { route: { rules: [{ domain: ["example.org"], outbound: "missing" }] } },
    { dns: { servers: [{ address: "local", detour: "missing" }] } },
    {
      inbounds: [
        { type: "mixed", listen: "127.0.0.1", listen_port: 1000, tag: "A" },
      ],
    },
    { inbounds: [{ type: "mixed", listen: "0.0.0.0", listen_port: 1000 }] },
    { script: "do not run" },
    { endpoints: [] },
  ]) {
    assert.equal(profile(config).output, null);
  }
  const valid = profile({ route: { final: "A" } });
  assert.ok(valid.output);
  assert.ok(
    valid.fields.some(
      (r) =>
        r.status === "generated-by-preset" && r.fieldPath === "route.final",
    ),
  );
});
test("hydrated group cycles and missing members cannot escape", () => {
  for (const proxies of [[], ["G"], ["missing"]]) {
    assert.equal(
      x.convert(
        trojan,
        { format: "mihomo", scope: "profile" },
        {
          hydrate: {
            format: "mihomo",
            config: {
              "proxy-groups": [{ type: "select", name: "G", proxies }],
            },
          },
        },
      ).output,
      null,
    );
  }
});
test("actual destination paths for XHTTP leaf and explicit false", () => {
  const options = {
    host: "example.org",
    mode: "auto",
    extra: { xmux: { maxConcurrency: 4 } },
  };
  const s =
    v +
    "?type=xhttp&security=tls&allow_insecure=0&xhttpOptions=" +
    encodeURIComponent(JSON.stringify(options));
  const r = x.roundtrip(s, "xray");
  assert.equal(r.status, "normalized-equivalent");
  const leaf = r.conversion.fields.find(
    (f) => f.fieldPath === "transport.extra.xmux.maxConcurrency",
  );
  assert.equal(
    leaf.outputPath,
    "streamSettings.xhttpSettings.extra.xmux.maxConcurrency",
  );
  assert.equal(r.after.nodes[0].security.insecure, false);
  assert.equal(
    x.convert(s + "&mode=packet-up", "xray").diagnostics[0].code,
    "FIELD_CONFLICT",
  );
  assert.equal(x.convert(s, "sing-box").output, null);
});
test("AnyTLS explicit seconds, durations, zero, bare ambiguous, aliases and overflow", () => {
  const r = x.convert(
    any +
      "idle-session-timeout=2m&idle_session_check_interval=0s&min_idle_session=0",
    "sing-box",
  );
  const row = JSON.parse(r.output).outbounds[0];
  assert.equal(row.idle_session_timeout, "120s");
  assert.equal(row.idle_session_check_interval, "0s");
  assert.equal(row.min_idle_session, 0);
  assert.equal(x.convert(r.output, "uri").output, null);
  assert.equal(x.convert(any + "idle_session_timeout=0", "uri").output, null);
  assert.equal(
    x.convert(
      any + "idle_session_timeout=30s&idle-session-timeout=20s",
      "sing-box",
    ).diagnostics[0].code,
    "FIELD_CONFLICT",
  );
  assert.equal(
    x.convert(any + "idle_session_timeout=9007199254740991h", "sing-box")
      .output,
    null,
  );
  assert.equal(x.parse(any).nodes[0].checkSeconds, undefined);
});
test("WireGuard CONF and endpoint field paths, multi peer, IPv6 and keepalive", () => {
  const conf =
    wg.replace("192.0.2.1", "[2001:db8::1]") +
    "\nPersistentKeepalive = 25\nPresharedKey = " +
    x.encodeBase64("p".repeat(32));
  const r = x.roundtrip(conf, sb("1.12.0"));
  assert.equal(r.status, "normalized-equivalent");
  assert.equal(r.after.nodes[0].peers[1].keepalive, 25);
  assert.ok(
    r.conversion.fields.some(
      (f) =>
        f.outputPath === "peers[0].allowed_ips[0]" &&
        f.status !== "unsupported",
    ),
  );
  assert.equal(
    x.roundtrip(r.conversion.output, "wireguard").status,
    "normalized-equivalent",
  );
  assert.equal(x.convert(conf, sb("1.10.0")).output, null);
  assert.equal(x.convertBatch([wg, wg], "wireguard").output, null);
  assert.equal(x.convert(conf + "\nPostUp = active", "wireguard").output, null);
});
test("deduplication interns dependencies, preserves names, excludes extensions", () => {
  const d = x.parseBatch([chain, chain.replace("name: A", "name: D")], {
    deduplicate: true,
  });
  assert.equal(d.nodes.length, 3);
  assert.deepEqual(
    d.nodes[0].provenance.map((o) => o.name),
    ["A", "D"],
  );
  assert.equal(
    x.parseBatch([chain, chain.replace("server: b", "server: d")], {
      deduplicate: true,
    }).nodes.length,
    5,
  );
  assert.equal(
    x.parseBatch([v + "?unknown=x", v + "?unknown=x"], { deduplicate: true })
      .nodes.length,
    2,
  );
});
test("semantic differences omit secrets and preserve ordered ALPN", () => {
  const a = x.parse(v + "?security=tls&alpn=h2,http%2F1.1");
  assert.equal(x.compareSemantics(a, a).status, "equivalent");
  const b = x.parse(v + "?security=tls&alpn=http%2F1.1,h2");
  assert.equal(x.compareSemantics(a, b).status, "different");
  assert.ok(!JSON.stringify(x.compareSemantics(a, b)).includes(id));
  assert.equal(
    x.roundtrip(v + "?unrecognized=secret", "uri").status,
    "indeterminate",
  );
  assert.equal(x.roundtrip(v + "?type=xhttp", "sing-box").after, null);
});
test("IR direct inputs, options, comparison and budgets fail closed", () => {
  const cyclic = {};
  cyclic.self = cyclic;
  let hit = false;
  const accessor = {
    get route() {
      hit = true;
      return {};
    },
  };
  for (const c of [cyclic, accessor, JSON.parse('{"__proto__":{"evil":true}}')])
    assert.equal(profile(c).output, null);
  assert.equal(hit, false);
  for (const d of [null, {}, cyclic, [], { ...x.parse(v), schemaVersion: 2 }]) {
    assert.equal(x.encode(d, "xray").output, null);
    assert.equal(x.compareSemantics(d, d).status, "indeterminate");
  }
  for (const to of [null, "__proto__", { format: "sing-box", scope: "bad" }])
    assert.equal(x.convert(v, to).status, "failed");
  assert.equal(x.convert(v, "xray", { mode: "bad" }).output, null);
  assert.equal(x.convert(v, "xray", { limits: { output: 8 } }).output, null);
  assert.equal(x.convert(v, "xray", { limits: { nodes: NaN } }).output, null);
});
test("verified version gates and source-only client evidence", () => {
  assert.ok(x.compareVersion("1.9.8", "1.10.0") < 0);
  assert.equal(x.compareVersion("1.10.0-dev", "1.10.0"), undefined);
  for (const [name, version] of [
    ["v2rayNG", "2.3.15"],
    ["v2rayN", "7.25.6"],
    ["NekoBox", "1.4.2"],
  ]) {
    const t = { format: "uri", scope: "nodes", client: { name, version } };
    assert.equal(x.getCapabilities(t).client.evidence, "source-confirmed");
    assert.equal(
      x.convert(name === "NekoBox" ? any : v, t, { mode: "strict" }).status,
      "complete",
    );
    assert.equal(
      x.convert(
        v,
        { ...t, client: { name, version: "1.0.0" } },
        { mode: "strict" },
      ).output,
      null,
    );
  }
  assert.equal(
    x.getCapabilities({
      format: "uri",
      scope: "nodes",
      client: { name: "Shadowrocket" },
    }).client.evidence,
    "unknown",
  );
  const link =
    v +
    "?encryption=mlkem768x25519plus.native.1rtt." +
    x.encodeBase64("a".repeat(32), true);
  const xr = (version) => ({
    format: "xray",
    scope: "nodes",
    core: { name: "xray", version },
  });
  assert.equal(x.convert(link, xr("25.6.8")).output, null);
  assert.ok(x.convert(link, xr("25.9.5")).output);
});
test("each leg of native loops reparses real text", () => {
  for (const path of [
    ["mihomo", "sing-box", "mihomo"],
    ["mihomo", "xray", "mihomo"],
    ["sing-box", "xray", "sing-box"],
    ["mihomo", "sing-box", "xray", "uri"],
  ]) {
    let input =
      v + "?type=ws&host=example.org&path=%2F&security=tls&insecure=0";
    for (const f of path) {
      const r = x.roundtrip(input, f, { mode: "strict" });
      assert.ok(
        ["equivalent", "normalized-equivalent"].includes(r.status),
        JSON.stringify(r.differences),
      );
      input = r.conversion.output;
    }
  }
});
test("comments, mixed Base64 and certificate contents are isolated", () => {
  const s = "# " + v + "\n" + trojan + "\n" + x.encodeBase64(v, true);
  assert.equal(x.parse(s).nodes.length, 2);
  const d = x.parse(
    "client\nremote x 443\n<ca>\nremote fake 1\n</ca>\nplugin external",
  );
  assert.equal(d.nodes[0].remotes.length, 1);
  assert.ok(d.diagnostics.some((e) => e.code === "RESOURCE_REQUIRED"));
});
test("Trojan local sections", () => {
  for (const f of ["surge", "loon", "quantumult-x"]) {
    const s = "trojan://demo@example.org:443?sni=example.org&allowInsecure=0#A";
    const r = x.roundtrip(s, f);
    assert.equal(r.status, "normalized-equivalent");
  }
});
