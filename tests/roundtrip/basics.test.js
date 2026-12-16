import assert from "node:assert/strict";
import { test } from "node:test";
import * as x from "../../packages/core/dist/index.js";

const id = "11111111-2222-4333-8444-555555555555";
const link =
  "vless://" +
  id +
  "@[2001:db8::1]:443?type=ws&security=tls&encryption=none&host=edge.test&path=%2Fchat%3Fx%3D1&allowInsecure=0&alpn=h2%2Chttp%2F1.1&sni=test.invalid#港%20湾";
const samples = [
  link,
  "ss://" + x.encodeBase64("aes-256-gcm:密码:/", true) + "@example.org:443#S",
  "trojan://pass%23%3A@127.0.0.1:443?sni=demo.invalid#T",
  "vmess://" +
    x.encodeBase64(
      JSON.stringify({
        v: "2",
        add: "example.org",
        port: "443",
        id,
        net: "tcp",
        scy: "auto",
        ps: "V",
      }),
    ),
  "socks5://u:p@example.org:1080#P",
  "https://u:p@example.org:8080#H",
  "anytls://pw@example.org:443?sni=example.org#A",
  "hy2://pw@example.org:443?insecure=0#Y",
  "tuic://" + id + ":pw@example.org:443?alpn=h3#U",
];
function semantics(n) {
  const {
    raw: _raw,
    provenance: _provenance,
    semanticId: _semanticId,
    origins: _origins,
    sourceId: _source,
    id: _id,
    extensions: _extensions,
    ...rest
  } = n;
  return JSON.parse(JSON.stringify(rest));
}
for (const input of samples)
  for (const format of ["uri", "base64", "sing-box", "mihomo", "xray"]) {
    if (format === "xray" && samples.indexOf(input) > 5) continue;
    test("roundtrip " + input.split(":")[0] + " via " + format, () => {
      const a = x.parse(input).nodes[0];
      const r = x.convert(input, format, { mode: "strict" });
      assert.equal(r.status, "complete", JSON.stringify(r.diagnostics));
      const b = x.convert(r.output, "uri", { mode: "strict" });
      assert.equal(b.status, "complete", JSON.stringify(b.diagnostics));
      assert.deepEqual(semantics(x.parse(b.output).nodes[0]), semantics(a));
    });
  }
test("three native formats", () => {
  let s = link;
  for (const f of ["sing-box", "mihomo", "xray", "uri"])
    s = x.convert(s, f, { mode: "strict" }).output;
  assert.deepEqual(
    semantics(x.parse(s).nodes[0]),
    semantics(x.parse(link).nodes[0]),
  );
});
test("BOM, prose, nested subscription", () => {
  assert.equal(
    x.parse("\uFEFFnote " + link + "\r\n" + samples[1]).nodes.length,
    2,
  );
  assert.equal(
    x.detect(x.encodeBase64(x.encodeBase64(link, true))).format,
    "base64",
  );
});
test("anytls seconds", () => {
  const s =
    "proxies: [{type: anytls, server: x, port: 443, password: p, idle-session-check-interval: 30}]";
  const out = x.convert(s, "sing-box").output;
  assert.equal(JSON.parse(out).outbounds[0].idle_session_check_interval, "30s");
  assert.equal(x.parse(out).nodes[0].checkSeconds, 30);
});
test("alias and multiline scalar", () => {
  const s =
    "note: |\n  ss://not-a-link\nproxies:\n - &a {name: x, type: trojan, server: x, port: 443, password: p}\n - *a";
  assert.equal(x.parse(s).nodes.length, 2);
  assert.equal(
    x.parse(s, { limits: { aliases: 0 } }).diagnostics[0].code,
    "DECODE_LIMIT_EXCEEDED",
  );
});
test("reality short ID", () => {
  const s =
    "vless://" + id + "@x:443?security=reality&sid=0000&pbk=abc&fp=chrome";
  for (const f of ["xray", "mihomo", "sing-box"])
    assert.equal(
      x.parse(x.convert(s, f).output).nodes[0].security.shortId,
      "0000",
    );
});
test("XHTTP nested extra", () => {
  const s =
    "vless://" +
    id +
    "@x:443?type=xhttp&mode=auto&extra=" +
    encodeURIComponent('{"headers":{"X":"}"}}');
  const out = x.convert(s, "xray").output;
  assert.equal(x.parse(out + out).nodes.length, 2);
  assert.equal(x.parse(out).nodes[0].transport.extra.headers.X, "}");
  assert.equal(x.convert(out, "sing-box").status, "failed");
});
test("SIP003", () => {
  const s = samples[1].replace("#S", "/?plugin=obfs-local%3Bobfs%3Dhttp#S");
  assert.equal(
    x.parse(x.convert(s, "sing-box").output).nodes[0].pluginOptions,
    "obfs=http",
  );
  assert.equal(x.convert(s, "xray").output, null);
});
test("hopping", () => {
  const r = x.convert(samples[7].replace("#Y", "&mport=443-450#Y"), "sing-box");
  assert.deepEqual(JSON.parse(r.output).outbounds[0].server_ports, ["443:450"]);
});
test("header loss", () => {
  const s = JSON.parse(x.convert(link, "sing-box").output);
  s.outbounds[0].transport.headers.Other = "extra";
  assert.equal(x.convert(JSON.stringify(s), "uri").output, null);
});
test("scope and dependencies", () => {
  const s =
    "proxies:\n - {type: trojan, name: A, server: x, password: p, port: 443}\n - {type: trojan, name: B, server: y, password: p, port: 443, dialer-proxy: A}\nproxy-groups: [{type: select, name: G, proxies: [B]}]\nrules: [MATCH\\,G]".replace(
      "[MATCH\\,G]",
      "['MATCH,G']",
    );
  const d = x.parseBatch([s, s], { deduplicate: true });
  assert.equal(d.duplicateNodes, 2);
  assert.equal(x.emitOutbounds(d, "sing-box").outbounds[1].detour, "A");
  assert.equal(x.convert(s, "uri").statistics.emittedNodes, 1);
  assert.ok(x.convert(s, { format: "mihomo", scope: "profile" }).output);
  assert.equal(
    x.convert(s.replace("[B]", "[]"), { format: "mihomo", scope: "profile" })
      .output,
    null,
  );
  assert.ok(
    x
      .validate(x.parse(s.replace("proxy: A", "proxy: B")))
      .some((i) => i.code === "DEPENDENCY_CYCLE"),
  );
});
test("strict and unknown parameters", () => {
  const s = link.replace("#", "&vendor=secret#");
  assert.equal(x.convert(s, "uri").status, "partial");
  assert.equal(x.convert(s, "uri", { mode: "strict" }).output, null);
  assert.equal(x.parse(s).nodes[0].extensions.vendor, "secret");
});
test("security conflict", () => {
  const r = x.convert(link.replace("#", "&insecure=1#"), "uri");
  assert.equal(r.diagnostics[0].code, "FIELD_CONFLICT");
  assert.ok(!JSON.stringify(r.diagnostics).includes(id));
});
test("opaque and independent inputs", () => {
  const r = x.convertBatch(["ssr://bad", link, "{invalid}"], "uri");
  assert.equal(r.statistics.emittedNodes, 1);
  assert.equal(r.nodes[0].kind, "opaque");
});
test("wireguard and ovpn", () => {
  assert.equal(
    x.parse(
      "[Interface]\nPrivateKey = fake\n[Peer]\nEndpoint = a\n[Peer]\nEndpoint = b",
    ).nodes[0].peers.length,
    2,
  );
  const d = x.parse(
    "client\nremote a\nremote b\n<ca>\n" + link + "\n</ca>\nup test",
  );
  assert.equal(d.nodes[0].remotes.length, 2);
  assert.ok(d.diagnostics.some((i) => i.code === "RESOURCE_REQUIRED"));
});
test("version gates", () => {
  assert.ok(
    x
      .convert(samples[6], {
        format: "sing-box",
        scope: "nodes",
        core: { name: "sing-box", version: "1.10.0" },
      })
      .diagnostics.some((i) => i.code === "VERSION_UNSUPPORTED"),
  );
});
test("combination", () =>
  assert.equal(
    x.convert(samples[6].replace("#", "&type=ws#"), "uri").output,
    null,
  ));
