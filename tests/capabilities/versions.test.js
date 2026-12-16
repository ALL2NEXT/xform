import assert from "node:assert/strict";
import { test } from "node:test";
import {
  clientKnown,
  compareVersion,
  convert,
  coreCapabilities,
  defaultVersions,
  encode,
  getCapabilities,
  parse,
  roundtrip,
} from "../../packages/core/dist/index.js";

const id = "11111111-2222-4333-8444-555555555555";
const vless = "vless://" + id + "@example.org:443";
const spec = (format, version, scope = "nodes") => ({
  format,
  scope,
  core: { name: format, version },
});

test("pinned defaults and exact version evidence", () => {
  assert.deepEqual(defaultVersions, {
    "sing-box": "1.14.9",
    mihomo: "1.19.35",
    xray: "26.11.9",
  });
  for (const [format, version] of Object.entries(defaultVersions))
    assert.ok(coreCapabilities[format].includes(version));
  const versions = getCapabilities(spec("sing-box", "1.14.9"));
  assert.equal(
    versions.rules.find((r) => r.feature === "wireguard.outbound").state,
    "removed",
  );
  assert.equal(
    versions.rules.find((r) => r.feature === "dns.legacy").state,
    "removed",
  );
  assert.equal(compareVersion("v1.14.9", "1.14.9"), 0);
  const result = convert(
    "trojan://demo@example.org:443",
    spec("sing-box", "1.14.10"),
    { mode: "strict" },
  );
  assert.equal(result.output, null);
  assert.ok(
    result.diagnostics.some((d) => d.code === "CORE_CAPABILITY_UNKNOWN"),
  );
});

test("recent Xray refuses public plaintext VLESS and preserves the historical generation", () => {
  const old = convert(vless, spec("xray", "25.9.5"), { mode: "strict" });
  assert.equal(
    JSON.parse(old.output).outbounds[0].settings.vnext[0].address,
    "example.org",
  );
  const recent = convert(vless, "xray");
  assert.equal(recent.output, null);
  assert.ok(
    recent.diagnostics.some(
      (d) =>
        d.code === "SECURITY_SEMANTIC_LOSS" && d.fieldPath === "security.kind",
    ),
  );
  const local = convert(vless.replace("example.org", "[fd00::1]"), "xray");
  assert.equal(
    JSON.parse(local.output).outbounds[0].settings.address,
    "fd00::1",
  );
});

test("latest Xray rejects insecure TLS rather than substituting a different setting", () => {
  const input = vless + "?security=tls&insecure=1";
  assert.equal(convert(input, "xray").output, null);
  assert.ok(convert(input, spec("xray", "25.9.5")).output);
  const checked = roundtrip(input.replace("insecure=1", "insecure=0"), "xray");
  assert.equal(checked.after.nodes[0].security.insecure, false);
  assert.equal(checked.status, "normalized-equivalent");
});

test("certificate digests and verification names stay in native Xray", () => {
  const raw = JSON.parse(
    convert(vless + "?security=tls&sni=example.org", "xray").output,
  );
  raw.outbounds[0].streamSettings.tlsSettings.pinnedPeerCertSha256 =
    "ab".repeat(32);
  raw.outbounds[0].streamSettings.tlsSettings.verifyPeerCertByName =
    "example.org";
  const r = roundtrip(JSON.stringify(raw), "xray");
  assert.equal(r.status, "normalized-equivalent");
  assert.deepEqual(r.after.nodes[0].security.certificateSha256, [
    "ab".repeat(32),
  ]);
  assert.deepEqual(r.after.nodes[0].security.verifyNames, ["example.org"]);
  assert.equal(
    clientKnown(r.after.nodes[0], {
      format: "uri",
      scope: "nodes",
      client: { name: "v2rayNG", version: "2.3.15" },
    }),
    false,
  );
  assert.equal(
    convert(JSON.stringify(raw), spec("xray", "25.9.5")).output,
    null,
  );
  assert.equal(convert(JSON.stringify(raw), "mihomo").output, null);
});

test("Mihomo VLESS XHTTP requires a compatible version and keeps its transport fields", () => {
  const input =
    vless + "?type=xhttp&security=tls&host=edge.test&path=/demo&mode=auto";
  const r = roundtrip(input, "mihomo");
  assert.equal(r.status, "normalized-equivalent");
  assert.equal(r.after.nodes[0].transport.host, "edge.test");
  assert.equal(r.after.nodes[0].transport.mode, "auto");
  assert.equal(convert(input, spec("mihomo", "1.19.10")).output, null);
});

test("sing-box DNS migration preserves explicit detours and rejects implicit dialer changes", () => {
  const raw = JSON.parse(
    convert("trojan://demo@example.org:443#A", "sing-box").output,
  );
  raw.dns = {
    servers: [{ address: "192.0.2.53", tag: "upstream", detour: "A" }],
    final: "upstream",
  };
  const target = spec("sing-box", "1.14.9", "profile");
  const options = { source: { version: "1.12.0" } };
  const r = convert(JSON.stringify(raw), target, options);
  assert.deepEqual(JSON.parse(r.output).dns.servers[0], {
    tag: "upstream",
    type: "udp",
    server: "192.0.2.53",
    detour: "A",
  });
  delete raw.dns.servers[0].detour;
  assert.equal(convert(JSON.stringify(raw), target, options).output, null);
  const config = JSON.parse(r.output);
  assert.equal(parse(JSON.stringify(config)).profiles[0].dns.final, "upstream");
});

test("source version survives the parse and encode API boundary", () => {
  const raw = JSON.parse(
    convert("trojan://demo@example.org:443#A", "sing-box").output,
  );
  raw.dns = { servers: [{ address: "local" }] };
  const document = parse(JSON.stringify(raw), {
    source: { version: "1.12.0" },
  });
  const result = encode(document, { format: "sing-box", scope: "profile" });
  assert.deepEqual(JSON.parse(result.output).dns.servers[0], { type: "local" });
});
