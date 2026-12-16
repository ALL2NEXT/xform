import assert from "node:assert/strict";
import { test } from "node:test";
import {
  convert,
  emitOutbounds,
  parse,
  roundtrip,
} from "../../packages/core/dist/index.js";
import { openvpn, wg } from "../fixtures/protocols.js";

test("WireGuard through all three latest native formats", () => {
  const original = parse(wg).nodes[0];
  for (const format of ["mihomo", "sing-box", "xray"]) {
    const result = convert(wg, format, { mode: "strict" });
    assert.equal(result.status, "complete", JSON.stringify(result.diagnostics));
    const node = parse(result.output).nodes[0];
    assert.equal(node.protocol, "wireguard");
    assert.deepEqual(node.peers, original.peers);
    assert.equal(
      roundtrip(result.output, "wireguard").status,
      "normalized-equivalent",
    );
  }
  assert.equal(emitOutbounds(parse(wg), "sing-box").endpoints.length, 1);
  assert.equal(emitOutbounds(parse(wg), "xray").outbounds.length, 1);
});

test("endpoint failures participate in dependency resolution for both scopes", () => {
  const input = JSON.parse(convert(wg, "sing-box").output);
  const reference = input.endpoints[0].tag;
  input.endpoints[0].private_key = "invalid";
  input.outbounds = [
    {
      type: "trojan",
      tag: "dependent",
      server: "example.org",
      server_port: 443,
      password: "t",
      tls: { enabled: true },
      detour: reference,
    },
    {
      type: "trojan",
      tag: "independent",
      server: "example.org",
      server_port: 443,
      password: "t",
      tls: { enabled: true },
    },
  ];
  const result = convert(JSON.stringify(input), "sing-box");
  assert.deepEqual(
    JSON.parse(result.output).outbounds.map((row) => row.tag),
    ["independent"],
  );
  assert.ok(result.diagnostics.some((x) => x.code === "REFERENCE_DANGLING"));
  assert.equal(
    convert(JSON.stringify(input), "sing-box", { mode: "strict" }).output,
    null,
  );
});

test("OpenVPN client requires the declared sing-box build features and roundtrips through endpoints", () => {
  const target = {
    format: "sing-box",
    scope: "nodes",
    core: {
      name: "sing-box",
      version: "1.14.9",
      features: ["with_openvpn", "with_gvisor"],
    },
  };
  assert.equal(parse(openvpn).nodes[0].client.server, "192.0.2.20");
  const r = roundtrip(openvpn, target, { mode: "strict" });
  assert.equal(r.status, "normalized-equivalent");
  assert.equal(
    JSON.parse(r.conversion.output).endpoints[0].route_no_pull,
    true,
  );
  assert.equal(
    roundtrip(r.conversion.output, "openvpn").status,
    "normalized-equivalent",
  );
  const refused = convert(openvpn, "sing-box");
  assert.equal(refused.output, null);
  assert.ok(
    refused.diagnostics.some((e) => e.code === "CORE_BUILD_FEATURE_REQUIRED"),
  );
  for (const unsafe of [
    "up test.sh",
    "redirect-gateway def1",
    "ca /tmp/ca.pem",
  ])
    assert.equal(convert(openvpn + "\n" + unsafe, target).output, null);
});

test("Naive stays distinct from HTTP and requires build support", () => {
  const raw = JSON.stringify({
    outbounds: [
      {
        tag: "N",
        type: "naive",
        server: "example.org",
        server_port: 443,
        username: "u",
        password: "p",
        tls: { enabled: true },
        quic: false,
      },
    ],
  });
  assert.equal(parse(raw).nodes[0].protocol, "naive");
  assert.equal(convert(raw, "sing-box").output, null);
  assert.equal(convert(raw, "uri").output, null);
  const target = {
    format: "sing-box",
    scope: "nodes",
    core: {
      name: "sing-box",
      version: "1.14.9",
      features: ["with_naive_outbound"],
    },
  };
  const result = roundtrip(raw, target, { mode: "strict" });
  assert.equal(result.status, "normalized-equivalent");
  assert.equal(result.after.nodes[0].quic, false);
});
