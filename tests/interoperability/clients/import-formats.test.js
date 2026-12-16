import assert from "node:assert/strict";
import { test } from "node:test";
import {
  convert,
  encodeBase64,
  parse,
} from "../../../packages/core/dist/index.js";

for (const format of ["surge", "loon", "quantumult-x"])
  for (const input of [
    "ss://" + encodeBase64("aes-128-gcm:demo", true) + "@example.org:443#SS",
    "http://u:p@example.org:80#HTTP",
  ]) {
    test(format + " " + input.split(":")[0], () => {
      const r = convert(input, format);
      assert.equal(r.status, "complete");
      assert.equal(convert(r.output, "uri", { format }).output, input);
    });
  }
test("QX tls inversion", () => {
  const s =
    "[server_local]\nhttp=example.org:443, over-tls=true, tls-verification=true, tag=A";
  const n = parse(s).nodes[0];
  assert.equal(n.security.insecure, false);
  assert.ok(convert(s, "sing-box").output);
});
test("platform sections retained", () => {
  const s = "[Proxy]\nA = http, x, 80\n[Script]\nnever run";
  assert.equal(parse(s).diagnostics[0].code, "FORMAT_AMBIGUOUS");
  const r = convert(s, "uri", { format: "surge" });
  assert.equal(r.output, "http://x:80#A");
  assert.ok(r.diagnostics.some((i) => i.code === "PROFILE_LOSS"));
});
test("AnyTLS official omitted port examples", () => {
  for (const suffix of [
    "/?sni=real.example.com",
    "/?sni=127.0.0.1&insecure=1",
    "",
    ":/",
  ]) {
    const n = parse("anytls://letmein@example.com" + suffix).nodes[0];
    assert.equal(n.port, 443);
    assert.equal(n.password, "letmein");
  }
});
test("three adjacent blocks", () => {
  const a = convert("trojan://p@x:443", "mihomo").output;
  const b = convert("trojan://p@x:443", "xray").output;
  assert.equal(parse(a + "---\n" + a + b).nodes.length, 3);
});
test("JSON inside URI also bounded", () => {
  const r = parse(
    "vless://a@x:443?type=xhttp&extra=" +
      encodeURIComponent('{"a":{"b":{"c":true}}}'),
    { limits: { depth: 2 } },
  );
  assert.equal(r.diagnostics[0].code, "DECODE_LIMIT_EXCEEDED");
});
test("https cannot disable tls", () =>
  assert.equal(convert("https://x:443?security=none", "uri").output, null));
