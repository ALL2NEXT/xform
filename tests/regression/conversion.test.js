import assert from "node:assert/strict";
import { test } from "node:test";
import {
  convert,
  encodeBase64,
  parse,
  parseBatch,
} from "../../packages/core/dist/index.js";

test("duplicate JSON security key", () => {
  const raw =
    '{"outbounds":[{"type":"trojan","tls":{"insecure":false,"insec\\u0075re":true}}]}';
  assert.equal(parse(raw).diagnostics[0].code, "FIELD_CONFLICT");
});
test("semantic distinction after dedupe", () => {
  const inputs = ["a", "b", "a"].map(
    (p, i) => "trojan://" + p + "@example.org:443#" + i,
  );
  assert.equal(parseBatch(inputs, { deduplicate: true }).nodes.length, 2);
});
test("SIP003 obfs across YAML", () => {
  const input =
    "ss://" +
    encodeBase64("aes-128-gcm:demo", true) +
    "@example.org:443/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.org#S";
  assert.equal(convert(convert(input, "mihomo").output, "uri").output, input);
});
test("invalid ports and aliases", () => {
  for (const bad of [
    "trojan://p@x:99999",
    "trojan://x@x:1?allowInsecure=yes",
    "trojan://%XX@x:1",
  ])
    assert.equal(convert(bad, "xray").output, null);
});
test("unknown core cannot pass strict", () => {
  const r = convert(
    "trojan://p@x:443",
    {
      format: "sing-box",
      scope: "nodes",
      core: { name: "sing-box", version: "9.0.0" },
    },
    { mode: "strict" },
  );
  assert.equal(r.output, null);
  assert.equal(r.diagnostics[0].code, "CORE_CAPABILITY_UNKNOWN");
});
test("legacy SS password percent", () => {
  const input = "ss://" + encodeBase64("aes-128-gcm:50%free@x:443");
  assert.equal(parse(input).nodes[0].password, "50%free");
});
