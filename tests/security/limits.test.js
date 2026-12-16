import assert from "node:assert/strict";
import { test } from "node:test";
import {
  convert,
  encodeBase64,
  invoke,
  parse,
} from "../../packages/core/dist/index.js";

const s = "trojan://demo@test.invalid:443";
for (const [key, input] of Object.entries({
  input: s,
  unwrap: encodeBase64(s),
  depth: '{"a":[{}]}',
  nodes: s,
  blocks: s,
  decoded: encodeBase64(s),
  aliases: "proxies: [&a {}, *a]",
}))
  test("limit " + key, () =>
    assert.equal(
      parse(input, { limits: { [key]: 0 } }).diagnostics[0].code,
      "DECODE_LIMIT_EXCEEDED",
    ),
  );
test("prototype keys and cycles", () => {
  for (const input of [
    '{"__proto__":{"polluted":true}}',
    "proxies: &a [*a]",
    "proxies: [{constructor: {prototype: {polluted: true}}}]",
  ])
    assert.equal(convert(input, "uri").output, null);
  assert.equal({}.polluted, undefined);
});
test("bridge", () => {
  assert.equal(
    JSON.parse(invoke(JSON.stringify({ input: s, target: "sing-box" }))).status,
    "complete",
  );
  assert.equal(JSON.parse(invoke("{")).status, "failed");
});
test("seeded malformed inputs", () => {
  let seed = 17;
  const alphabet = "{}[]()\\%#:?&*=-012ab+ /\n\ud800";
  for (let i = 0; i < 1500; i++) {
    let v = ["ss://", "{", "proxies:\n", "", s + "?a="][i % 5];
    for (let j = 0; j < i % 80; j++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) | 0;
      v += alphabet[(seed >>> 0) % alphabet.length];
    }
    convert(v, "uri");
  }
});
