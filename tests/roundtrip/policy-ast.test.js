import assert from "node:assert/strict";
import { test } from "node:test";
import {
  compareSemantics,
  convert,
  encode,
  parse,
  roundtrip,
} from "../../packages/core/dist/index.js";

const a =
  "proxies: [{name: A, type: trojan, server: example.org, port: 443, password: demo}]\n";
test("explicit predicate edits are compared and rendered", () => {
  const original = parse(a + "rules: ['DOMAIN,example.org,A']");
  const edited = structuredClone(original);
  edited.profiles[0].rules[0].predicate.values = ["edited.example.org"];
  assert.equal(
    compareSemantics(original, edited, { scope: "profile" }).status,
    "different",
  );
  assert.match(
    encode(edited, { format: "mihomo", scope: "profile" }).output,
    /DOMAIN,edited\.example\.org,A/,
  );
});

test("safe route subset maintains action tags across native profiles", () => {
  let raw = a + "rules: ['DOMAIN,example.org,A','MATCH,A']";
  for (const format of ["xray", "sing-box", "mihomo"]) {
    const r = roundtrip(raw, { format, scope: "profile" }, { mode: "strict" });
    assert.equal(
      r.status,
      "normalized-equivalent",
      JSON.stringify(r.diagnostics),
    );
    raw = r.conversion.output;
  }
  assert.equal(
    convert(a + "rules: ['DOMAIN-SUFFIX,example.org,A']", {
      format: "xray",
      scope: "profile",
    }).output,
    null,
  );
});

test("serialized output cannot exceed its budget", () => {
  const link = "trojan://demo@example.org:443#A";
  const result = convert(link, "base64");
  assert.equal(
    convert(link, "base64", { limits: { output: result.output.length } })
      .output,
    result.output,
  );
  const refused = convert(link, "base64", {
    limits: { output: result.output.length - 1 },
  });
  assert.equal(refused.output, null);
  assert.equal(refused.diagnostics.at(-1).fieldPath, "output");
});

test("a cross-core ruleset needs an explicit default action", () => {
  const input = a + "rules: ['DOMAIN,example.org,A']";
  const result = convert(input, { format: "xray", scope: "profile" });
  assert.equal(result.output, null);
  assert.ok(
    result.diagnostics.some(
      (d) => d.code === "PROFILE_LOSS" && d.fieldPath === "rules.default",
    ),
  );
});
