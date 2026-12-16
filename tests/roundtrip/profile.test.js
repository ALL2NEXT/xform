import assert from "node:assert/strict";
import { test } from "node:test";
import { convert, encode, parse } from "../../packages/core/dist/index.js";

const input =
  "proxies: [{name: A, type: trojan, server: example.org, port: 443, password: demo}]\nproxy-groups: [{name: Pick, type: select, proxies: [A]}]\nrules: ['DOMAIN,example.org,Pick','MATCH,A']";
test("profile graph survives rename and two encodes", () => {
  const d = parse(input);
  d.nodes[0].name = "Renamed";
  const a = encode(
    d,
    { format: "sing-box", scope: "profile" },
    { mode: "strict" },
  );
  assert.equal(JSON.parse(a.output).route.final, "Renamed");
  const b = convert(
    a.output,
    { format: "mihomo", scope: "profile" },
    { mode: "strict" },
  );
  assert.match(b.output, /MATCH,Renamed/);
  assert.match(b.output, /DOMAIN,example.org,Pick/);
});
test("scope exclusion does not break strict", () => {
  const r = convert(input, "uri", { mode: "strict" });
  assert.equal(r.status, "complete");
  assert.ok(r.fields.some((v) => v.status === "excluded-by-scope"));
});
test("ECH remains local to sing-box", () => {
  const s = JSON.parse(convert("trojan://p@x:443", "sing-box").output);
  s.outbounds[0].tls.ech = { enabled: true, config: ["test"] };
  const text = JSON.stringify(s);
  assert.equal(convert(text, "mihomo").output, null);
  assert.deepEqual(
    JSON.parse(convert(text, "sing-box").output).outbounds[0].tls.ech,
    s.outbounds[0].tls.ech,
  );
});
test("strict unknown client", () =>
  assert.equal(
    convert(
      input,
      { format: "uri", scope: "nodes", client: { name: "NekoBox" } },
      { mode: "strict" },
    ).output,
    null,
  ));
test("hostile keys do not escape the bridge", () => {
  const r = convert("trojan://demo@x:443?__proto__=x", "uri");
  assert.equal(r.output, null);
});
