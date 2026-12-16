import assert from "node:assert/strict";
import { test } from "node:test";
import {
  compareSemantics,
  convert,
  encode,
  getCapabilities,
  invoke,
  parse,
  roundtrip,
  validate,
} from "../../packages/core/dist/index.js";

const link = "trojan://example@example.org:443#A";
const config = convert(link, "mihomo").output;
test("logical nesting keeps the expression and referenced tag", () => {
  const s =
    config + "rules: ['AND,((DOMAIN,example.org),(NOT,((NETWORK,UDP)))),A']";
  const d = parse(s);
  assert.equal(d.profiles[0].rules[0].predicate.terms[1].op, "not");
  d.nodes[0].name = "B";
  assert.match(
    encode(d, { format: "mihomo", scope: "profile" }).output,
    /UDP\)\)\)\),B/,
  );
  assert.equal(
    encode(d, { format: "sing-box", scope: "profile" }).output,
    null,
  );
});
test("same-version DNS and inbound allowlist", () => {
  const t = {
    format: "sing-box",
    scope: "profile",
    core: { name: "sing-box", version: "1.12.0" },
  };
  const raw = JSON.parse(convert(link, "sing-box").output);
  raw.dns = { servers: [{ type: "udp", server: "192.0.2.1", detour: "A" }] };
  raw.inbounds = [{ type: "mixed", listen: "127.0.0.1", listen_port: 10008 }];
  const opts = { source: { version: "1.12.0" } };
  assert.ok(convert(JSON.stringify(raw), t, opts).output);
  assert.equal(convert(JSON.stringify(raw), t).output, null);
  raw.dns.servers[0].detour = "missing";
  assert.equal(convert(JSON.stringify(raw), t, opts).output, null);
});
test("unknown fields remain scoped and cannot become verified", () => {
  const d = parse(link.replace("#", "?vendor=demo#"), {
    source: { version: "1.0.0", dialect: "test" },
  });
  assert.equal(d.nodes[0].extensionOrigins[0].dialect, "test");
  assert.equal(compareSemantics(d, d).status, "indeterminate");
  assert.equal(encode(d, "sing-box").output, null);
});
test("scope ignores malformed unrelated selector", () => {
  const raw = JSON.parse(convert(link, "sing-box").output);
  raw.outbounds.push({ type: "selector", tag: "bad", outbounds: 3 });
  assert.equal(
    convert(JSON.stringify(raw), "uri", { mode: "strict" }).status,
    "complete",
  );
});
test("version and invalid IR property fuzz", () => {
  const d = parse(link);
  for (let i = 0; i < 300; i++) {
    const value = [
      null,
      [],
      {},
      false,
      -1,
      NaN,
      "non-version",
      Number.MAX_SAFE_INTEGER + 1,
    ][i % 8];
    const copy = structuredClone(d);
    copy.nodes[0].security.insecure = value;
    assert.doesNotThrow(() => {
      validate(copy);
      encode(copy, "mihomo");
      compareSemantics(copy, d);
      getCapabilities({
        format: "uri",
        scope: "nodes",
        core: { name: "xray", version: value },
      });
    });
    const hydrate = {
      format: "sing-box",
      config: { route: { rules: [{ outbound: value }] } },
    };
    assert.equal(
      encode(d, { format: "sing-box", scope: "profile" }, { hydrate }).output,
      null,
    );
    const input = config + "rules: ['AND," + "(".repeat(i % 80) + "a,A']";
    assert.doesNotThrow(() => roundtrip(input, "uri"));
  }
});
test("bridge rejects duplicate method", () =>
  assert.equal(
    JSON.parse(invoke('{"method":"parse","method":"convert"}')).diagnostics[0]
      .code,
    "INVALID_FIELD",
  ));

test("explicit dialect selects verified insecure spelling", () => {
  const r = convert(
    "vless://11111111-2222-4333-8444-555555555555@x:443?security=tls&allowInsecure=0",
    {
      format: "uri",
      scope: "nodes",
      client: { name: "v2rayNG", version: "2.3.15" },
    },
    { mode: "strict" },
  );
  assert.match(r.output, /insecure=0/);
});
test("no false preservation when the source is excluded or absent", () => {
  const r = convert(
    "anytls://demo@example.org:443?idle-session-check-interval=2m",
    "sing-box",
  );
  const t = r.fields.find((f) => f.fieldPath === "checkSeconds");
  assert.equal(t.status, "normalized");
  assert.equal(t.outputPath, "idle_session_check_interval");
  const a = convert(r.output, "sing-box");
  assert.ok(
    a.fields.some(
      (f) => f.fieldPath === "checkSeconds" && f.status === "preserved",
    ),
  );
});
