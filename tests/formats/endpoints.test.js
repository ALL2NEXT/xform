import assert from "node:assert/strict";
import { test } from "node:test";
import {
  convert,
  emitOutbounds,
  parse,
} from "../../packages/core/dist/index.js";
import { hysteria, ssr, wg } from "../fixtures/protocols.js";

for (const version of ["1.10.0", "1.11.0", "1.12.0"])
  test("peers " + version, () => {
    const target = {
      format: "sing-box",
      scope: "outbounds",
      core: { name: "sing-box", version },
    };
    const d = parse(wg),
      result = emitOutbounds(d, target);
    assert.equal(
      (version === "1.10.0" ? result.outbounds : result.endpoints)[0].peers
        .length,
      2,
    );
    assert.deepEqual(
      parse(convert(wg, target).output).nodes[0].peers,
      d.nodes[0].peers,
    );
  });
test("SSR roundtrip", () =>
  assert.equal(convert(convert(ssr, "mihomo").output, "uri").output, ssr));
test("Hysteria bandwidth", () =>
  assert.equal(
    parse(convert(hysteria, "sing-box").output).nodes[0].upMbps,
    10,
  ));
test("v2rayN AnyTLS missing port", () =>
  assert.equal(
    parse("anytls://demo@example.com/?sni=127.0.0.1&insecure=1").nodes[0].port,
    443,
  ));
