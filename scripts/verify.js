import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { convert, encodeBase64 } from "../packages/core/dist/index.js";
import { local, mihomoRules } from "../packages/presets/index.js";

const id = "11111111-2222-4333-8444-555555555555";

import { hysteria, ssr, wg } from "../tests/fixtures.js";

const profile =
  "proxies: [{name: A, type: trojan, server: example.org, port: 443, password: demo}]\nproxy-groups: [{name: Pick, type: select, proxies: [A]}]\nrules: ['DOMAIN,example.org,Pick','MATCH,A']";
const timers =
  "proxies: [{name: A, type: anytls, server: example.org, port: 443, password: demo, idle-session-check-interval: 30, idle-session-timeout: 30}]";
const hop =
  "proxies: [{name: H, type: hysteria2, server: example.org, port: 443, password: demo, ports: '443-450', hop-interval: 30}]";
const links = {
  vless: "vless://" + id + "@example.org:443?encryption=none#A",
  ws:
    "vless://" +
    id +
    "@example.org:443?type=ws&security=tls&sni=example.org&path=%2Fx&host=example.org#Web",
  ss: "ss://" + encodeBase64("aes-128-gcm:demo", true) + "@example.org:443#S",
  trojan: "trojan://demo@example.org:443?sni=example.org#T",
  vmess:
    "vmess://" +
    encodeBase64(
      JSON.stringify({
        v: "2",
        add: "example.org",
        port: "443",
        id,
        scy: "auto",
        net: "tcp",
        ps: "V",
      }),
    ),
  anytls: "anytls://demo@example.org:443?sni=example.org#A",
  hy2: "hy2://demo@example.org:443?sni=example.org#H",
  tuic: "tuic://" + id + ":demo@example.org:443?sni=example.org&alpn=h3#U",
  http: "http://u:p@example.org:8080#P",
  socks: "socks5://u:p@example.org:1080#K",
};
mkdirSync(".check/work", { recursive: true });
for (const [name, version, bin] of [
  ["xray", "25.6.8", "x/xray.exe"],
  ["mihomo", "1.19.10", "m/mihomo-windows-amd64-compatible.exe"],
  ...["1.10.0", "1.11.0", "1.12.0"].map((v) => [
    "sing-box",
    v,
    v + "/sing-box-" + v + "-windows-amd64/sing-box.exe",
  ]),
]) {
  const file = resolve(
    ".check/work/" + name + (name === "mihomo" ? ".yaml" : ".json"),
  );
  const args =
    name === "xray"
      ? ["run", "-test", "-config", file]
      : name === "mihomo"
        ? ["-t", "-d", resolve(".check/work"), "-f", file]
        : ["check", "-c", file];
  const target = { format: name, scope: "profile", core: { name, version } };
  const passed = [];
  for (const [key, input] of Object.entries({
    ...links,
    ...(name !== "xray"
      ? {
          plugin: links.ss.replace(
            "#S",
            "/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.org#S",
          ),
        }
      : {}),
    ...(name === "xray"
      ? {
          xhttp:
            "vless://" +
            id +
            "@example.org:443?type=xhttp&mode=auto&path=%2F&extra=%7B%7D",
        }
      : { profile }),
    ...(name === "mihomo" || version === "1.12.0" ? { timers, hop } : {}),
    ...(name === "sing-box"
      ? { wg, hysteria }
      : name === "mihomo"
        ? { ssr, hysteria }
        : {}),
    ...(name === "mihomo" ? { rules: links.vless } : {}),
  })) {
    if (
      (name === "xray" && ["anytls", "hy2", "tuic"].includes(key)) ||
      (name === "sing-box" && key === "anytls" && version !== "1.12.0")
    )
      continue;
    const hydrate = key === "rules" ? mihomoRules() : local(name, version);
    const r = convert(input, target, { hydrate });
    if (!r.output) throw Error(JSON.stringify(r.diagnostics));
    writeFileSync(file, r.output);
    const result = spawnSync(resolve(".check", bin), args, {
      encoding: "utf8",
      timeout: 10000,
      windowsHide: true,
    });
    if (result.status !== 0) {
      console.error(
        name,
        version,
        key,
        result.error ?? result.stdout + result.stderr,
      );
      process.exitCode = 1;
    } else passed.push(key);
  }
  console.log(name, version, passed.join(" "));
}
