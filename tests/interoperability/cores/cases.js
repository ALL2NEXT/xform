import { readFileSync } from "node:fs";
import { encodeBase64 } from "../../../packages/core/dist/index.js";
const echPublic = readFileSync(
  new URL("../../fixtures/ech-public.pem", import.meta.url),
  "utf8",
).trim();
const id = "11111111-2222-4333-8444-555555555555";

import { hysteria, openvpn, ssr, wg } from "../../fixtures/protocols.js";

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

export function samplesFor(name, version, latest) {
  const sing = name === "sing-box";
  const modernSing = sing && !["1.10.0", "1.11.0"].includes(version);
  const secureXray = name === "xray" && !["25.6.8", "25.9.5"].includes(version);
  const samples = {
    ...links,
    ...(secureXray
      ? { vless: links.vless.replace("example.org", "localhost") }
      : {}),
    ...(latest
      ? {
          wireguard: wg,
          ...(name !== "xray"
            ? {
                hysteria2Obfs:
                  "hy2://demo@example.org:443?obfs=salamander&obfs-password=demo#H",
              }
            : {}),
          reality:
            "vless://" +
            id +
            "@example.org:443?flow=xtls-rprx-vision&security=reality&sni=example.org&fp=chrome&pbk=" +
            encodeBase64("a".repeat(32), true) +
            "&sid=01#Reality",
          multi: [links.ss, links.trojan, links.http, links.ws].join("\n"),
          basicRoute: profile
            .replace(/\nproxy-groups:[^\n]+/, "")
            .replace("example.org,Pick", "example.org,A"),
        }
      : {}),
    ...(sing && latest
      ? {
          ech: JSON.stringify({
            outbounds: [
              {
                type: "vless",
                tag: "ECH",
                server: "example.org",
                server_port: 443,
                uuid: id,
                tls: {
                  enabled: true,
                  server_name: "example.org",
                  ech: { enabled: true, config: [echPublic] },
                },
              },
            ],
          }),
          dnsMigration: {
            input: JSON.stringify({
              outbounds: [
                {
                  type: "trojan",
                  tag: "T",
                  server: "example.org",
                  server_port: 443,
                  password: "demo",
                  tls: { enabled: true },
                },
              ],
              dns: {
                servers: [{ tag: "d", address: "192.0.2.53", detour: "T" }],
                final: "d",
              },
            }),
            source: { version: "1.12.0" },
          },
          openvpn: {
            input: openvpn,
            features: ["with_openvpn", "with_gvisor"],
          },
          naive: {
            input: JSON.stringify({
              outbounds: [
                {
                  type: "naive",
                  tag: "N",
                  server: "example.org",
                  server_port: 443,
                  username: "demo",
                  password: "demo",
                  quic: false,
                  tls: { enabled: true, server_name: "example.org" },
                },
              ],
            }),
            features: ["with_naive_outbound"],
          },
        }
      : {}),
    ...(name === "xray" && latest
      ? {
          tlsPin: {
            input: JSON.stringify({
              outbounds: [
                {
                  tag: "pinned",
                  protocol: "vless",
                  settings: {
                    address: "example.org",
                    port: 443,
                    id,
                    encryption: "none",
                  },
                  streamSettings: {
                    security: "tls",
                    network: "tcp",
                    tlsSettings: {
                      serverName: "example.org",
                      fingerprint: "chrome",
                      pinnedPeerCertSha256: "ab".repeat(32),
                      verifyPeerCertByName: "example.org",
                    },
                  },
                },
              ],
            }),
          },
        }
      : {}),
    ...(name === "mihomo" && latest
      ? {
          mihomoXhttp:
            "vless://" +
            id +
            "@example.org:443?security=tls&sni=example.org&type=xhttp&mode=auto&host=example.org&path=%2F",
        }
      : {}),
    ...(sing && modernSing
      ? {
          dns: {
            input: links.trojan,
            config: {
              dns: {
                servers: [
                  {
                    type: "udp",
                    tag: "dns1",
                    server: "192.0.2.53",
                    detour: "T",
                  },
                ],
                final: "dns1",
              },
            },
          },
        }
      : {}),
    ...(name === "xray"
      ? {
          grpc:
            "vless://" +
            id +
            "@example.org:443?type=grpc&mode=multi&authority=example.org&serviceName=demo" +
            (secureXray ? "&security=tls&sni=example.org" : ""),
        }
      : {}),
    ...((name === "xray" && version !== "25.6.8") ||
    (name === "mihomo" && latest)
      ? {
          encryption:
            "vless://" +
            id +
            "@example.org:443?encryption=mlkem768x25519plus.native.1rtt." +
            encodeBase64("a".repeat(32), true),
        }
      : {}),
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
            "@example.org:443?type=xhttp&mode=auto&path=%2F&extra=%7B%7D" +
            (secureXray ? "&security=tls&sni=example.org" : ""),
        }
      : { profile }),
    ...(name === "mihomo" || modernSing ? { timers, hop } : {}),
    ...(name === "sing-box"
      ? { wg, hysteria }
      : name === "mihomo"
        ? { ssr, hysteria }
        : {}),
    ...(name === "mihomo"
      ? {
          rules: links.vless,
          logical: profile.replace(
            "DOMAIN,example.org,Pick",
            "AND,((DOMAIN,example.org),(NETWORK,TCP)),Pick",
          ),
        }
      : {}),
  };
  if (name === "xray") {
    delete samples.anytls;
    delete samples.hy2;
    delete samples.tuic;
  }
  if (sing && !modernSing) delete samples.anytls;
  return Object.entries(samples);
}
