import { encodeBase64 } from "../packages/core/dist/index.js";
export const wg =
  "[Interface]\nAddress = 10.0.0.2/32\nPrivateKey = " +
  encodeBase64("a".repeat(32)) +
  ["b", "c"]
    .map(
      (c, i) =>
        "\n[Peer]\nPublicKey = " +
        encodeBase64(c.repeat(32)) +
        "\nEndpoint = 192.0.2." +
        (i + 1) +
        ":1234\nAllowedIPs = 10.1." +
        i +
        ".0/24",
    )
    .join("");
export const ssr =
  "ssr://" +
  encodeBase64(
    "example.org:443:origin:aes-128-cfb:plain:" +
      encodeBase64("demo", true) +
      "/?remarks=U1NS",
    true,
  );
export const hysteria =
  "proxies: [{name: H, type: hysteria, server: example.org, port: 443, up: 10, down: 50, auth-str: demo}]";
