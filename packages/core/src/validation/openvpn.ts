import { requireValue as must } from "../codecs/objects.js";
import type { OpenVpnClient } from "../model/openvpn.js";

export function validateOpenVpnClient(client: OpenVpnClient) {
  must(typeof client.server === "string" && /^[\w.:-]+$/.test(client.server));
  must(
    Number.isInteger(client.port) && client.port > 0 && client.port <= 65535,
  );
  must(client.network === "udp" || client.network === "tcp");
  must(client.tlsMin === "1.2" || client.tlsMin === "1.3");
  must(
    typeof client.ca === "string" &&
      /^(?:-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n?)+$/.test(
        client.ca,
      ),
  );
  must(
    Array.isArray(client.dataCiphers) &&
      client.dataCiphers.length > 0 &&
      client.dataCiphers.every((cipher) =>
        ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"].includes(cipher),
      ),
  );
}
