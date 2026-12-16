import type { OpenVpnClient } from "./openvpn.js";
import type { Base } from "./provenance.js";
export interface Peer {
  publicKey: string;
  preSharedKey?: string;
  address?: string;
  port?: number;
  allowed: string[];
  keepalive?: number;
}
export interface WireGuard {
  protocol: "wireguard";
  kind: "endpoint";
  addresses: string[];
  privateKey: string;
  peers: Peer[];
  mtu?: number;
  listenPort?: number;
}
export type EndpointNodeIR = Base &
  (
    | WireGuard
    | {
        kind: "endpoint";
        protocol: "openvpn";
        remotes: string[];
        client?: OpenVpnClient;
        directives?: { key: string; value: string; category: string }[];
      }
  );
