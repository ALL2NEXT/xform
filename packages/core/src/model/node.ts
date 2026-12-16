import type { Base } from "./provenance.js";
import type { Protocol } from "./protocols.js";
import type { SecurityIR, TransportIR } from "./layers.js";
import type { EndpointNodeIR } from "./endpoints.js";
export type Security = SecurityIR;
export type Transport = TransportIR;
export type ProxyNodeIR = Base &
  Protocol & {
    kind: "proxy";
    server: string;
    port: number;
    security: Security;
    transport: Transport;
    udp?: boolean;
    fastOpen?: boolean;
  };
export type NodeIR =
  | ProxyNodeIR
  | EndpointNodeIR
  | (Base & { kind: "opaque"; protocol: "opaque" });
