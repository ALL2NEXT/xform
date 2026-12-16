import type { Obj } from "./value.js";

type Keys<T> = T extends unknown ? keyof T : never;
type Variant<T, All = T> = T extends unknown
  ? T & Partial<Record<Exclude<Keys<All>, keyof T>, never>>
  : never;
type TLSCommon = { sni?: string; alpn?: string[]; fingerprint?: string };
export type NoSecurity = { kind: "none" };
export type TlsSecurity = TLSCommon & {
  kind: "tls";
  pin?: string;
  certificates?: string[];
  certificateSha256?: string[];
  verifyNames?: string[];
  insecure?: boolean;
  ech?: { enabled?: boolean; config?: string[] };
};
export type RealitySecurity = TLSCommon & {
  kind: "reality";
  publicKey: string;
  shortId?: string;
  spiderX?: string;
};
export type SecurityIR = Variant<NoSecurity | TlsSecurity | RealitySecurity>;
type Request = { path?: string; headers?: Record<string, string | string[]> };
export type TcpTransport = { kind: "tcp" };
export type WebSocketTransport = Request & {
  kind: "ws";
  earlyData?: number;
  earlyHeader?: string;
  host?: string;
};
export type GrpcTransport = {
  kind: "grpc";
  authority?: string;
  serviceName?: string;
  mode?: "gun" | "multi";
};
export type HttpTransport = Request & { kind: "http"; hosts?: string[] };
export type HttpUpgradeTransport = Request & {
  kind: "httpupgrade";
  host?: string;
};
export type XHttpTransport = Request & {
  kind: "xhttp";
  host?: string;
  mode?: string;
  extra?: Obj;
};
export type KcpTransport = { kind: "kcp"; seed?: string; mtu?: number };
export type QuicTransport = { kind: "quic"; key?: string; security?: string };
export type TransportIR = Variant<
  | TcpTransport
  | WebSocketTransport
  | GrpcTransport
  | HttpTransport
  | HttpUpgradeTransport
  | XHttpTransport
  | KcpTransport
  | QuicTransport
>;
