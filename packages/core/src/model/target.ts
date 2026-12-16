import type { Obj } from "./value.js";
export type FormatId =
  | "uri"
  | "base64"
  | "mihomo"
  | "sing-box"
  | "xray"
  | "wireguard"
  | "openvpn"
  | "surge"
  | "loon"
  | "quantumult-x";
export interface TargetSpec {
  format: FormatId;
  scope: "nodes" | "outbounds" | "profile";
  core?: { name: string; version: string; features?: string[] };
  client?: { name: string; version?: string };
}
export type Target = TargetSpec | FormatId;
export interface Options {
  source?: { version?: string; dialect?: string };
  format?: FormatId;
  mode?: "strict" | "best-effort";
  deduplicate?: boolean;
  limits?: Partial<typeof defaults>;
  profile?: "first" | "last" | "strict" | "hydrate";
  hydrate?: { format: FormatId; config: Obj; version?: string };
}
export const defaults = {
  input: 2_000_000,
  output: 8_000_000,
  decoded: 4_000_000,
  depth: 48,
  unwrap: 3,
  nodes: 5000,
  blocks: 10000,
  aliases: 100,
};
