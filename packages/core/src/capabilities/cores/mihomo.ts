import type { CoreCapability } from "../contract.js";

const core = "mihomo";
const source = "https://github.com/MetaCubeX/mihomo/blob/v1.19.35/";
export const mihomoRules: CoreCapability[] = [
  {
    core,
    feature: "anytls",
    since: "1.19.10",
    fieldType: "seconds",
    aliases: ["idle-session-check-interval", "idle-session-timeout"],
    evidence: "source-confirmed",
    reference: source + "adapter/outbound/anytls.go",
  },
  {
    core,
    feature: "vless.encryption",
    since: "1.19.34",
    fieldType: "string",
    evidence: "source-confirmed",
    reference: source + "adapter/outbound/vless.go",
  },
  {
    core,
    feature: "vless.xhttp",
    since: "1.19.34",
    evidence: "source-confirmed",
    reference: source + "adapter/outbound/vless.go",
  },
  {
    core,
    feature: "wireguard.outbound",
    since: "1.19.10",
    evidence: "source-confirmed",
    reference: source + "adapter/outbound/wireguard.go",
  },
];
