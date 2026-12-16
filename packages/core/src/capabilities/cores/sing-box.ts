import type { CoreCapability } from "../contract.js";

const core = "sing-box";
const migration =
  "https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/migration.md";
const source = "https://github.com/SagerNet/sing-box/blob/v1.14.9/";
export const singBoxRules: CoreCapability[] = [
  {
    core,
    feature: "wireguard.outbound",
    since: "1.10.0",
    deprecated: "1.11.0",
    removed: "1.13.0",
    evidence: "documentation-confirmed",
    reference: migration + "#migrate-wireguard-outbound-to-endpoint",
  },
  {
    core,
    feature: "wireguard.endpoint",
    since: "1.11.0",
    evidence: "source-confirmed",
    reference: source + "option/wireguard.go",
  },
  {
    core,
    feature: "anytls",
    since: "1.12.0",
    fieldType: "duration",
    aliases: ["idle_session_timeout", "idle_session_check_interval"],
    evidence: "source-confirmed",
    reference: source + "option/anytls.go",
  },
  {
    core,
    feature: "hysteria2.server_ports",
    since: "1.12.0",
    fieldType: "string[]",
    evidence: "source-confirmed",
    reference: source + "option/hysteria2.go",
  },
  {
    core,
    feature: "dns.legacy",
    since: "1.10.0",
    deprecated: "1.12.0",
    removed: "1.14.0",
    evidence: "source-confirmed",
    reference: source + "option/dns.go",
  },
  {
    core,
    feature: "dns.typed",
    since: "1.12.0",
    evidence: "source-confirmed",
    reference: source + "option/dns.go",
  },
  {
    core,
    feature: "route.action",
    since: "1.11.0",
    fieldType: "string",
    defaultValue: "route",
    evidence: "documentation-confirmed",
    reference: migration + "#migrate-legacy-special-outbounds-to-rule-actions",
  },
  {
    core,
    feature: "openvpn.endpoint",
    since: "1.14.0",
    requires: "with_openvpn",
    evidence: "source-confirmed",
    reference: source + "include/openvpn.go",
  },
  {
    core,
    feature: "openvpn.userspace",
    since: "1.14.0",
    requires: "with_gvisor",
    evidence: "source-confirmed",
    reference: source + "include/openvpn_stub.go",
  },
  {
    core,
    feature: "naive.outbound",
    since: "1.13.0",
    requires: "with_naive_outbound",
    evidence: "documentation-confirmed",
    reference: "https://github.com/SagerNet/sing-box/releases/tag/v1.13.0",
  },
];
