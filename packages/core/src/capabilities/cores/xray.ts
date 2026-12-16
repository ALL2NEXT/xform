import type { CoreCapability } from "../contract.js";

const core = "xray";
const source = "https://github.com/XTLS/Xray-core/blob/v26.11.9/";
export const xrayRules: CoreCapability[] = [
  {
    core,
    feature: "vless.encryption",
    since: "25.9.5",
    fieldType: "string",
    defaultValue: "none",
    evidence: "source-confirmed",
    reference: source + "infra/conf/vless.go",
  },
  {
    core,
    feature: "vless.flat",
    since: "26.10.31",
    evidence: "source-confirmed",
    reference: source + "infra/conf/vless.go",
  },
  {
    core,
    feature: "xhttp",
    since: "25.6.8",
    evidence: "source-confirmed",
    reference: source + "infra/conf/transport_internet.go",
  },
  {
    core,
    feature: "vless.publicTransportSecurity",
    since: "26.10.31",
    evidence: "source-confirmed",
    reference: source + "infra/conf/xray.go",
  },
  {
    core,
    feature: "tls.allowInsecure",
    since: "25.6.8",
    deprecated: "26.2.6",
    removed: "26.10.31",
    fieldType: "boolean",
    defaultValue: false,
    evidence: "source-confirmed",
    reference: source + "infra/conf/transport_security.go",
  },
  {
    core,
    feature: "tls.certificateSha256",
    since: "26.10.31",
    fieldType: "comma-separated SHA-256 hex digests",
    evidence: "source-confirmed",
    reference: source + "infra/conf/transport_security.go",
  },
  {
    core,
    feature: "tls.verifyNames",
    since: "26.10.31",
    fieldType: "comma-separated DNS names",
    evidence: "source-confirmed",
    reference: source + "infra/conf/transport_security.go",
  },
  {
    core,
    feature: "reality.password",
    since: "26.10.31",
    aliases: ["publicKey"],
    fieldType: "string",
    evidence: "source-confirmed",
    reference: source + "infra/conf/transport_security.go",
  },
  {
    core,
    feature: "wireguard.outbound",
    since: "26.10.31",
    evidence: "source-confirmed",
    reference: source + "infra/conf/wireguard.go",
  },
];
