import type { ClientCapability } from "../contract.js";
const common = [
  "encryption",
  "flow",
  "sni",
  "pbk",
  "sid",
  "mode",
  "extra",
  "authority",
  "serviceName",
  "path",
  "host",
  "alpn",
  "fp",
];
export const clientCapabilities: Record<string, ClientCapability> = {
  v2rayNG: {
    version: "2.3.15",
    reference: "2dust/v2rayNG@57907cf354d9769200ed4717b4430d605abe0952",
    evidence: "source-confirmed",
    protocols: ["vless"],
    keys: [...common, "allowInsecure", "insecure", "allow_insecure"],
  },
  v2rayN: {
    version: "7.25.6",
    reference: "2dust/v2rayN@1883178b5f1e222b6c6db2782e7a3d989b7cc18f",
    evidence: "source-confirmed",
    protocols: ["vless", "anytls"],
    keys: [...common, "insecure"],
  },
  NekoBox: {
    version: "1.4.2",
    reference:
      "MatsuriDayo/NekoBoxForAndroid@5768494d8ae3c74a057bb6d46c0f8dc071b0d821",
    evidence: "source-confirmed",
    protocols: ["anytls"],
    keys: ["sni", "insecure"],
  },
};
