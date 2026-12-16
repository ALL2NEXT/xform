const versions = {
  "sing-box": ["1.10.0", "1.11.0", "1.12.0"],
  xray: ["25.6.8", "25.9.5"],
  mihomo: ["1.19.10"],
};
/** Explicit, local-only development skeleton. No automatic routing. */
export function local(format, version) {
  if (!Object.hasOwn(versions, format) || !versions[format].includes(version))
    throw RangeError("Unknown version");
  const config =
    format === "mihomo"
      ? { "mixed-port": 10808, "allow-lan": false, "log-level": "warning" }
      : format === "xray"
        ? {
            log: { loglevel: "warning" },
            inbounds: [
              {
                listen: "127.0.0.1",
                port: 10808,
                protocol: "socks",
                settings: { auth: "noauth" },
              },
            ],
          }
        : {
            log: { level: "warn" },
            inbounds: [
              { type: "mixed", listen: "127.0.0.1", listen_port: 10808 },
            ],
          };
  return {
    id: format + ".local",
    features: [],
    overwrite: "reject",
    references: "none",
    security: "loopback only",
    evidence: "scripts/verify.js",
    format,
    version,
    config,
    purpose: "Local development listener on port 10808 and warning logs",
  };
}
export function mihomoRules() {
  return {
    id: "mihomo.local-rules",
    features: [],
    overwrite: "reject",
    references: "REJECT",
    security: "plain DNS to 1.1.1.1",
    evidence: "scripts/verify.js",
    format: "mihomo",
    version: "1.19.10",
    purpose: "Reject example.invalid and use 1.1.1.1 for DNS",
    config: {
      dns: { enable: true, nameserver: ["1.1.1.1"] },
      rules: ["DOMAIN,example.invalid,REJECT"],
    },
  };
}
