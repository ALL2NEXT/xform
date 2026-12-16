import type { TargetSpec } from "../../model/target.js";

export const coreVersions = {
  "sing-box": {
    repository: "SagerNet/sing-box",
    latest: "1.14.9",
    historical: ["1.10.0", "1.11.0", "1.12.0", "1.13.0"],
  },
  mihomo: {
    repository: "MetaCubeX/mihomo",
    latest: "1.19.35",
    historical: ["1.19.10", "1.19.34"],
  },
  xray: {
    repository: "XTLS/Xray-core",
    latest: "26.11.9",
    historical: ["25.6.8", "25.9.5", "26.10.31"],
  },
} as const;
export type CoreId = keyof typeof coreVersions;
export const coreIds = Object.keys(coreVersions) as CoreId[];
export const isCore = (name: string): name is CoreId =>
  coreIds.some((id) => id === name);
export const coreCapabilities: Record<string, readonly string[]> =
  Object.fromEntries(
    coreIds.map((id) => [
      id,
      [...coreVersions[id].historical, coreVersions[id].latest],
    ]),
  );
export const defaultVersions = Object.fromEntries(
  coreIds.map((id) => [id, coreVersions[id].latest]),
) as Record<CoreId, string>;

export function compareVersion(a: string, b: string) {
  function parts(s: string) {
    if (
      typeof s !== "string" ||
      !/^v?(?:0|[1-9]\d{0,6})\.(?:0|[1-9]\d{0,6})\.(?:0|[1-9]\d{0,6})$/.test(s)
    )
      return;
    return s.replace(/^v/, "").split(".").map(Number);
  }
  const x = parts(a),
    y = parts(b);
  if (!x || !y) return undefined;
  return Math.sign(x[0] - y[0] || x[1] - y[1] || x[2] - y[2]);
}

export function knownVersion(core: string, version: string) {
  return (
    isCore(core) &&
    coreCapabilities[core].some((v) => compareVersion(version, v) === 0)
  );
}

// Select the same core for every invocation with an omitted version.
export function effectiveCore(target: TargetSpec): TargetSpec["core"] {
  return (
    target.core ??
    (isCore(target.format)
      ? { name: target.format, version: defaultVersions[target.format] }
      : undefined)
  );
}
