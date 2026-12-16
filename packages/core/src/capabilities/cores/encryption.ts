import type { TargetSpec } from "../../model/target.js";
import { effectiveCore, knownVersion } from "./versions.js";
import { supportsFeature } from "../resolver.js";

export function encryptionKnown(target: TargetSpec, value: string) {
  const core = effectiveCore(target);
  if (
    !core ||
    !knownVersion(core.name, core.version) ||
    !supportsFeature(core, "vless.encryption")
  )
    return false;
  const correctFormat =
    target.format === core.name ||
    target.format === "uri" ||
    target.format === "base64";
  return (
    correctFormat &&
    /^mlkem768x25519plus\.(?:native|xorpub|random)\.(?:0rtt|1rtt)\.(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{1579})$/.test(
      value,
    )
  );
}
