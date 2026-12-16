import type { ProfileIR } from "../model/profile.js";
import type { Options } from "../model/target.js";

export function hasPolicy(p: ProfileIR) {
  return !!(
    p.groups.length ||
    p.rules.length ||
    p.defaultRoute !== undefined ||
    p.ruleSets.length ||
    p.dns !== undefined ||
    p.inbounds !== undefined ||
    Object.keys(p.extensions).length
  );
}

export function selectProfile(
  profiles: ProfileIR[],
  full: boolean,
  supported: boolean,
  options: Options,
  loss: (code: string, path: string, excluded?: boolean) => void,
) {
  const policies = profiles.filter(hasPolicy);
  if (!policies.length) return;
  if (!full || options.profile === "hydrate") {
    loss("PROFILE_LOSS", "profiles", true);
    return;
  }
  if (
    !supported ||
    (policies.length > 1 && (!options.profile || options.profile === "strict"))
  ) {
    loss("PROFILE_LOSS", "profiles");
    return;
  }
  if (policies.length > 1) loss("PROFILE_LOSS", "profiles", true);
  return policies[options.profile === "last" ? policies.length - 1 : 0];
}
