import { effectiveCore } from "../../capabilities/cores/versions.js";
import { resolveFeature } from "../../capabilities/resolver.js";
import {
  type ProxyCheck,
  securityLoss,
  unsupportedFields,
} from "../shared/check.js";

export const checkProxy: ProxyCheck = (n, target, fail) => {
  unsupportedFields(n, fail, [
    "security.ech",
    "security.certificates",
    "transport.earlyData",
  ]);
  if (n.protocol === "naive") {
    const state = resolveFeature(effectiveCore(target), "naive.outbound");
    if (state === "unsupported") fail("protocol", "VERSION_UNSUPPORTED");
    else if (state !== "documentation-confirmed")
      fail("core.features", "CORE_BUILD_FEATURE_REQUIRED");
  }
  if (n.protocol === "socks" && n.security.kind !== "none")
    securityLoss(fail, "tls");
  if (
    n.protocol === "ss" &&
    n.plugin !== undefined &&
    !["obfs-local", "v2ray-plugin"].includes(n.plugin)
  )
    fail("plugin");
};
