import { effectiveCore } from "../../capabilities/cores/versions.js";
import { supportsFeature } from "../../capabilities/resolver.js";
import { type ProxyCheck, unsupportedFields } from "../shared/check.js";
import { builtins } from "./validate.js";

export const checkProxy: ProxyCheck = (n, target, fail) => {
  const p = n.protocol,
    t = n.transport;
  unsupportedFields(n, fail, [
    "udp",
    "security.pin",
    "transport.earlyData",
    ...(t.kind === "xhttp" ? ["transport.host"] : []),
  ]);
  if ([...builtins, "GLOBAL"].includes(n.name)) fail("name", "FIELD_CONFLICT");
  if (t.headers && Object.values(t.headers).some(Array.isArray))
    fail("transport.headers");
  if (
    p === "ss" &&
    n.plugin !== undefined &&
    (n.plugin !== "obfs-local" ||
      !/^obfs=(http|tls)(;obfs-host=[^;\\]+)?$/.test(n.pluginOptions ?? ""))
  )
    fail("plugin");
  if (p === "socks" && n.version !== undefined && n.version !== "5")
    fail("version");
  if (t.kind === "xhttp") {
    if (p !== "vless" || !supportsFeature(effectiveCore(target), "vless.xhttp"))
      fail("transport.kind", "VERSION_UNSUPPORTED");
    if (t.extra !== undefined) fail("transport.extra");
  }
};
