import { type ProxyCheck, unsupportedFields } from "../shared/check.js";
import { checkSecurity } from "./security.js";

export const checkProxy: ProxyCheck = (n, target, fail) => {
  unsupportedFields(n, fail, [
    "security.spiderX",
    "security.certificateSha256",
    "security.verifyNames",
    "transport.host",
    "transport.grpc",
  ]);
  checkSecurity(n, target, fail);
  const t = n.transport;
  if (
    t.headers &&
    (t.kind === "xhttp" || Object.values(t.headers).some(Array.isArray))
  )
    fail("transport.headers");
  if (n.protocol === "ss" && n.plugin !== undefined) fail("plugin");
  if (n.protocol === "socks" && n.version !== undefined && n.version !== "5")
    fail("version");
};
