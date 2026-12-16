import type { Protocol } from "../../../model/protocols.js";
import type { Reader } from "../../shared/reader.js";
import { anyTime } from "../dialects.js";

export function anyTlsAuthority(address: string) {
  return /^([^@]+@)?(\[[^\]]+\]|[^:/@]+):?\/?$/.test(address)
    ? address.replace(/:?\/?$/, ":443")
    : address;
}

export function readAnyTLS(auth: string, r: Reader): Protocol {
  return {
    protocol: "anytls",
    password: decodeURIComponent(auth),
    checkSeconds: anyTime(r, "idle_session_check_interval"),
    timeoutSeconds: anyTime(r, "idle_session_timeout"),
    minIdle: anyTime(r, "min_idle_session", true),
  };
}
