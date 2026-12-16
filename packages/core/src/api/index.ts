import {
  getCapabilities,
  getSupportedFormats,
  getSupportedProtocols,
} from "./capabilities.js";
import { defaults } from "../model/target.js";
import { issue } from "../diagnostics/diagnostic.js";
import { list, str } from "../codecs/values.js";
import { embedded } from "../codecs/json.js";
import { detect, parse } from "./input.js";
import { convert, convertBatch } from "./conversion.js";
import { roundtrip } from "./roundtrip.js";

export { check, targetSpec } from "./check.js";
export { decodeBase64, encodeBase64 } from "../codecs/base64.js";
export * from "../model/value.js";
export * from "../model/target.js";
export * from "../model/provenance.js";
export * from "../model/protocols.js";
export * from "../model/endpoints.js";
export * from "../model/node.js";
export * from "../model/profile.js";
export * from "../model/document.js";
export * from "../diagnostics/diagnostic.js";
export * from "../diagnostics/result.js";
export * from "../model/layers.js";
export * from "../codecs/values.js";
export * from "./input.js";
export * from "./conversion.js";
export { adapters, type FormatAdapter } from "../formats/registry.js";
export { validate } from "../validation/document.js";

export function invoke(json: string): string {
  try {
    if (json.length > defaults.input * 3) throw Error();
    const {
      method = "convert",
      input,
      target,
      options,
    } = embedded(json) as {
      method?: string;
      input: unknown;
      target: import("../model/target.js").Target;
      options?: import("../model/target.js").Options;
    };
    const safe = { ...options, limits: undefined };
    if (method === "getCapabilities")
      return JSON.stringify(getCapabilities(target));
    if (method === "getSupportedFormats")
      return JSON.stringify(getSupportedFormats());
    if (method === "getSupportedProtocols")
      return JSON.stringify(
        getSupportedProtocols(
          typeof target === "string" ? target : target?.format,
        ),
      );
    if (method === "roundtrip")
      return JSON.stringify(roundtrip(str(input), target, safe));
    if (method === "detect") return JSON.stringify(detect(str(input), safe));
    if (method === "parse") return JSON.stringify(parse(str(input), safe));
    if (method === "convertBatch")
      return JSON.stringify(convertBatch(list(input).map(str), target, safe));
    if (method === "convert")
      return JSON.stringify(convert(str(input), target, safe));
  } catch {}
  return JSON.stringify({
    status: "failed",
    output: null,
    diagnostics: [issue("INVALID_FIELD")],
  });
}
export { roundtrip } from "./roundtrip.js";
export {
  type CompareOptions,
  compareSemantics,
  type Difference,
} from "../validation/semantics.js";

export * from "./capabilities.js";
export type { OpenVpnClient } from "../model/openvpn.js";
