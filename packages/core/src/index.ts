import {
  getCapabilities,
  getSupportedFormats,
  getSupportedProtocols,
} from "./capabilities/rules.js";
import { defaults, issue, list, str } from "./ir.js";
import { embedded } from "./json.js";
import { detect, parse } from "./parse.js";
import { convert, convertBatch } from "./pipeline.js";
import { roundtrip } from "./roundtrip.js";

export * from "./capabilities.js";
export { decodeBase64, encodeBase64 } from "./codecs.js";
export * from "./ir.js";
export * from "./parse.js";
export * from "./pipeline.js";
export * from "./registry.js";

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
      target: import("./ir.js").Target;
      options?: import("./ir.js").Options;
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
} from "./semantic.js";
