import { defaults, issue, list, str } from "./ir.js";
import { detect, parse } from "./parse.js";
import { convert, convertBatch } from "./pipeline.js";

export * from "./capabilities.js";
export { decodeBase64, encodeBase64 } from "./codecs.js";
export * from "./ir.js";
export * from "./parse.js";
export * from "./pipeline.js";
export * from "./registry.js";

export function invoke(json: string): string {
  try {
    if (json.length > defaults.input * 3) throw Error();
    const { method = "convert", input, target, options } = JSON.parse(json);
    const safe = { ...options, limits: undefined };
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
