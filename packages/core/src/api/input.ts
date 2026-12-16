import { parseBatch } from "../engine/decode.js";
import type { Options } from "../model/target.js";

export { parseBatch };
export const parse = (input: string, options?: Options) =>
  parseBatch([input], options);

export function detect(input: string, options?: Options) {
  const doc = parse(input, options),
    formats = doc.sources[0]?.formats ?? [];
  return {
    format:
      formats.length === 1 ? formats[0] : formats.length ? "mixed" : "unknown",
    formats,
    diagnostics: doc.diagnostics,
  };
}
