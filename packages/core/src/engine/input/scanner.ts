import { jsonBoundary } from "../../codecs/json.js";
import { obj } from "../../codecs/values.js";
import { readYaml } from "../../codecs/yaml.js";
import { adapterFor } from "../../formats/registry.js";
import type { FormatId } from "../../model/target.js";
import type { Obj } from "../../model/value.js";
import { type Budget, guard, limit } from "./budget.js";
import {
  identifyDocument,
  identifyText,
  lineFormats,
  yamlFormat,
} from "./detection.js";
import { looksWrapped, unwrap } from "./unwrap.js";

export interface Block {
  format: FormatId;
  raw: string | Obj;
}
const yamlish = /^(?:---(?:\n|$)|[\w.-]+:[ \t]*(?!\/\/)(?:[ \t\n]|$|[[{&]))/;
const scheme = /^[\w+.-]+:\/\//;

export function* scan(
  input: string,
  b: Budget,
  forced?: FormatId,
  depth = 0,
): Generator<Block> {
  let text = input.replace(/\r\n?/g, "\n").trim();
  const adapter =
    forced && forced !== "base64" ? adapterFor(forced) : undefined;
  if (!text) throw Error("FORMAT_UNKNOWN");
  if (/[\uD800-\uDFFF]/u.test(text)) throw Error("INVALID_FIELD");
  const detected = adapter?.detectText
    ? adapter
    : !forced
      ? identifyText(text)
      : undefined;
  if (detected) {
    limit(++b.blocks > b.limits.blocks);
    yield { format: detected.id, raw: text };
    return;
  }
  if (forced === "base64" || (!forced && /^[\w+/=\s-]+$/.test(text))) {
    for (const part of scan(unwrap(text, b, depth), b, undefined, depth + 1))
      yield part.format === "uri" ? { ...part, format: "base64" } : part;
    return;
  }
  let found = false,
    ignored = false;
  while (text) {
    const newline = text.indexOf("\n"),
      next = () => (newline < 0 ? "" : text.slice(newline + 1).trimStart());
    if (text.startsWith("#") || text.startsWith(";") || text.startsWith("//")) {
      text = next();
      continue;
    }
    if (text.startsWith("{") || text.startsWith("[")) {
      if (adapter && !adapter.detectDocument) throw Error("FORMAT_AMBIGUOUS");
      limit(++b.blocks > b.limits.blocks);
      const end = jsonBoundary(text, b.limits.depth),
        raw = obj(JSON.parse(text.slice(0, end)));
      guard(raw, b);
      yield { format: forced ?? identifyDocument(raw), raw };
      found = true;
      text = text.slice(end).trimStart();
      continue;
    }
    if (
      adapter?.syntax === "yaml" ||
      (!forced && !scheme.test(text) && yamlish.test(text))
    ) {
      const boundary = /\n(?=---\s*(?:\n|$)|\{|\w+:\/\/)/.exec(text);
      const part = boundary ? text.slice(0, boundary.index) : text;
      if ((part.match(/^proxies:/gm)?.length ?? 0) > 1)
        throw Error("FORMAT_AMBIGUOUS");
      limit(++b.blocks > b.limits.blocks);
      const raw = readYaml(part, b.limits.depth, b.limits.aliases);
      guard(raw, b);
      yield {
        format:
          adapter?.id ??
          (yamlFormat.detectDocument?.(raw)
            ? identifyDocument(raw)
            : yamlFormat.id),
        raw,
      };
      found = true;
      text = text.slice(part.length).trimStart();
      continue;
    }
    if (adapter && !adapter.scanLine) throw Error("FORMAT_AMBIGUOUS");
    const line = newline < 0 ? text : text.slice(0, newline);
    if (!forced && looksWrapped(line)) {
      try {
        yield* scan(line, b, "base64", depth);
        text = next();
        found = true;
        continue;
      } catch (error) {
        if (error instanceof Error && error.message === "DECODE_LIMIT_EXCEEDED")
          throw error;
      }
    }
    let matched = false;
    for (const format of adapter ? [adapter] : lineFormats) {
      for (const link of format.scanLine?.(line) ?? []) {
        limit(++b.blocks > b.limits.blocks);
        yield { format: format.id, raw: link };
        found = matched = true;
      }
    }
    if (!matched && scheme.test(line)) {
      limit(++b.blocks > b.limits.blocks);
      yield { format: "uri", raw: line };
      found = true;
    } else if (!matched) ignored = true;
    text = next();
  }
  if (ignored && found) throw Error("FORMAT_AMBIGUOUS");
  if (!found) throw Error("FORMAT_UNKNOWN");
}
