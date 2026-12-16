import { decodeBase64 } from "../../codecs/base64.js";
import { type Budget, limit } from "./budget.js";

export function unwrap(text: string, budget: Budget, depth: number) {
  limit(depth >= budget.limits.unwrap);
  let value: string;
  try {
    value = decodeBase64(text);
  } catch {
    throw Error("FORMAT_UNKNOWN");
  }
  budget.decoded += value.length;
  limit(budget.decoded > budget.limits.decoded);
  return value;
}

export function looksWrapped(text: string) {
  if (!/^[\w+/-]{16,}={0,2}$/.test(text)) return false;
  try {
    return /^(?:[\w+.-]+:\/\/|\{|proxies:)/.test(decodeBase64(text));
  } catch {
    return false;
  }
}
