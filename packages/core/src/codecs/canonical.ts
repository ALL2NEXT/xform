import { obj } from "./values.js";
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object")
    return (
      "{" +
      Object.keys(value)
        .filter((k) => obj(value)[k] !== undefined)
        .sort()
        .map((k) => JSON.stringify(k) + ":" + canonical(obj(value)[k]))
        .join(",") +
      "}"
    );
  return JSON.stringify(value) ?? "undefined";
}
