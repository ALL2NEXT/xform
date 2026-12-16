import { dump, load } from "js-yaml";
import type { Obj } from "../model/value.js";
import { clean, obj } from "./values.js";

export const yaml = (data: Obj) =>
  dump(clean(data), { noRefs: true, lineWidth: -1, forceQuotes: true });

export function readYaml(
  input: string,
  maxDepth: number,
  maxTotalMergeKeys: number,
) {
  const options = { maxDepth, maxTotalMergeKeys };
  return obj(load(input, options as Parameters<typeof load>[1]));
}
