import { encodeBase64 } from "../codecs/base64.js";
import { inspect } from "../codecs/objects.js";
import {
  compareVersion,
  effectiveCore,
} from "../capabilities/cores/versions.js";
import { errorCode, issue } from "../diagnostics/diagnostic.js";
import { defaults } from "../model/target.js";
import type { Obj } from "../model/value.js";
import type { encodeNodes } from "./encoding.js";
import type { Plan } from "./planning.js";

export function assemble(
  plan: Plan,
  encoded: ReturnType<typeof encodeNodes>,
): string | null {
  const { target, options, profile, full, diagnostics, loss } = plan;
  const output = plan.adapter.output;
  if (!output) return null;
  let policy: Obj = {};
  if (profile && output.writeProfile) {
    try {
      policy = output.writeProfile(profile, {
        target,
        sourceVersion: options.source?.version,
        names: plan.names,
        available: encoded.ready,
        loss,
      });
    } catch (error) {
      loss(errorCode(error), "profiles", false, "profile");
      return null;
    }
  }
  if (options.hydrate) hydrate(plan, policy);
  if (!encoded.rows.size) return null;
  if (output.maxNodes !== undefined && encoded.rows.size > output.maxNodes) {
    loss("FIELD_UNREPRESENTABLE", "interfaces");
    return null;
  }
  if (
    (options.hydrate && (!full || !output.validate)) ||
    diagnostics.some(
      (e) =>
        e.severity !== "info" &&
        (options.mode === "strict" || (full && e.severity === "error")),
    )
  )
    return null;
  try {
    const max = options.limits?.output ?? defaults.output;
    const value = output.assemble([...encoded.rows.values()], policy);
    if (typeof value !== "string") {
      inspect(value, max, 270);
      output.validate?.(value, target);
    }
    let text = typeof value === "string" ? value : output.serialize?.(value);
    if (text === undefined) throw Error("INVALID_FIELD");
    if (target.format === "base64") text = encodeBase64(text);
    if (text.length > max) throw Error("DECODE_LIMIT_EXCEEDED");
    return text;
  } catch (error) {
    const code = errorCode(error);
    loss(
      code,
      code === "DECODE_LIMIT_EXCEEDED" ? "output" : "final",
      false,
      "final",
    );
    return null;
  }
}

function hydrate(plan: Plan, config: Obj) {
  const { target, full, options, loss, diagnostics } = plan;
  const output = plan.adapter.output,
    h = options.hydrate;
  if (!h || !output) return;
  const core = effectiveCore(target);
  const keys = Object.keys(h.config);
  if (
    !full ||
    !output.validate ||
    h.format !== target.format ||
    (h.version !== undefined &&
      (core?.name !== target.format ||
        compareVersion(h.version, core.version) !== 0)) ||
    keys.some(
      (key) =>
        output.reservedKeys?.includes(key) ||
        Object.prototype.hasOwnProperty.call(config, key),
    )
  ) {
    loss("FIELD_CONFLICT", "hydrate", false, "hydrate");
    return;
  }
  Object.assign(config, h.config);
  for (const key of keys)
    diagnostics.push({
      ...issue(
        "PRESET_ADDED",
        undefined,
        key,
        "generated-by-preset",
        "hydrate",
      ),
      severity: "info",
      target,
    });
}
