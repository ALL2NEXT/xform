import { samplesFor } from "../tests/interoperability/cores/cases.js";
import { probeRelease } from "./releases.js";
import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { convert, coreVersions } from "../packages/core/dist/index.js";
import { local, mihomoRules } from "../packages/presets/index.js";
import { binaries } from "./binaries.js";

mkdirSync(".check/work", { recursive: true });
const report = [];
const args = process.argv.slice(2);
const probe =
  args[0] === "--probe" && args.length === 2
    ? await probeRelease(args[1])
    : undefined;
if (!probe && args.includes("--probe"))
  throw Error("Expected --probe core/version");
const select = probe ? [args[1]] : args;
for (const binary of binaries({ select, probe })) {
  const { name, version, bin, ...artifact } = binary;
  const latest = !!probe || version === coreVersions[name].latest;
  const cases = [];
  report.push({ name, version, ...artifact, cases });
  const file = resolve(
    ".check/work/" +
      name +
      "-" +
      version +
      (name === "mihomo" ? ".yaml" : ".json"),
  );
  const args =
    name === "xray"
      ? ["run", "-test", "-config", file]
      : name === "mihomo"
        ? ["-t", "-d", resolve(".check/work"), "-f", file]
        : ["check", "-c", file];
  const target = { format: name, scope: "profile", core: { name, version } };
  const passed = [];
  const versionInfo = spawnSync(bin, [name === "mihomo" ? "-v" : "version"], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 10000,
  });
  if (
    versionInfo.status !== 0 ||
    !versionInfo.stdout
      .split(/\s+/)
      .some((part) => part === version || part === "v" + version)
  )
    throw Error("Version mismatch " + name + version);
  report.at(-1).versionOutput = versionInfo.stdout.trim();
  const buildTags =
    /^Tags: (.+)$/m.exec(versionInfo.stdout)?.[1].trim().split(",") ?? [];
  report.at(-1).command = [
    name,
    ...args.map((v) => (v === file ? "<sample>" : v)),
  ];
  for (const [key, sample] of samplesFor(name, version, latest)) {
    const { input, config, source, features } =
      typeof sample === "string" ? { input: sample } : sample;
    const hydrate =
      key === "rules" ? mihomoRules(version) : local(name, version);
    if (config) Object.assign(hydrate.config, config);
    if (features?.some((feature) => !buildTags.includes(feature))) {
      cases.push({
        sample: key,
        outcome: "not-applicable",
        missingFeatures: features.filter(
          (feature) => !buildTags.includes(feature),
        ),
      });
      continue;
    }
    const spec = features
      ? { ...target, core: { ...target.core, features } }
      : target;
    const r = convert(input, spec, { hydrate, source });
    if (!r.output) {
      cases.push({
        sample: key,
        outcome: "conversion-failed",
        diagnostics: r.diagnostics.map(({ code, fieldPath }) => [
          code,
          fieldPath,
        ]),
      });
      console.error(name, version, key, JSON.stringify(cases.at(-1)));
      process.exitCode = 1;
      continue;
    }
    const sampleFile = file.replace(/(\.[^.]+)$/, "-" + key + "$1");
    writeFileSync(sampleFile, r.output);
    const result = spawnSync(
      bin,
      args.map((v) => (v === file ? sampleFile : v)),
      {
        encoding: "utf8",
        timeout: 10000,
        windowsHide: true,
      },
    );
    cases.push({
      sample: key,
      file: sampleFile,
      outcome: result.status === 0 ? "passed" : "core-rejected",
      status: result.status,
    });
    if (result.status !== 0) {
      console.error(
        name,
        version,
        key,
        result.error ?? result.stdout + result.stderr,
      );
      process.exitCode = 1;
    } else passed.push(key);
  }
  console.log(name, version, passed.join(" "));
}

const checkFile =
  ".check/interoperability-" +
  process.platform +
  "-" +
  process.arch +
  (probe ? "-probe" : "") +
  ".json";
writeFileSync(
  checkFile,
  JSON.stringify(
    { date: new Date().toISOString(), probe: !!probe, report },
    null,
    2,
  ) + "\n",
);
console.log(checkFile);
