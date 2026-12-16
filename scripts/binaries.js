import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  renameSync,
  rmSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { coreVersions } from "../packages/core/dist/index.js";

const sums = JSON.parse(
  readFileSync(new URL("./sha256.json", import.meta.url)),
);
const historicalCacheKeys = {
  "xray/25.6.8": "x",
  "xray/25.9.5": "xnew",
  "mihomo/1.19.10": "m",
  "sing-box/1.10.0": "1.10.0",
  "sing-box/1.11.0": "1.11.0",
  "sing-box/1.12.0": "1.12.0",
};

export function binaries({
  platform = process.platform,
  arch = process.arch,
  select = [],
  extract = true,
  probe,
} = {}) {
  const os = { win32: "windows", linux: "linux", darwin: "darwin" }[platform];
  const win = os === "windows",
    mac = os === "darwin",
    cpu = mac ? "arm64" : "amd64";
  if (!os || arch !== (mac ? "arm64" : "x64"))
    throw Error("Unsupported validation platform");
  const matrix = Object.entries(coreVersions).flatMap(
    ([name, { repository, latest, historical }]) =>
      [...historical, latest].map((version) => ({ name, version, repository })),
  );
  if (
    probe &&
    !matrix.some((r) => r.name === probe.name && r.version === probe.version)
  )
    matrix.push(probe);
  for (const key of select)
    if (!matrix.some(({ name, version }) => key === name + "/" + version))
      throw Error("Unpinned release " + key);
  const result = [];
  for (const { name, version, repository } of matrix) {
    const key = name + "/" + version;
    if (select.length && !select.includes(key)) continue;
    const id = historicalCacheKeys[key] ?? name + "-" + version;
    const suffix = os + "-" + cpu;
    const artifact =
      name === "mihomo"
        ? "mihomo-" +
          suffix +
          (mac ? "" : "-compatible") +
          "-v" +
          version +
          (win ? ".zip" : ".gz")
        : name === "xray"
          ? "Xray-" + (mac ? "macos-arm64-v8a" : os + "-64") + ".zip"
          : "sing-box-" + version + "-" + suffix + (win ? ".zip" : ".tar.gz");
    const url =
      "https://github.com/" +
      repository +
      "/releases/download/v" +
      version +
      "/" +
      artifact;
    const archive = win ? id + ".zip" : os + "-" + id;
    const path = resolve(".check", archive),
      dir = resolve(".check", "bin", suffix, id);
    mkdirSync(dir, { recursive: true });
    const expected =
      sums[archive] ??
      (probe?.name === name && probe.version === version
        ? probe.assets[artifact]
        : undefined);
    if (!expected) throw Error("Missing pinned SHA256 " + url);
    if (!existsSync(path)) {
      const pending = path + "." + process.pid + ".partial";
      try {
        execFileSync("curl", [
          "--fail",
          "--location",
          "--silent",
          "--show-error",
          "--retry",
          "3",
          "--max-time",
          "180",
          url,
          "-o",
          pending,
        ]);
        checked(pending, expected, url);
        renameSync(pending, path);
      } finally {
        rmSync(pending, { force: true });
      }
    }
    const data = checked(path, expected, url);
    const member =
      name === "sing-box"
        ? "sing-box-" + version + "-" + suffix + "/sing-box"
        : name === "xray"
          ? "xray"
          : win
            ? "mihomo-windows-amd64-compatible"
            : "mihomo";
    const bin = resolve(dir, member + (win ? ".exe" : ""));
    if (extract) {
      if (name === "mihomo" && !win) writeFileSync(bin, gunzipSync(data));
      else if (name === "xray" && os === "linux")
        execFileSync("unzip", ["-qo", path, "xray", "-d", dir]);
      else {
        const members = [member + (win ? ".exe" : "")];
        if (name === "sing-box" && !mac) {
          const cronet =
            member.slice(0, member.lastIndexOf("/") + 1) +
            (win ? "libcronet.dll" : "libcronet.so");
          const files = execFileSync("tar", ["-tf", path], {
            encoding: "utf8",
          }).split(/\r?\n/);
          if (files.includes(cronet)) members.push(cronet);
        }
        execFileSync("tar", ["-xmf", path, "-C", dir, ...members]);
      }
      if (!win) chmodSync(bin, 0o755);
    }
    result.push({
      name,
      version,
      bin,
      platform: suffix,
      url,
      sha256: expected,
      binarySha256: extract
        ? createHash("sha256").update(readFileSync(bin)).digest("hex")
        : undefined,
    });
  }
  return result;
}

function checked(path, expected, url) {
  const data = readFileSync(path);
  const digest = createHash("sha256").update(data).digest("hex");
  if (expected !== digest) throw Error("SHA256 mismatch " + url);
  return data;
}
