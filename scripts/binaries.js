import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { resolve } from "node:path";
import { gunzipSync } from "node:zlib";

const sums = JSON.parse(
  readFileSync(new URL("./sha256.json", import.meta.url)),
);
export function binaries(
  platform = process.platform,
  arch = process.arch,
  extract = true,
) {
  const os = { win32: "windows", linux: "linux", darwin: "darwin" }[platform];
  const win = os === "windows",
    mac = os === "darwin",
    cpu = mac ? "arm64" : "amd64";
  if (!os || arch !== (mac ? "arm64" : "x64"))
    throw Error("Unsupported validation platform");
  const result = [];
  for (const [id, name, version] of [
    ["x", "xray", "25.6.8"],
    ["xnew", "xray", "25.9.5"],
    ["m", "mihomo", "1.19.10"],
    ...["1.10.0", "1.11.0", "1.12.0"].map((v) => [v, "sing-box", v]),
  ]) {
    const suffix = os + "-" + cpu;
    const artifact =
      id === "m"
        ? "MetaCubeX/mihomo/releases/download/v" +
          version +
          "/mihomo-" +
          suffix +
          (mac ? "" : "-compatible") +
          "-v" +
          version +
          (win ? ".zip" : ".gz")
        : name === "xray"
          ? "XTLS/Xray-core/releases/download/v" +
            version +
            "/Xray-" +
            (mac ? "macos-arm64-v8a" : os + "-64") +
            ".zip"
          : "SagerNet/sing-box/releases/download/v" +
            version +
            "/sing-box-" +
            version +
            "-" +
            suffix +
            (win ? ".zip" : ".tar.gz");
    const url = "https://github.com/" + artifact;
    const archive = win ? id + ".zip" : os + "-" + id,
      path = resolve(".check", archive),
      dir = resolve(".check", "bin", suffix, id);
    mkdirSync(dir, { recursive: true });
    if (!existsSync(path))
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
        path,
      ]);
    const data = readFileSync(path),
      digest = createHash("sha256").update(data).digest("hex");
    if (sums[archive] !== digest) throw Error("SHA256 mismatch " + url);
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
      if (id === "m" && !win) writeFileSync(bin, gunzipSync(data));
      else if (name === "xray" && os === "linux")
        execFileSync("unzip", ["-qo", path, "xray", "-d", dir]);
      else
        execFileSync("tar", [
          "-xmf",
          path,
          "-C",
          dir,
          member + (win ? ".exe" : ""),
        ]);
      if (!win) chmodSync(bin, 0o755);
    }
    result.push([name, version, bin]);
  }
  return result;
}
