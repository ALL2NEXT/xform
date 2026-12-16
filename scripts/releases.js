import { mkdirSync, writeFileSync } from "node:fs";
import { coreVersions } from "../packages/core/dist/index.js";

async function release(name, endpoint) {
  const core = coreVersions[name];
  if (!Object.hasOwn(coreVersions, name)) throw Error("Unknown core " + name);
  const url =
    "https://api.github.com/repos/" + core.repository + "/releases/" + endpoint;
  const response = await fetch(url, {
    signal: AbortSignal.timeout(20000),
    headers: {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      ...(process.env.GITHUB_TOKEN
        ? { Authorization: "Bearer " + process.env.GITHUB_TOKEN }
        : {}),
    },
  });
  if (!response.ok) throw Error("Release query " + response.status + " " + url);
  const data = await response.json();
  if (data.draft || data.prerelease || !/^v\d+\.\d+\.\d+$/.test(data.tag_name))
    throw Error("No stable release " + url);
  return data;
}

export async function probeRelease(key) {
  const [name, version, extra] = key.split("/");
  if (extra !== undefined || !/^\d+\.\d+\.\d+$/.test(version ?? ""))
    throw Error("Expected a core/version selection");
  const data = await release(name, "tags/v" + version);
  if (data.tag_name !== "v" + version) throw Error("Release mismatch " + key);
  return {
    name,
    version,
    repository: coreVersions[name].repository,
    assets: Object.fromEntries(
      data.assets
        .filter((asset) => /^sha256:[a-f\d]{64}$/.test(asset.digest ?? ""))
        .map((asset) => [asset.name, asset.digest.slice(7)]),
    ),
  };
}

export async function inspectReleases() {
  const report = await Promise.all(
    Object.entries(coreVersions).map(async ([name, core]) => {
      const data = await release(name, "latest");
      const version = data.tag_name.slice(1);
      return {
        name,
        configured: core.latest,
        upstream: version,
        changed: version !== core.latest,
        published: data.published_at,
        release: data.html_url,
        notes: data.body,
        migration:
          name === "sing-box"
            ? "https://github.com/" +
              core.repository +
              "/blob/" +
              data.tag_name +
              "/docs/migration.md"
            : "https://github.com/" +
              core.repository +
              "/compare/v" +
              core.latest +
              "..." +
              data.tag_name,
      };
    }),
  );
  mkdirSync(".check", { recursive: true });
  writeFileSync(
    ".check/core-releases.json",
    JSON.stringify({ date: new Date().toISOString(), report }, null, 2) + "\n",
  );
  for (const entry of report)
    console.log(
      entry.name,
      entry.configured,
      entry.upstream,
      entry.changed ? "review required" : "current",
      entry.release,
    );
}
