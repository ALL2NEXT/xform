import { execFileSync } from "node:child_process";
import { copyFileSync, readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { build } from "esbuild";
import ts from "typescript";

execFileSync(process.execPath, ["node_modules/typescript/bin/tsc"], {
  stdio: "inherit",
});
for (const format of ["esm", "iife"]) {
  const outfile =
    "packages/core/dist/" + (format === "esm" ? "index.js" : "xform.iife.js");
  await build({
    entryPoints: ["packages/core/src/index.ts"],
    outfile,
    bundle: true,
    format,
    globalName: format === "iife" ? "Xform" : undefined,
    platform: "browser",
    target: "es2020",
    minify: true,
  });
  const data = readFileSync(outfile);
  console.log(outfile, data.length, gzipSync(data).length);
  const ast = ts.createSourceFile(
    outfile,
    data.toString(),
    ts.ScriptTarget.ES2020,
  );
  const forbidden = new Set(
    "Buffer process window document fetch XMLHttpRequest TextEncoder TextDecoder URL URLSearchParams atob btoa crypto require eval".split(
      " ",
    ),
  );
  function audit(node) {
    if (ts.isIdentifier(node) && forbidden.has(node.text))
      throw Error("Host identifier " + node.text);
    ts.forEachChild(node, audit);
  }
  audit(ast);
}
copyFileSync(
  "node_modules/js-yaml/LICENSE",
  "packages/core/dist/js-yaml.LICENSE",
);
