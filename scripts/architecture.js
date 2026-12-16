import { realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import ts from "typescript";

const root = realpathSync("packages/core/src");
const sourceFiles = ts.sys
  .readDirectory(root, [".ts"], undefined, ["**/*"])
  .map((file) => realpathSync(file));
const graph = new Map(sourceFiles.map((file) => [local(file), new Set()]));
const errors = [];
const allowed = {
  "index.ts": ["api"],
  api: [
    "api",
    "engine",
    "formats",
    "capabilities",
    "validation",
    "model",
    "diagnostics",
    "codecs",
  ],
  engine: [
    "engine",
    "formats",
    "capabilities",
    "transforms",
    "validation",
    "model",
    "diagnostics",
    "codecs",
  ],
  formats: [
    "formats",
    "capabilities",
    "validation",
    "model",
    "diagnostics",
    "codecs",
  ],
  transforms: ["transforms", "validation", "model", "diagnostics", "codecs"],
  capabilities: ["capabilities", "model", "diagnostics", "codecs"],
  validation: ["validation", "capabilities", "model", "diagnostics", "codecs"],
  model: ["model"],
  diagnostics: ["diagnostics", "model"],
  codecs: ["codecs", "model"],
};

function local(file) {
  return relative(root, file).replaceAll("\\", "/");
}

function report(source, detail) {
  errors.push(source + " " + detail);
}

function link(source, file, specifier, typeOnly) {
  if (!specifier.startsWith(".")) {
    if (
      isAbsolute(specifier) ||
      specifier !== "js-yaml" ||
      source !== "codecs/yaml.ts"
    )
      report(source, "external import " + specifier);
    return;
  }
  const found = ts.resolveModuleName(
    specifier,
    file,
    { moduleResolution: ts.ModuleResolutionKind.Bundler },
    ts.sys,
  ).resolvedModule;
  if (!found) {
    report(source, "unresolved import " + specifier);
    return;
  }
  const to = local(realpathSync(found.resolvedFileName));
  if (!graph.has(to)) {
    report(source, "import outside core " + to);
    return;
  }
  graph.get(source).add(to);
  const [fromLayer, fromFormat] = source.split("/");
  const [toLayer, toFormat] = to.split("/");
  const diagnosticType =
    source === "model/document.ts" &&
    to === "diagnostics/diagnostic.ts" &&
    typeOnly;
  if (!allowed[fromLayer]?.includes(toLayer) && !diagnosticType)
    report(source, "illegal layer edge to " + to);
  if (
    (fromLayer === "codecs" || fromLayer === "diagnostics") &&
    toLayer === "model" &&
    ![
      "model/value.ts",
      "model/target.ts",
      "model/provenance.ts",
      "model/node.ts",
      "model/profile.ts",
    ].includes(to)
  )
    report(source, "non-leaf model edge to " + to);
  if (
    fromLayer === "formats" &&
    toLayer === "formats" &&
    fromFormat !== toFormat &&
    !["contract.ts", "shared"].includes(toFormat) &&
    source !== "formats/registry.ts"
  )
    report(source, "cross-format edge to " + to);
}

for (const file of sourceFiles) {
  const source = local(file),
    code = ts.sys.readFile(file);
  const ast = ts.createSourceFile(source, code, ts.ScriptTarget.ES2020, true);
  if (
    ast.libReferenceDirectives?.length ||
    ast.typeReferenceDirectives.length ||
    ast.referencedFiles.length
  )
    report(source, "triple-slash references are forbidden");
  function visit(node) {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      const clause = ts.isImportDeclaration(node) ? node.importClause : node;
      const bindings = ts.isImportDeclaration(node)
        ? clause?.namedBindings
        : node.exportClause;
      const typeOnly =
        !!clause?.isTypeOnly ||
        !!(
          bindings?.elements?.length &&
          !clause?.name &&
          bindings.elements.every((element) => element.isTypeOnly)
        );
      if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier))
        link(source, file, node.moduleSpecifier.text, typeOnly);
    } else if (
      ts.isImportTypeNode(node) &&
      ts.isLiteralTypeNode(node.argument) &&
      ts.isStringLiteral(node.argument.literal)
    ) {
      link(source, file, node.argument.literal.text, true);
    } else if (ts.isImportEqualsDeclaration(node)) {
      report(source, "CommonJS import");
    } else if (
      ts.isCallExpression(node) &&
      (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node.expression) &&
          node.expression.text === "require"))
    ) {
      const arg = node.arguments[0];
      if (!arg || !ts.isStringLiteralLike(arg))
        report(source, "computed module import");
      else link(source, file, arg.text, false);
    }
    ts.forEachChild(node, visit);
  }
  visit(ast);
}

const open = new Set(),
  done = new Set(),
  path = [],
  cycles = [];
function visit(source) {
  if (open.has(source)) {
    cycles.push([...path.slice(path.indexOf(source)), source]);
    return;
  }
  if (done.has(source)) return;
  open.add(source);
  path.push(source);
  for (const target of graph.get(source)) visit(target);
  path.pop();
  open.delete(source);
  done.add(source);
}
for (const source of graph.keys()) visit(source);
const summary = {
  modules: graph.size,
  edges: [...graph.values()].reduce((sum, edges) => sum + edges.size, 0),
  violations: errors.length,
  cycles: cycles.length,
};
for (const error of errors) console.error(error);
for (const cycle of cycles) console.error(cycle.join(" -> "));
if (process.argv.includes("--json"))
  console.log(
    JSON.stringify(
      {
        ...summary,
        graph: Object.fromEntries(
          [...graph].map(([file, edges]) => [file, [...edges]]),
        ),
      },
      null,
      2,
    ),
  );
else console.log("Architecture", JSON.stringify(summary));
if (errors.length || cycles.length) process.exitCode = 1;
