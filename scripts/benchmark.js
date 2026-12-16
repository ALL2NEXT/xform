import { performance } from "node:perf_hooks";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const paths = process.argv.slice(2);
if (paths.length === 0) paths.push("packages/core/dist/index.js");
const source = "trojan://demo@example.org:443?sni=example.org#";
const batch = Array.from({ length: 1000 }, (_, i) => source + i).join("\n");

for (const path of paths) {
  const { parse, convert } = await import(pathToFileURL(resolve(path)));
  const cases = [
    {
      name: "parse",
      iterations: 1000,
      warmup: 150,
      run: () => parse(source + "sample"),
    },
    {
      name: "convert",
      iterations: 400,
      warmup: 150,
      run: () => convert(source + "sample", "mihomo"),
    },
    {
      name: "batch",
      iterations: 5,
      warmup: 4,
      run: () => convert(batch, "sing-box"),
    },
  ];
  for (const { name, iterations, warmup, run } of cases) {
    for (let i = 0; i < warmup; i++) run();
    const results = [];
    for (let sample = 0; sample < 5; sample++) {
      const start = performance.now();
      for (let i = 0; i < iterations; i++) run();
      results.push((performance.now() - start) / iterations);
    }
    const median = results.sort((a, b) => a - b)[2];
    console.log(path, name, median.toFixed(3) + " ms");
  }
}
