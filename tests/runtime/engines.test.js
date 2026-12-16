import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { chromium, webkit } from "playwright-core";
import { getQuickJS } from "quickjs-emscripten";
import worker from "../../apps/worker-demo/index.js";

const code = readFileSync("packages/core/dist/xform.iife.js", "utf8");
const run =
  'Xform.convert(Xform.convert("trojan://p@x:443#%E4%B8%AD","mihomo").output,"base64").status';
test("bare QuickJS WASM", async () => {
  const q = await getQuickJS();
  assert.equal(q.evalCode(code + ";" + run), "complete");
});
test(
  "native Chromium and Web Worker",
  { skip: !process.env.XFORM_BROWSER },
  async () => {
    const browser = await chromium.launch({
      executablePath: process.env.XFORM_BROWSER,
    });
    try {
      const page = await browser.newPage();
      await page.addScriptTag({ content: code });
      assert.equal(await page.evaluate(run), "complete");
      assert.equal(
        await page.evaluate(
          (src) =>
            new Promise((resolve, reject) => {
              const w = new Worker(
                URL.createObjectURL(
                  new Blob([src], { type: "text/javascript" }),
                ),
              );
              w.onmessage = (e) => resolve(e.data);
              w.onerror = () => reject(Error("worker"));
            }),
          code + ";postMessage(" + run + ")",
        ),
        "complete",
      );
    } finally {
      await browser.close();
    }
  },
);
test("Worker handler", async () => {
  const response = await worker.fetch(
    new Request("https://example.org/api/convert", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ input: "trojan://p@x:443", target: "mihomo" }),
    }),
  );
  assert.equal((await response.json()).status, "complete");
  assert.equal(
    (await worker.fetch(new Request("https://example.org/sub"))).status,
    404,
  );
});

test(
  "JavaScriptCore in WebKit",
  { skip: !process.env.XFORM_WEBKIT },
  async () => {
    const browser = await webkit.launch();
    try {
      const page = await browser.newPage();
      await page.addScriptTag({ content: code });
      assert.equal(await page.evaluate(run), "complete");
    } finally {
      await browser.close();
    }
  },
);
