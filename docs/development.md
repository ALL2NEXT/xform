# 开发与复现

使用 Node 24、pnpm 10.20.0。没有 pnpm 时把命令前缀替换为 npx -y pnpm@10.20.0。Windows 下采用 hoisted 布局，Demo 直接相对导入核心产物。测试从真实 dist 加载，编辑源码后必须重新构建。

```sh
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm build
pnpm test
```

设置 XFORM_BROWSER 为 Chrome 或 Chromium 可执行文件绝对路径后执行测试，未设置时仅跳过浏览器和浏览器 Worker 项。QuickJS 使用 quickjs-emscripten 内的独立 WASM 引擎。CI 运行构建和测试，外部网络核心由 .github/workflows/interop.yml 手动或每周执行，分别运行 Windows x64、Linux x64 和 macOS ARM64 任务。

每个平台依赖六份官方发行包。pnpm verify 会在缺少归档时调用 curl 下载，以 scripts/sha256.json 校验后解压到 .check。需要 tar，Linux 还需 unzip。Windows 可选用准备脚本提前下载。哈希用于复现本次下载，不替代供应商签名验证。

```powershell
node scripts/client-evidence.js
pnpm verify
```

在安装有 workerd 的环境可用测试入口运行真实 Worker 测试，无需部署。

```sh
pnpm exec esbuild tests/worker-entry.js --bundle --format=esm --outfile=.check/demo.js
workerd test tests/worker.capnp
```

Demo 入口为 apps/worker-demo/index.js。构建后在该目录用本地 Wrangler 的 dev 命令运行。POST /api/convert 接收 application/json，例如 `{"input":"trojan://demo@example.org:443","target":"mihomo","mode":"strict"}`。可选 version 为所选核心的精确版本。限制请求 256 KiB，不保存输入，响应 no-store，/sub 返回 404。

互操作任务运行前应检查对应平台、归档 URL 和摘要；切换版本必须同步更新脚本、能力规则、样本和证据。客户端哈希检查需要访问 raw.githubusercontent.com。Linux 和 macOS 的执行情况以实际 CI 结果为准。

## 依赖和构建

TypeScript strict 生成声明。esbuild 将 ESM 和全局 Xform IIFE 打包至 ES2020。构建时使用 TypeScript AST 检查禁用标识符，同时输出原始及 gzip 字节数。运行代码依赖 js-yaml 4.3.3（MIT，许可证复制到 dist）。其 CLI 依赖 argparse 2.0.1（Python-2.0），不包含在运行包的 JS 中。没有运行时原生扩展。esbuild、Biome、Playwright、QuickJS 等只用于开发验证。

新增格式要同步更新格式联合类型、检测、注册表、字段和版本检查、序列化、测试及文档。测试应从真实输出文本重新解析，使用合成值。第三方核心程序和缓存不得提交。
