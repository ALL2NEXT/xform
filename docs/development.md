# 开发与复现

## Rust Workspace

Rust 迁移版的当前实现范围和平台验证状态见 [Rust 实现报告](rust-implementation-report.md)。在仓库根目录运行：

```sh
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
rustup target add wasm32-unknown-unknown
cargo check -p xform-wasm --target wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cargo build -p xform-wasm --target wasm32-unknown-unknown
wasm-bindgen target/wasm32-unknown-unknown/debug/xform_wasm.wasm --target nodejs --out-dir .check/wasm
node scripts/test-wasm-smoke.cjs
cargo build --release -p xform-ffi
cargo run -p xform-ffi --features bindgen-cli --bin uniffi-bindgen -- generate target/release/libxform_ffi.so --language kotlin --out-dir .check/ffi-kotlin
cargo run -p xform-ffi --features bindgen-cli --bin uniffi-bindgen -- generate target/release/libxform_ffi.so --language swift --out-dir .check/ffi-swift
```

Workspace 分为 `xform-core`、`xform-wasm` 和 `xform-ffi`。WASM 有 `wasm-bindgen-test` 集成测试，Linux CI 在 Node 中运行；`scripts/test-wasm-smoke.cjs` 也可在 Windows 上直接加载生成的 Node 模块并检查两个导出。UniFFI CLI 通过 `xform-ffi` 的 `bindgen-cli` feature 运行；上述绑定命令以 Linux `.so` 为例，Windows 请将库路径换为 `target/release/xform_ffi.dll`。Kotlin/Swift 宿主编译与调用尚未验证。本机的 MSVC Rust 工具链可用 `cargo +stable-x86_64-pc-windows-msvc ...` 选择。

Rust 源码边界、适配器覆盖以及 Sans-I/O 约束见 [Rust 架构](rust-architecture.md)。

Rust 模型与运行边界的说明： [PartialConfig](partial-config.md)、[合并策略](merge-policy.md)、[引用绑定](references.md)、[规则 AST](rules-ast.md)、[资源映射](resource-mapping.md)、[WASM](wasm.md)、[FFI](ffi.md)、[安全与限制](security.md)。当前支持范围及验证结果以 [Rust 实现报告](rust-implementation-report.md) 为准。

## TypeScript 0.3.0 基线

需要 Node 24 和 pnpm 10.20.0。没有 pnpm 时可用 `npx -y pnpm@10.20.0`。

```sh
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm architecture
pnpm build
pnpm test
```

测试从真实 `dist` 加载。CI 对 ESM、IIFE、NodeNext 声明、架构依赖和回归执行检查。测试目录按格式、能力、环形、互操作、回归、安全和运行环境组织，合成样本位于 `tests/fixtures/`。

设置 `XFORM_BROWSER` 为 Chromium 可执行文件路径可运行浏览器及 Web Worker 测试。设置 `XFORM_WEBKIT=1` 可使用 Playwright 安装的 WebKit 检查 JavaScriptCore。QuickJS 使用独立 WASM 引擎。

```sh
node node_modules/playwright-core/cli.js install webkit
pnpm exec esbuild tests/worker-entry.js --bundle --format=esm --outfile=.check/demo.js
workerd test tests/worker.capnp
```

`apps/worker-demo/index.js` 是本地 Worker 入口。版本选择显示内置默认和历史版本。构建后可在 Demo 目录用 Wrangler 本地运行。转换接口接收 JSON，目标核心可显式传入版本。请求限制为 256 KiB。响应使用 no-store。

## 第三方检查

```sh
pnpm releases
pnpm verify
pnpm verify sing-box/1.14.9 xray/26.11.9
pnpm verify --probe sing-box/1.14.9
node scripts/client-evidence.js
```

`releases` 读取官方稳定版和迁移信息，结果写入 `.check/core-releases.json`。默认 `verify` 使用已有清单和 `scripts/sha256.json`。指定 `--probe core/version` 时，只检查明确选择的正式版本，未固定的归档使用 GitHub release 公布的 SHA256。探测报告与固定档案分开保存。CI 对 Windows x64、Linux x64 和 macOS ARM64 生成报告。工具使用 curl、tar，Linux 的 Xray 归档使用 unzip。

归档和运行期依赖只解包到 `.check`。样本使用合成凭证、保留域名和测试地址。新增版本需要核对源码、迁移语义、配置检查结果，再更新内置默认和支持清单。SDK 调用阶段保持纯计算。

## 性能与依赖

```sh
pnpm benchmark
node scripts/benchmark.js .check/baseline/index.js packages/core/dist/index.js
```

基准运行单条解析、单条 URI 到 Mihomo 转换、1,000 条 URI 到 sing-box。每项预热后取五组的单次耗时中位数。构建脚本报告原始、gzip 字节数，并将 js-yaml 的 MIT 许可证复制到 dist。开发使用的 esbuild、Biome、Playwright、QuickJS 和第三方核心均位于 SDK 运行边界之外。
