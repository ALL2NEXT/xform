# xform

轻量的代理配置转换 SDK。输入文本，返回转换结果、可编辑的 IR 和结构化诊断。核心同步运行，无网络请求、文件访问、脚本执行或自动路由。MIT 授权。

## Rust 迁移版（0.4.0-alpha.1）

仓库新增 Rust Cargo Workspace，旧 TypeScript 0.3.0 保留为兼容参考。当前 Rust 支持四种格式的节点双向映射、sing-box / Mihomo 的有限出站组、三种核心格式的受限 Profile 生成，以及 Xray、sing-box、Mihomo 的路由规则片段子集。Profile 会组合当前已建模的节点、策略组、路由、部分 DNS 和全局字段；Xray 与 sing-box 支持基本 SOCKS/HTTP 入站映射，sing-box 还支持 mixed 入站。同格式原生扩展可以原样保留，未映射的跨格式字段会诊断并跳过。完整 DNS、入站高级字段、RuleSet 和版本能力仍未迁移，详见 [Rust 实现报告](docs/rust-implementation-report.md)。

```sh
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo check -p xform-wasm --target wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cargo build -p xform-wasm --target wasm32-unknown-unknown
wasm-bindgen target/wasm32-unknown-unknown/debug/xform_wasm.wasm --target nodejs --out-dir .check/wasm
node scripts/test-wasm-smoke.cjs
```

如需格式化代码，去掉 `fmt` 命令中的 `--check`。本地 Windows 若 rustup 的 `stable` 默认 GNU 工具链缺少 `dlltool`，可安装 MSVC 工具链并在命令中使用 `+stable-x86_64-pc-windows-msvc`。

Rust 架构与 API 说明见 [Rust 架构](docs/rust-architecture.md) 和 [Rust 开发与验证](docs/development.md#rust-workspace)。

## TypeScript 0.3.0 参考实现

以下 ESM、IIFE、格式矩阵、客户端兼容和 0.3.0 验收说明描述的是现存 TypeScript 基线，不代表 Rust 已提供同等覆盖。基线在仓库根目录用 Node 24 和 pnpm 10.20.0 构建。

```sh
pnpm install --frozen-lockfile
pnpm architecture
pnpm build
pnpm test
```

本地应用可用 `npm install /path/to/xform/packages/core`。发布后可用 `npm install @all2next/xform`。在仓库内直接运行示例时，把导入路径换为 `./packages/core/dist/index.js`。

## ESM

```ts
import { convert, parse, encode, emitOutbounds } from "@all2next/xform"

const input = "trojan://demo@example.org:443?sni=example.org#Sample"
const result = convert(input, "mihomo", { mode: "strict" })
if (result.output === null) throw Error(result.diagnostics[0]?.code)

const doc = parse(input)
doc.nodes[0].name = "Primary"
const subscription = encode(doc, "base64")

// 宿主应用负责把片段装入自己的运行配置
const { outbounds, endpoints, diagnostics } = emitOutbounds(doc, {
  format: "sing-box", scope: "outbounds",
  core: { name: "sing-box", version: "1.12.0" }
})
```

## IIFE

以经典脚本加载 `packages/core/dist/xform.iife.js`，或在裸 JS 引擎中求值。所有运行依赖已打包。

```js
const reply = Xform.invoke(JSON.stringify({
  method: "convert", input: "trojan://demo@example.org:443", target: "xray"
}))
const { status, output } = JSON.parse(reply)
```

## 格式矩阵

| format | 输入 | 输出 |
| --- | --- | --- |
| uri / base64 | 单行、多行、订阅 | 节点列表、标准 Base64 |
| mihomo | Clash/Mihomo YAML、JSON | YAML、部分策略、规则片段 |
| sing-box | JSON | JSON、部分策略、规则片段、WireGuard、受限 OpenVPN |
| xray | Xray/V2Ray 风格 JSON | 单用户出站、WireGuard、规则片段 |
| surge / loon / quantumult-x | 本地代理段子集 | SS、HTTP、部分 Trojan 等 |
| wireguard / openvpn | 多 Peer / 多 Remote 提取 | 单接口多 Peer CONF、受限 TLS 客户端 OVPN |

## 协议矩阵

✓ 表示存在双向节点映射，支持字段以 [协议说明](docs/protocols.md) 为准。客户端能否导入需要单独验证。

| 协议 | URI / Base64 | Mihomo | sing-box | Xray |
| --- | --- | --- | --- | --- |
| SS、VMess、VLESS、Trojan | ✓ | ✓ | ✓ | ✓ |
| HTTP(S)、SOCKS5 | ✓ | ✓ | ✓ | ✓ |
| AnyTLS、Hysteria2、TUIC | ✓ | ✓ | ✓ | — |
| SSR | ✓ | ✓ | — | — |
| Hysteria v1 | — | ✓ | ✓ | — |
| WireGuard | — | ✓ | ✓ | ✓ |
| Naive、OpenVPN | — | — | 受限构建与配置 | — |
| MASQUE | — | — | — | — |

## 混合输入、目标版本和往返验证

```ts
import { parseBatch, encode, roundtrip, getCapabilities } from "@all2next/xform"

const uri = "vless://11111111-2222-4333-8444-555555555555@example.org:443?encryption=none#A"
const mixed = parseBatch([uri, "trojan://demo@example.org:443#B"], { deduplicate: true })
const target = { format: "sing-box", scope: "nodes",
  core: { name: "sing-box", version: "1.12.0" } } as const
const generated = encode(mixed, target, { mode: "strict" })
const losses = generated.diagnostics.filter(item => item.severity !== "info")
const client = { format: "uri", scope: "nodes",
  client: { name: "v2rayNG", version: "2.3.15" } } as const
const evidence = getCapabilities(client).client
const check = roundtrip(uri, client)
if (check.after) {
  const restored = encode(check.after, "mihomo")
}
```

单个字符串也可包含多条链接或相邻 JSON。来源边界已知时优先传数组。选择 nodes 只提取节点，完整配置请显式指定 profile。roundtrip 会重读实际输出，差异位于 differences，字段映射见 conversion.fields。

移动端可将 IIFE 随应用打包，在隔离的 JS 上下文加载一次，每次传入 JSON 字符串并读取 Xform.invoke 的返回值。桥接不需要 DOM 或 Node。不要将返回的凭证写入移动端调试日志。

默认版本为 sing-box 1.14.9、Mihomo 1.19.35、Xray 26.11.9。三家最新正式版与历史代表版本均完成 Windows 官方配置检查。v2rayNG、v2rayN 和 NekoBox 的客户端证据来自固定版本的解析源码。详见[客户端证据](docs/client-compatibility.md)、[版本矩阵](docs/version-matrix.md)、[语义比较](docs/semantic-equivalence.md)和[迁移说明](docs/migration.md)。

## 如何处理损失

- 默认只导出节点。排除 DNS、规则等会产生 `excluded-by-scope` 信息，必要代理链无法输出时会跳过依赖它的节点。跨核心策略需明确默认动作。
- `best-effort` 允许独立有效节点继续转换。检查 `status`、`statistics`、`fields` 和 `diagnostics`。严格模式遇到警告或错误时返回空输出。空组不会自动改成 DIRECT。
- 未识别的原生字段可能导致整条节点被拒绝。多用户 Xray、复杂分流、外部规则、全量 DNS 和跨内核默认值差异尚未覆盖。客户端规则仅覆盖已核对的版本及参数组合。
- **输出、IR、来源记录含敏感信息**，请勿写入日志或提交真实订阅。只将宿主信任的骨架传给 hydrate。Demo 不提供远程订阅获取。

[API](docs/api.md) · [架构](docs/architecture.md) · [IR](docs/ir-schema.md) · [格式](docs/formats.md) · [能力](docs/capabilities.md) · [诊断](docs/diagnostics.md) · [互操作](docs/interoperability.md) · [开发](docs/development.md) · [实现报告](docs/implementation-report.md)

Rust 迁移说明：[架构](docs/rust-architecture.md) · [实现报告](docs/rust-implementation-report.md)
