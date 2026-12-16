# xform

轻量的代理配置转换 SDK。输入文本，返回转换结果、可编辑的 IR 和结构化诊断。核心同步运行，无网络请求、文件访问、脚本执行或自动路由。MIT 授权。

**0.1.0 开发版，尚未发布。** 在仓库根目录用 Node 24 和 pnpm 10.20.0 构建。

```sh
pnpm install --frozen-lockfile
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
| mihomo | Clash/Mihomo YAML、JSON | YAML、部分策略 |
| sing-box | JSON | JSON、部分策略、指定版本 WireGuard |
| xray | Xray/V2Ray 风格 JSON | 单用户服务器出站 |
| surge / loon / quantumult-x | 本地代理段子集 | 本地代理段子集 |
| wireguard / openvpn | 多 Peer / 多 Remote 提取 | 暂无 CONF 或 OVPN 输出 |

## 协议矩阵

✓ 表示存在双向节点映射，支持字段以 [协议说明](docs/protocols.md) 为准。客户端能否导入需要单独验证。

| 协议 | URI / Base64 | Mihomo | sing-box | Xray |
| --- | --- | --- | --- | --- |
| SS、VMess、VLESS、Trojan | ✓ | ✓ | ✓ | ✓ |
| HTTP(S)、SOCKS5 | ✓ | ✓ | ✓ | ✓ |
| AnyTLS、Hysteria2、TUIC | ✓ | ✓ | ✓ | — |
| SSR | ✓ | ✓ | — | — |
| Hysteria v1 | — | ✓ | ✓ | — |
| WireGuard | — | — | 指定版本子集 | — |
| Naive、MASQUE、OpenVPN | — | — | — | — |

## 如何处理损失

- 默认只导出节点。排除 DNS、规则等会产生 `excluded-by-scope` 信息，必要代理链无法输出时会跳过依赖它的节点。
- `best-effort` 允许独立有效节点继续转换。检查 `status`、`statistics`、`fields` 和 `diagnostics`。严格模式遇到警告或错误时返回空输出。空组不会自动改成 DIRECT。
- 未识别的原生字段可能导致整条节点被拒绝。多用户 Xray、复杂分流、外部规则、全量 DNS 和跨内核默认值差异尚未覆盖。未建立客户端版本白名单。
- **输出、IR、来源记录含敏感信息**，请勿写入日志或提交真实订阅。只将宿主信任的骨架传给 hydrate。Demo 不提供远程订阅获取。

[API](docs/api.md) · [架构](docs/architecture.md) · [IR](docs/ir-schema.md) · [格式](docs/formats.md) · [能力](docs/capabilities.md) · [诊断](docs/diagnostics.md) · [互操作](docs/interoperability.md) · [开发](docs/development.md) · [实现报告](docs/implementation-report.md)
