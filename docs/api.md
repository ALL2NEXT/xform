# Rust 范围说明

> 本文记录 TypeScript 0.3.0 API。Rust alpha 的实际 API、作用域和限制见 [Rust 架构](rust-architecture.md) 与 [Rust 实现报告](rust-implementation-report.md)。

# 同步 API

输入使用字符串。批量输入使用只读字符串数组。目标可传格式名，等价于 scope 为 nodes 的 TargetSpec。

| 函数 | 返回 |
| --- | --- |
| detect(input, options?) | format、formats、diagnostics。混合格式返回 mixed |
| parse(input, options?) / parseBatch(inputs, options?) | DocumentIR |
| validate(doc, options?) | 结构和关系诊断，解析诊断另见 doc.diagnostics |
| analyze(doc, target, options?) | 按实际投影流程收集诊断 |
| encode(doc, target, options?) | ConversionResult |
| convert(input, target, options?) / convertBatch(inputs, target, options?) | 解析后编码 |
| emitOutbounds(doc, target, options?) | sing-box 或 Xray 的 outbounds、endpoints 和 diagnostics |
| compareSemantics(a,b,options?) | 两份 DocumentIR 的状态、差异路径和诊断 |
| roundtrip(input,target,options?) | before、conversion、实际重读的 after、语义比较结果 |
| getSupportedFormats() / getSupportedProtocols(format?) | 格式范围和协议名列表 |
| getCapabilities(target?) | 格式范围、固定默认版本、核心规则及客户端证据 |
| emitFragments(doc,target,options?) | output、status、fields、diagnostics，JSON 输出另有 outbounds、endpoints |
| invoke(requestJson) | JSON 字符串，method 可选 detect、parse、convert、convertBatch、roundtrip、getCapabilities、getSupportedFormats、getSupportedProtocols，批量数组放在 input |

```ts
const target = {
  format: "sing-box", scope: "profile",
  core: { name: "sing-box", version: "1.12.0" }
} as const
const result = convertBatch(inputs, target, {
  mode: "best-effort", deduplicate: true, profile: "first",
  limits: { nodes: 1000, unwrap: 2 }
})
```

format 选项指定输入格式。mode 默认 best-effort。profile 默认严格仲裁，first 和 last 选择含策略的第一份或最后一份，hydrate 明确放弃已有策略并要求提供骨架。节点池仍按来源顺序合并。默认不去重。

```ts
import { local } from "@all2next/xform-presets"
const hydrate = local("sing-box", "1.12.0")
const result = convert(input, target, { hydrate })
```

预设仅在 profile 范围启用。local 增加日志和本地 10808 监听，mihomoRules() 增加 DNS 和示例拒绝规则。不会自动合并同名段。预设显式指定版本时需和目标版本匹配。省略目标核心时按固定默认版本检查。

source 可选 version 和 dialect，声明真实输入环境。解析会将已知版本记录在 Profile，encode 可用显式 source 覆盖。旧 IR 可以在 encode 时补充来源版本。limits.output 默认 8000000 个 UTF-16 代码单元。limits 默认值按整个批次计。input 为 2000000 个 UTF-16 代码单元，decoded 为 4000000 单位的展开预算，depth 为 48，unwrap 为 3，nodes 为 5000，blocks 为 10000，aliases 为 100。展开预算也计入结构键和值，非精确字节数。桥接始终使用默认限制。encode 对直接输入的 IR、目标与预设执行结构和预算检查。外部配置文本应先 parse，拒绝带访问器、循环或特殊原型的非数据对象。
