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
| invoke(requestJson) | JSON 字符串，method 可选 detect、parse、convert、convertBatch，批量数组放在 input |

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

预设仅在 profile 范围启用。local 增加日志和本地 10808 监听，mihomoRules() 增加 DNS 和示例拒绝规则。不会自动合并同名段。未指定 core 时不能使用带版本的预设。

limits 默认值按整个批次计。input 为 2000000 个 UTF-16 代码单元，decoded 为 4000000 单位的展开预算，depth 为 48，unwrap 为 3，nodes 为 5000，blocks 为 10000，aliases 为 100。展开预算也计入结构键和值，非精确字节数。桥接始终使用默认限制。encode 接受 SDK 构造的 IR，外部不可信文本应先 parse。
