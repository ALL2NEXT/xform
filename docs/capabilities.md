# 能力查询与作用域

> 本文描述 TypeScript 0.3.0 的格式、核心和客户端能力矩阵。Rust alpha 尚无已验证的版本/客户端能力表；实际范围见 [Rust 实现报告](rust-implementation-report.md)。

`getSupportedFormats()` 返回输入形态、输出作用域、节点、Endpoint、策略组、引用、版本及方言能力。`getSupportedProtocols()` 用于发现已有映射的协议，具体字段组合由预检和实际回读决定。OpenVPN 保留原始抽取能力，受限的 TLS 客户端配置也可双向生成。

`getCapabilities(target)` 汇集三种独立证据。

| 层 | 负责内容 |
| --- | --- |
| 格式 `FormatCapability` | 表达能力及目标结构限制，包括文本、列表、文档和片段 |
| 核心 `CoreCapability` | 精确版本、字段、生命周期及构建特性，默认版本见 `defaultVersions` |
| 客户端 `ClientCapability` | 精确客户端版本能否导入指定分享语义 |

`compareVersion` 接受可选 `v` 前缀的三段非负整数。`since` 为覆盖下界，`until` 为证据区间的开上界。`deprecated` 和 `removed` 描述生命周期。对未逐个验证的目标版本，规则的覆盖推算可显示为 `inferred`。缺少源码或文档依据时显示 `unknown`。已确知不可用的规则显示 `unsupported`、`removed` 或 `build-feature-required`。

`runtime-verified` 限于互操作报告列出的二进制和样本；`source-confirmed` 和 `documentation-confirmed` 分别标注固定版本源码和文档。客户端规则的 `keys` 是已查阅字段的合集，需要结合协议判断。严格模式会拒绝能力未知或实际丢失的组合。

默认版本是发布时固定的值。宿主可通过 `TargetSpec.core` 明确指定旧版、精确构建及 `features`。没有隐式版本查询。

[核心版本与迁移边界](version-matrix.md) · [客户端证据](client-compatibility.md) · [真实配置检查](interoperability.md)
