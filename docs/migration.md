# 从 0.2.0 迁移到 0.3.0

> 本文说明 TypeScript 包的历史 API 迁移。Rust 迁移版的兼容差异和未完成项见 [Rust 实现报告](rust-implementation-report.md)。

- `@all2next/xform` 包入口、IIFE 全局 `Xform`、公共转换入口和 `schemaVersion: 1` 继续使用。公共类型增加可选的 OpenVPN 客户端、Naive、证书验证和 Profile 来源版本信息。对 Protocol 做穷尽匹配的下游需添加 naive 分支。传入旧 IR 时可先用 `validate` 检查，再调用 `encode`。
- 省略核心版本时会写出 sing-box 1.14.9、Mihomo 1.19.35 或 Xray 26.11.9。下游需要原输出结构时，请在 `TargetSpec.core` 固定原版本。`getCapabilities()` 提供 `defaultVersions`。
- 新版 Xray 对公网明文 VLESS 和 `allowInsecure: true` 有更严格的要求，目标版本无法接受时返回字段诊断。旧版 VLESS 保持嵌套格式；最新目标采用扁平结构。
- sing-box 1.10 的 WireGuard 仍生成 outbound，1.11 起采用 Endpoint。集成方应同时读取 `emitOutbounds` 的 `outbounds` 和 `endpoints`。新版 DNS 结构迁移需要提供来源版本，以便确认等价字段。
- OpenVPN 和 Naive 的部分原生生成依赖功能完整的构建。用显式 `core.features` 声明实际构建的功能。OpenVPN 的脚本、文件路径、复杂路由与认证配置仍只作抽取或产生诊断。
- 跨核心 Profile 转换要求显式的默认路由动作。无法保留规则、成员或依赖关系时，完整配置生成会失败。节点级转换仍可用原 `nodes` 和 `outbounds` 作用域。
- 附带的预设允许省略版本，让相同的纯数据骨架交由目标适配器校验。需要确定版本时仍可显式传参。`mihomoRules(version?)` 增加可选版本参数。

查看[API](api.md)、[版本矩阵](version-matrix.md)和[验收报告](implementation-report.md)。
