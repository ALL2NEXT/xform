# 能力判断

1. adapters 的 capabilities 描述协议和传输集合。check 继续筛选具体字段和组合。WireGuard 使用独立 endpoint 投影。
2. coreCapabilities 列出参与本次验证的精确版本。指定核心后，在已验证基础形状之外保守返回 CORE_CAPABILITY_UNKNOWN。指定未知补丁版本也不会自动套用最近版本。
3. clientCapabilities 目前为空。传 client 会产生 CLIENT_CAPABILITY_UNKNOWN。没有从网络核心能力推断客户端支持。

| 功能 | sing-box 1.10.0 | 1.11.0 | 1.12.0 |
| --- | --- | --- | --- |
| WireGuard | legacy outbound | endpoint | endpoint |
| AnyTLS | 拒绝 | 拒绝 | 基础配置及时间样本通过 |
| Hysteria2 跳跃 | 拒绝 | 拒绝 | 范围样本通过 |
| DNS 迁移 | 不自动转换 | 不自动转换 | 不自动转换 |

Mihomo v1.19.10 和 Xray v25.6.8 的覆盖见互操作记录。features 无完整编译特性数据库。OpenVPN endpoint、VLESS 新加密、更多 ECH 和指纹组合、弃用时间线未核实，不推断可用。核心检查通过的进阶样本也可能在 SDK 内保留 unknown，因为核心接受语法不足以证明该类字段全部可用。

Profile 只对 select 和少量按序域名及默认动作提供跨格式映射。其他组、规则集、逻辑条件、DNS 和入站不能保证等价时拒绝完整输出。配置如有分流要求，请检查 profile 范围的结果，不要直接将节点列表用于替换运行配置。
