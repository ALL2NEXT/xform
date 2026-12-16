# 核心版本与迁移边界

> 本文中的核心版本规则属于 TypeScript 0.3.0 基线。Rust alpha 不宣称已验证任何核心版本，见 [Rust 实现报告](rust-implementation-report.md)。

2026-12-16 查询官方 latest release。省略 `TargetSpec.core` 时使用下表的固定默认值。显式版本继续支持已测历史结构。

| 核心 | 固定默认 | 已重新运行的代表版本 |
| --- | --- | --- |
| sing-box | [1.14.9](https://github.com/SagerNet/sing-box/releases/tag/v1.14.9) | 1.10.0、1.11.0、1.12.0、1.13.0 |
| Mihomo | [1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) | 1.19.10、1.19.34 |
| Xray-core | [26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | 25.6.8、25.9.5、26.10.31 |

精确版本列表由 [cores/versions.ts](../packages/core/src/capabilities/cores/versions.ts) 导出。通用字段规则可推算至相邻版本；配置检查证据只覆盖[互操作报告](interoperability.md)的版本和样本。

## sing-box

- 1.10 的 WireGuard 使用 legacy outbound。1.11 开始以 Endpoint 为写出目标，1.13 移除 outbound。读端仍保留两种结构，并拒绝旧结构无法承载的监听端口和分 Peer keepalive。 [官方迁移说明](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/migration.md#migrate-wireguard-outbound-to-endpoint) · [Endpoint 字段](https://github.com/SagerNet/sing-box/blob/v1.14.9/option/wireguard.go)
- 1.11 起可写入显式 `action: route`。1.12 起支持新 DNS server 类型、AnyTLS 整数秒语义及 Hysteria2 跳跃参数。1.14 移除 legacy DNS server。仅迁移本地 DNS 或带显式 detour 的 IP UDP/TCP，遇到隐式拨号、域名解析器或复杂 DNS 动作时报告损失。 [迁移说明](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/migration.md) · [UDP 拨号差异](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/dns/server/udp.md) · [DNS 源码](https://github.com/SagerNet/sing-box/blob/v1.14.9/option/dns.go)
- 1.14.9 的官方 Windows 包验证了 TLS、uTLS、Reality、ECH、AnyTLS 和 Hysteria2 混淆样本。OpenVPN 写入限制为单远端、有内联 CA、显式 TLS 最低版本、AEAD 密码套件和 `route-nopull` 的客户端，并要求 `with_openvpn` 和 `with_gvisor`。Naive 原生出站要求 `with_naive_outbound`，Windows 与 Linux purego 包还需要归档内的 Cronet。 [TLS 字段](https://github.com/SagerNet/sing-box/blob/v1.14.9/option/tls.go) · [OpenVPN 构建](https://github.com/SagerNet/sing-box/blob/v1.14.9/include/openvpn_stub.go) · [Naive 平台条件](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/outbound/naive.md)

## Xray-core

- 25.6.8 保留嵌套 VLESS；25.9.5 验证了有限的 ML-KEM 加密格式。26.10.31、26.11.9 可读旧结构并生成扁平配置。新版核心拒绝公网明文 VLESS；SDK 保留可证实的本地明文子集，并拒绝替用户添加 TLS 或切换路由。 [25.9.5 VLESS](https://github.com/XTLS/Xray-core/blob/v25.9.5/infra/conf/vless.go) · [26.11.9 VLESS](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/vless.go) · [出站检查](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go)
- 26.2.6 为 `allowInsecure: true` 引入日期限制。26.10.31 和 26.11.9 的源码直接拒绝该值，SDK 对受限制版本作确定性拒绝。保留显式 false，独立映射 `pinnedPeerCertSha256`、`verifyPeerCertByName` 和 Reality 的 `password` 别名。无明确依据时拒绝跨核心转换证书字段。 [26.2.6 发行说明](https://github.com/XTLS/Xray-core/releases/tag/v26.2.6) · [TLS/Reality 源码](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_security.go)
- 26.11.9 验证了 TLS WS、gRPC multi/authority、XHTTP、Reality Vision、WireGuard 和基本路由。上游还有 Hysteria、MASQUE、XDrive、其他连接参数及复杂 balancer 配置，本次未建立这些组合的可逆映射。 [传输注册](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go) · [MASQUE 源码](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/masque.go) · [路由配置](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/router.go)

## Mihomo

- 保留 1.19.10 的 AnyTLS 数值秒、Hysteria2 跳跃和逻辑规则。当前版本增加 WireGuard 多 Peer、VLESS XHTTP 的 path/host/mode 及有限的 ML-KEM 加密。WireGuard 的全局 keepalive 只用于 Peer 值一致的情况。 [AnyTLS](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/outbound/anytls.go) · [WireGuard](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/outbound/wireguard.go) · [VLESS](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/outbound/vless.go)
- 1.19.35 的 XHTTP 接收窗口、复用、高级数据位置字段及 AmneziaWG 专属结构留待独立映射与验证。策略组支持经过校验的本地成员，外部 provider 仍需宿主处理。 [1.19.35 变更](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35)

持续维护通过 `pnpm releases` 获取上游稳定 release 和迁移链接。手动探测生成单独报告，默认目标和支持清单由维护者在验证后更新。
