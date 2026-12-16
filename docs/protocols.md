# 节点语义

> 本文描述 TypeScript 0.3.0 的协议支持。Rust alpha 的实际协议及字段映射以 [Rust 实现报告](rust-implementation-report.md) 为准。

| 协议 | 已映射 | 边界 |
| --- | --- | --- |
| Shadowsocks | SIP002、旧式整体 Base64、2022 明文百分号 userinfo、SIP003 插件 | sing-box 仅放行 obfs-local 和 v2ray-plugin，Mihomo 仅映射简单 obfs，Xray 不写插件。未验证全部密码套件 |
| SSR | URL-safe 链接、Mihomo 的 protocol、obfs 和参数 | 不转换为 SS |
| VMess | v2 Base64 JSON、UUID、alterId、cipher、TCP/WS/gRPC | 旧式非 JSON URI 不支持 |
| VLESS | UUID、flow、常规 none、TLS、Reality、XHTTP mode 和结构化 extra | Xray 25.9.5 及较新已列版本、最新 Mihomo 可写有限的 ML-KEM 形式。XHTTP 选项和别名会做冲突检查 |
| Trojan | 密码、TLS、SNI、ALPN、部分传输 | 不生成明文 Trojan |
| Hysteria | Mihomo 与 sing-box，整数 Mbps、两种 auth、obfs | 仅基础带宽配置 |
| Hysteria2 | 密码、端口范围、obfs、整数 Mbps、跳跃秒数 | 不能完整写回 URI 时拒绝 |
| AnyTLS | 密码、SNI、验证、空闲参数 | Mihomo 数值秒，sing-box 解析整秒、整分、整小时，输出秒字符串。URI 省略端口默认 443。历史参数仅接受明确时间单位或数量，裸时间保留并拒绝不明单位的输出。官方 URI 不写入这些参数 |
| TUIC | UUID、密码、拥塞控制、ALPN | 未覆盖旧版 token |
| HTTP(S)、SOCKS | 可选账号密码、基础 TLS、SOCKS5 | URI 不输出复杂证书设置 |
| WireGuard | 多 Peer、密钥、地址、AllowedIPs、MTU、部分 keepalive | 可生成 CONF 或三家核心的已验证子集。Mihomo 使用统一 keepalive，Xray 与 Mihomo 无法保留监听端口。DNS、脚本或缺少远端时拒绝生成 |
| OpenVPN | 多条 remote 抽取、受限的 TLS 客户端到 sing-box 的双向映射 | 单远端、内联 CA、显式 TLS 最低版本与 route-nopull，要求构建特性 |
| Naive | sing-box 原生认证、TLS、QUIC 标记 | 需要 with_naive_outbound，没有私有 URI |

WebSocket 映射自定义头及部分早期数据。URI 仅能承载单一 Host。gRPC 在 URI 与 Xray 间保留服务名、authority 与 gun/multi 模式。HTTPUpgrade 和 XHTTP 仅限目标能够表达的字段。HTTP/2、mKCP、通用 QUIC、MASQUE 和其他高级字段缺少等价映射时拒绝输出。Reality Short ID 应在 YAML 中加引号。安全字段缺失、显式 false 及 true 分别处理。证书固定与模拟指纹不互转。
