# 格式和边界

> 本文描述 TypeScript 0.3.0 格式检测和输出范围。Rust alpha 的适配器覆盖以 [Rust 实现报告](rust-implementation-report.md) 为准。

| 输入 | 检测和处理 |
| --- | --- |
| uri | 核对 scheme 和 authority，支持括号 IPv6、百分号编码、带说明文字的常见链接 |
| base64 | 标准或 URL-safe 字母表，可省略末尾填充，按预算递归解包 |
| mihomo | proxies 数组，YAML 支持引用、合并键、多行标量及显式文档分隔符 |
| sing-box | outbounds 中的 type，或 endpoints 数组 |
| xray | outbounds 中的 protocol，仅映射单服务器和单用户 |
| surge / loon | [Proxy]。ss 和 Shadowsocks 可区分二者，只有 HTTP 时传入 options.format |
| quantumult-x | [server_local]。tls-verification 按反向布尔映射到 insecure |
| wireguard | [Interface] 与多个 [Peer]，可双向生成单接口、多 Peer、有远端地址的客户端子集 |
| openvpn | client、remote、dev tun 或内联 CA 等特征；完整保留原始输入，支持受限的 TLS 客户端写出 |

混合扫描跳过以 #、; 或 // 开头的注释，识别独立行的 Base64 和普通链接。未匹配的独立文本行产生歧义诊断。混合输入支持 BOM、换行规范化、相邻 JSON 对象、显式分隔的 YAML 文档和多条 URI。连续重复 proxies 键未显式分块时拒绝猜测。INI、CONF 和 OVPN 按完整来源处理。复杂嵌套、注释内链接、跨行 Base64 与非订阅文本拼接不保证可靠识别，优先传入 parseBatch。

格式注册表分派文档及 Endpoint，Base64 解包使用同一 URI 编解码器。三种 INI 的写入只产生代理段。已补充 Trojan，Loon 使用位置密码和 tls-name，Quantumult X 对 tls-verification 取反。支持基本 SS 和 HTTP，Surge、Quantumult X 还支持部分 HTTPS。拒绝不能安全转义的字段。脚本、重写、MITM 等其余段仅作为 profile 扩展保留。未实现外部资源下载。
