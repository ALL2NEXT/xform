# DocumentIR v1

正式类型由 packages/core/src/ir.ts 和 formats/wireguard.ts 声明，构建后从包入口导出。IR 是 SDK 内部数据接口。

| 成员 | 约束 |
| --- | --- |
| sources | 按输入顺序保存 id、原文和识别到的格式 |
| nodes | kind 区分 proxy、endpoint、opaque。protocol 再区分协议专有字段 |
| profiles | 每份原生文档的 nodeIds、groups、rules、ruleSets、defaultRoute、dns、inbounds、extensions |
| diagnostics | 解析与引用阶段的问题 |
| duplicateNodes | 显式去重移除的节点数 |

相同输入顺序下 ID 确定。编辑 name 后保留 id，dependencies、members、action、defaultRoute 都引用 ID。内置动作使用 @DIRECT 和 @REJECT。无法解析的引用以 ? 标识并报错。插入、重排输入可能改变 ID，不适合作为持久数据库键。

ProxyNodeIR 的 transport 保存 kind、path、headers、serviceName、earlyData、mode、extra 等。security.kind 为 none、tls 或 reality。insecure 是可选布尔值，alpn 保持顺序，shortId 是字符串。fingerprint 表示客户端模拟，pin 表示证书固定，certificates 表示内联证书。时间使用秒，速率使用 Mbps，跳跃范围使用十进制端口或以冒号连接的起止端口。

raw 和 origins 含原始值、来源、路径、字段及映射规则。部分复合字段只能追到父对象，WireGuard 和传统分享链接的追踪粒度较粗。未知协议保留 raw，WireGuard 保留接口与 peers，OpenVPN 保留 remote 行和整份原文。序列化不会靠回放原文恢复被丢弃字段。
