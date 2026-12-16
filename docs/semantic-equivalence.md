# 语义比较

> 本文记录 TypeScript 0.3.0 的语义比较和往返行为。Rust alpha 的实际验证范围见 [Rust 实现报告](rust-implementation-report.md)。

compareSemantics(before, after, options?) 接收两份 DocumentIR，默认比较节点和策略。传 scope 为 nodes 或 outbounds 可排除独立策略，保留拨号依赖。ignoreNames 默认 true。比较按文档内的相对节点与组位置重新映射 ID，保留顺序。节点重排不保证等价，尤其是默认首出站会改变的配置。

- equivalent 表示已检查的各维度一致。
- normalized-equivalent 表示消除 ID、默认值、显示名称或表示差异后相等。VLESS 缺省 encryption 与 none 归一，SOCKS 缺省按 5 处理。WireGuard 地址和单个 Peer 内的 allowed 按集合比较，Peer 顺序、ALPN、路由和代理组顺序保留。
- different 表示存在确定的字段差异。differences 返回路径和种类，最多 256 个差异，不回显认证值。
- indeterminate 表示存在未知扩展、不透明协议、未完成解析，或无法生成可重读的文本。

roundtrip 先解析、编码，再把 output 作为新输入按目标格式读取。before 和 after 都可能含凭证。conversion.status 描述生成，顶层 status 描述比较。结果为 different 时追加 ROUNDTRIP_MISMATCH。若显式注入预设，策略差异是真实存在的。

普通 convert 只回读编码器生成的行并对照已知语义叶子，保留可证实的字段路径。它不执行完整文本往返，也不能证明远端实现真的使用了该字段。
