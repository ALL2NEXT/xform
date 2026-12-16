# 从 0.1.0 迁移到 0.2.0

- schemaVersion 保持 1。新增属性为可选来源信息、条件表达式和字段映射。已有入口保留，旧 IR 应先 validate，再重新 encode。传入未知 schemaVersion 会失败。
- Security 和 Transport 现在是严格联合类型的别名。请先按 kind 缩小类型，避免把 Reality publicKey 写入普通 TLS 或把 serviceName 写入 TCP。以前用宽泛字符串动态构造对象的代码需要调整。
- deduplicate 仍默认关闭。开启后等价拨号链可以跨来源合并，duplicateNodes 可能增长。旧回归中相同的两组 A、B→A 现在共去掉两条重复节点，检查第二条保留节点的 detour。原始名称请从 provenance 获取。
- strict 的 nodes 范围允许排除无关策略错误。必要拨号引用仍会检查。未知安全字段、含活动指令的骨架、非回环监听以及不支持的 Hydrate 键会被拒绝。
- 不再依赖所有成功节点一律 normalized。读取 fields 中的实际状态、路径和 diagnostics。可选 source.version 与 target.core.version 一致时才考虑回写白名单 DNS 和入站。
- 新增 output 预算和公共对象检查。使用普通数据对象，不传类实例、访问器或循环引用。预设和核心包版本均为 0.2.0，未发布。
