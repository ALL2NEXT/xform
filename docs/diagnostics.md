# 诊断与损失

> 本文记录 TypeScript 0.3.0 的完整诊断清单。Rust alpha 的实际诊断枚举与限制见 [Rust 架构](rust-architecture.md) 和 [Rust 实现报告](rust-implementation-report.md)。

结果包含 status、可空 output、nodes、extractedProfiles、diagnostics、fields 和 statistics。complete 表示所请求的投影未遇到已知错误或警告。partial 表示仅部分成功或兼容性未知，failed 表示无输出。统计分别记录原始节点、结构有效节点、实际发出、跳过及去重数量。

| code | 处理建议 |
| --- | --- |
| FORMAT_UNKNOWN / FORMAT_AMBIGUOUS | 指定输入格式或拆分来源 |
| DECODE_LIMIT_EXCEEDED | 检查输入体积、嵌套和别名，分批处理 |
| INVALID_FIELD / FIELD_CONFLICT | 检查类型、重复参数、冲突别名及预设覆盖 |
| PROTOCOL_UNSUPPORTED / TRANSPORT_UNSUPPORTED | 更换支持该组合的格式 |
| SECURITY_SEMANTIC_LOSS | 目标无法保留安全设置，当前节点禁止导出 |
| FIELD_UNREPRESENTABLE | 查看 fieldPath 及原始 extensions |
| REFERENCE_DANGLING / DEPENDENCY_CYCLE / GROUP_EMPTY | 修复关系或补充成员，不自动回退 |
| PROFILE_LOSS | 检查 status 是否为 excluded-by-scope |
| VERSION_UNSUPPORTED | 指定版本未开放该投影 |
| CORE_BUILD_FEATURE_REQUIRED | 用 core.features 声明实际核心构建包含的必要特性 |
| CORE_CAPABILITY_UNKNOWN / CLIENT_CAPABILITY_UNKNOWN | 尚无足够验证依据 |
| RESOURCE_REQUIRED | 存在外部资源或脚本引用，核心不会执行 |
| ROUNDTRIP_MISMATCH | 真实文本重新解析后语义不同，查看 differences |
| PRESET_ADDED | 记录每个注入的顶层键 |

诊断使用固定消息，stage 表示阶段，fieldPath 表示字段；来源、节点和目标在适用时提供。fields 记录映射和失败状态，每条记录可含 sourcePath、outputPath、mapping 和 rule。preserved 表示回读值及可追踪表示一致，normalized 表示确认了语义和目标位置，未证明的隐式值为 unknown。generated-by-preset 标识显式补全，关联丢失或被拒绝的节点不报告字段成功。缺少独立路径的复合字段只追踪父项。unknown 与 lossy 为警告，strict 拒绝输出。主动范围排除是信息。详细原值仅在 IR 中查阅。请把目标名称和配置键视为元数据，不要在其中填入凭证。
