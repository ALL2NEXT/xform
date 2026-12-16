# 架构

```text
parseBatch → scan → adapter.decode → DocumentIR → resolve → merge
                                         ↓
encode ← serialize ← adapter.encode ← check / validate
  ↓
ConversionResult
```

扫描器负责外层文本边界、结构解析和订阅解包。JSON 扫描跳过带转义的字符串，YAML 经 js-yaml 解析。先限制原始输入，再限制别名展开、解包结果和图遍历。每个来源分配独立 ID，引用先在单个块内解析，再跨来源消歧。只有显式 deduplicate 才合并连接语义相等的代理。

节点适配器位于 packages/core/src/formats。Reader 记录消费过的字段，未消费字段保留在 extensions。Mihomo 和 sing-box 共享协议参数处理，Xray 使用独立嵌套读取器。WireGuard 有独立的版本投影。注册表描述节点范围，扫描和策略投影由 scanner、profiles、pipeline 协调。增加新文档容器时还须扩展扫描和序列化分支。

验证先检查端口、传输、安全组合及引用图，然后按目标筛选。缺少必要依赖时递归排除依赖方。Profile 输出遇到错误时整体拒绝。最后根据明确的 hydrate 合并骨架，禁止覆盖节点数组。

核心不读取预设或应用代码。presets 导出纯对象工厂。Worker 使用构建好的 ESM，负责 HTTP、界面、复制和额外请求大小限制。测试脚本只对合成样本调用外部核心。
