# xform 0.2.0 第二阶段实现报告

起点为 main 的 c372525cabccfff4bfb822acda06749da8950e9d。基于现有仓库增量开发，没有改动外部应用、发布 npm、部署或推送。

## 改动和已有缺陷

| 初版行为 | 本次处理 |
| --- | --- |
| 预检允许就认为依赖存在 | pipeline 在编码和字段审计后重新计算可用图。编码失败向依赖方传播，finalize 在合并预设之后检查最终引用 |
| 节点生成就统一标记 normalized | audit 重新解码实际行并检查字段叶子，记录源和目标路径。WireGuard endpoint 独立记账。遗漏安全参数会拒绝该节点 |
| 策略错误阻断无关节点 | 按 scope 区分策略诊断和必要依赖，保留 excluded-by-scope |
| 去重依赖文档 ID 并丢弃重复来源 | semantic 对依赖链自底向上编号，保留 provenance，无法理解的扩展不合并 |
| 版本数组和空客户端表 | 版本比较、生命周期、字段类型、构建标记、核心组合和客户端版本证据分离。新增 Xray 25.9.5 |
| 公共类型过宽、仅文本有限制 | ir/layers 判别联合，boundary 检查 IR、目标、选项、Hydrate 与预算，输出长度有限制 |
| 仅有基础文本往返测试 | 新增 compareSemantics、roundtrip、getCapabilities、getSupportedFormats、getSupportedProtocols 和 emitFragments |
| 校验脚本绑定 Windows | 固定三平台归档 URL 与摘要，增加独立定期和手动 CI、NodeNext 声明及裸引擎测试 |

扩展 AnyTLS 显式时长、XHTTP 复合选项和冲突处理、gRPC authority 和模式、VLESS 版本门控、Trojan 三种 INI 写法及 WireGuard CONF 双向。OpenVPN 仅做结构化提取，内嵌内容不再当作独立 remote。Mihomo 逻辑表达式保留嵌套顺序，跨核心不确定时拒绝。Worker 本地示例增加字段报告，未更新线上版本。

## 验收结果

- 冻结安装、TypeScript strict、Biome lint、NodeNext 声明检查、ESM、IIFE 和禁用宿主标识符审查通过。Windows 使用 npx 调用 pnpm 10.20.0。npm 对 pnpm 专用的 node-linker 设置发出提示。
- Node 24.15.0 共 123 项通过，0 失败、0 跳过。保留原有 100 项，新增 23 项。原语义测试排除新增来源元数据，重复链的期望按修复后的行为更新。
- 回归涵盖编码器异常、TLS 故意漏写、未知扩展、字段路径、版本、时间溢出、嵌套逻辑规则、多 Peer、作用域、恶意对象和 Hydrate 引用。保留 1500 次畸形文本测试，另做 300 轮结构化输入组合测试。
- [真实核心检查](interoperability.md) 在 Windows x64 上 79/79 通过。sing-box 1.10.0、1.11.0、1.12.0 分别为 13、13、16 项，Mihomo 1.19.10 为 18 项，Xray 25.6.8、25.9.5 分别为 9、10 项。只确认配置接受情况，未执行网络握手。
- [客户端证据](client-compatibility.md) 为 v2rayNG 2.3.15、v2rayN 7.25.6、NekoBox 1.4.2 共六份固定源码哈希核对。**实际执行第三方客户端导入验证为 0 项**，不可标为 runtime-verified。
- Node、Chrome、Web Worker、QuickJS WASM 测试通过。Bun ESM 往返返回 normalized-equivalent。本地 workerd 2026-12-14 测试通过。Linux x64、macOS ARM64 共 12 个归档摘要通过，异平台程序及远端 CI 未运行。

| 产物 | 初版字节 | 当前字节 | 增量 | 当前 gzip |
| --- | ---: | ---: | ---: | ---: |
| ESM | 94525 | 126866 | +32341 | 42976 |
| IIFE | 95035 | 127388 | +32353 | 43195 |

## 接入建议与未完成部分

可以在下游试接明确覆盖的节点提取、转换和出站生成，接入方应固定目标版本并在保存前检查 diagnostics 和 roundtrip。原 API 保留，联合类型收紧，见[迁移说明](migration.md)。不建议将输出直接替换未经审核的生产完整配置。

1. 能力库仍为有限规则和样本。未覆盖全部默认值、未知字段同格式安全回写、所有客户端组合或协议方言。复合字段的路径可能只能追到共享父项，未获证据的字段保留 unknown。字段审计依赖同一库的解码器，仍需独立导入测试。
2. 未实现 OpenVPN 输出、Naive、MASQUE、Stash、Egern、Surfboard、Shadowrocket 独立适配器，尚无通用 DNS 迁移、外部 provider 合并或复杂规则跨核心等价转换。未验证 Android 原生 QuickJS、iOS JavaScriptCore、Tauri。
3. 资源限制是结构预算和输出上限，不能替代宿主整体内存限制。拒绝危险指令、循环与访问器，不加载用户配置中的资源。IR、输出及原始数据仍含凭证，禁止写入公共日志。未做独立安全审计。
