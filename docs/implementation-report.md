# xform 0.3.0 实现与验收报告

本报告只记录保留在仓库中的 TypeScript 0.3.0 基线，不描述当前 Rust 迁移版。Rust 状态与验证范围见 [Rust 实现报告](rust-implementation-report.md)。

基线为 `45e7415961e9ac6d315a63c0b5a415a1194f9b7f`。0.3.0 的代码与验证均在当前工作区完成。

## 架构

[重构前审计](refactor-audit.md) 记录原 29 个模块、101 条依赖和 1 个类型循环组件。[架构说明](architecture.md) 包含目录对照、模块依赖图以及增加格式、协议和核心版本的流程。

本次架构检查覆盖 116 个 TypeScript 模块和 534 条内部依赖，**循环 0、非法跨层 0、跨格式违规 0**。也验证了检查器能识别临时样本中的非法方向、Node 模块和循环。引擎按适配器能力分派节点、Endpoint 和 Profile。失败节点先退出实际依赖图，再组装策略和 Hydrate，序列化输出另受预算限制。字段回读、IR 语义比较和实际文本往返继续独立执行；策略比较纳入规则 AST 与引用。

## 兼容性

默认版本已固定为 **sing-box 1.14.9、Mihomo 1.19.35、Xray-core 26.11.9**。历史结构继续由原生适配器生成。未验证的补丁、新编译选项和客户端组合可通过诊断辨识。 [版本矩阵](version-matrix.md)

Windows x64 调用 **12 个固定发行版，共 191 项配置检查全部通过**。最新三家覆盖 WireGuard、常用节点、TLS/Reality 和基础路由。额外样本包括 sing-box 旧 DNS 迁移、ECH、OpenVPN 与 Naive，Mihomo XHTTP 和 VLESS Encryption，以及 Xray XHTTP、gRPC、证书摘要与验证名称。样本、命令、摘要和证据边界见[真实互操作记录](interoperability.md)。

新版 Xray 的公网明文 VLESS、`allowInsecure: true`，以及 sing-box 旧 DNS 的隐式拨号差异都有相应拒绝或迁移规则。OpenVPN 的生成限于具备相应构建特性的单远端 TLS 客户端。MASQUE、XDrive、全量高级配置、外部 provider 以及其他客户端方言尚未实现。

## 质量

- 0.2.0 的 **123 项回归全部保留**并按功能迁移。新增 16 项，覆盖默认版本、Xray 安全限制、VPN 回读、端点失败传播、DNS 迁移、规则比较和 JavaScriptCore 等。Windows 本次 **139 项通过，0 失败，0 跳过**。
- 冻结依赖安装、TypeScript strict、Biome、架构检查、ESM、IIFE、NodeNext 公共声明及宿主标识符检查通过。包清单校验覆盖 ESM、IIFE、声明与许可证。运行验证通过 Node 24.15.0、Bun、Chromium、Web Worker、WebKit JavaScriptCore、QuickJS WASM 和本地 workerd。
- v2rayNG、v2rayN、NekoBox 的六份固定源码哈希通过。客户端实际导入、移动端原生运行、真实隧道和握手、Linux 与 macOS 二进制执行仍待验证。跨 OS 工作流已配置。 [客户端证据](client-compatibility.md)
- 公共包入口和 `schemaVersion: 1` 保持兼容，新增的模型字段均为可选。默认版本变化及旧目标选法见[迁移说明](migration.md)。完整配置继续受结构、敏感字段和引用检查约束，扩展能力均由显式支持范围约束。

| 产物 | 0.2.0 原始 / gzip 字节 | 0.3.0 原始 / gzip 字节 | 原始增量 |
| --- | ---: | ---: | ---: |
| ESM | 126,866 / 42,976 | 156,842 / 50,988 | +29,976 |
| IIFE | 127,388 / 43,195 | 157,368 / 51,203 | +29,980 |

直接运行依赖为 `js-yaml`，原生运行依赖为 0。体积增长来自文档适配器、核心版本分支、字段和输出校验、新增 Endpoint 及协议语义。

| 基准 | 0.2.0 | 0.3.0 |
| --- | ---: | ---: |
| 单条 URI 解析 | 0.031 ms | 0.028 ms |
| 单条 URI 转 Mihomo | 0.129 ms | 0.106 ms |
| 1,000 条 URI 转 sing-box | 76.660 ms | 58.928 ms |

以上是同机 Node 24.15.0 的五组中位数，每项在计时前预热。复现见[开发说明](development.md)。
