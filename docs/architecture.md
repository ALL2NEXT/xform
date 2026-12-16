# 架构

> 本文描述 TypeScript 0.3.0 的目录和流水线。Rust workspace 的实际模块边界见 [Rust 架构](rust-architecture.md)，当前验证范围见 [Rust 实现报告](rust-implementation-report.md)。

xform 是纯计算的 All2All SDK。输入适配器解码到 `DocumentIR`，输出适配器分别从 `NodeIR` 和 `ProfileIR` 生成目标。URI、JSON、YAML、INI 和 VPN 配置都走同一套分派。

| 0.2.0 的位置 | 0.3.0 的位置和职责 |
| --- | --- |
| `index.ts`、`parse.ts` 的公共入口 | `api/` 校验参数、调用服务、导出类型和结果 |
| `scanner.ts`、`parse.ts`、`pipeline.ts` | `engine/input/` 扫描、检测、解包；`engine/` 解码、规划、编码、组装 |
| `ir.ts`、`ir/layers.ts` | `model/` 声明节点、协议、VPN、传输、安全、来源和策略 |
| `registry.ts`、`native*.ts`、`uri.ts` | `formats/` 保存契约、注册表、每个原生格式的实现和 URI 协议模块 |
| `profiles.ts` | `transforms/` 负责引用解析、去重、消歧和 Profile 仲裁；策略映射在各适配器 |
| `boundary.ts`、`finalize.ts`、`audit.ts`、`semantic.ts` | `validation/` 负责公共对象边界、依赖完整性、字段审计与语义比较；最终配置校验在各适配器 |
| `capabilities.ts`、`capabilities/rules.ts` | `capabilities/formats/`、`cores/`、`clients/` 分别维护格式、核心与客户端证据 |
| `ir.ts` 的结果、诊断和值处理 | `diagnostics/` 提供诊断和统计类型，`codecs/` 处理通用文本和对象 |

```mermaid
graph TD
  API[api] --> ENGINE[engine]
  API --> VALID[validation]
  ENGINE --> REG[formats registry / contract]
  ENGINE --> TRANS[transforms]
  ENGINE --> VALID
  ENGINE --> CAPS[capabilities]
  REG --> ADAPTERS[format adapters]
  ADAPTERS --> CAPS
  ADAPTERS --> VALID
  TRANS --> VALID
  ADAPTERS --> LOW[model / codecs / diagnostics]
  VALID --> LOW
  CAPS --> LOW
```

```text
文本 → 扫描和解包 → 检测 → 适配器解码 → DocumentIR
     → 引用解析和语义去重 → 目标能力检查和转换计划
     → 适配器编码 → 逐行回读和字段审计 → 重新计算实际依赖图
     → 组装 Profile → Hydrate → 产物校验 → 序列化与输出预算
```

`formats/contract.ts` 支持文档和文本检测、代理行与 Endpoint 的编解码、可选的 Profile 读写、组装和产物检查。Base64 作为扫描和写出阶段的包装，公共 `base64` 标识继续可用。独立 WireGuard、OpenVPN 和原生核心中的同协议端点共用 IR 和验证。三家核心各有节点读写器、Profile 和最终校验。URI 的 VMess JSON、SSR、Shadowsocks、VLESS、TUIC、Hysteria2 等逻辑位于各自协议模块，authority、query 和客户端参数方言共用。

编码和回读成功的行才进入实际依赖图。代理组保留完整成员语义，缺少必要成员时整组失效。跨核心投影带规则的 Profile 需要显式默认动作。节点作用域可以继续输出与失败节点无关的行，严格模式拒绝警告或错误，完整配置在策略错误时整体拒绝。Hydrate 只能显式传入骨架，最终检查仍会校验注入的标签、引用、监听及 DNS 等受支持字段。

`roundtrip` 重新解析真实输出文本，比较连接、顺序、引用、结构化规则及未知字段。真实核心的配置检查由开发脚本单独执行。

新增格式时在 `formats/` 实现所需契约，在格式注册表、能力表和公共 `FormatId` 注册，补充测试和文档。常见格式可复用 JSON、YAML、结构安全和引用校验。新增 URI 协议时增加对应的协议模块，注册 scheme 和编码分派，并补充该格式的字段能力。只有新增公共语义时才扩展模型。

新增核心版本时，先固定官方 release、源码及二进制摘要，确认结构迁移边界。版本差异使用 `capabilities/cores/` 的事实，由对应适配器执行字段或结构调整。验证通过后更新 `cores/versions.ts` 和样本。SDK 只读取内置清单。

`pnpm architecture` 检查直接依赖、动态导入、重导出及类型依赖。模块循环、非法跨层和适配器互相导入会导致 CI 失败。核心构建同时检查产物中的宿主标识符。基线见[重构前审计](refactor-audit.md)。
