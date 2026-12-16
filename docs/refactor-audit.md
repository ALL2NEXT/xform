# 0.3.0 重构前审计

> 本文是 TypeScript 0.3.0 重构前的审计记录，不是 Rust workspace 的结构审计。Rust 模块边界见 [Rust 架构](rust-architecture.md)。

基线为 `45e7415961e9ac6d315a63c0b5a415a1194f9b7f`。本地和远端 `main` 在同一提交。Windows x64、Node 24.15.0 上锁定依赖安装、TypeScript strict、Biome、构建和 123 项原有测试通过。既有六个核心版本的官方配置检查通过。发布包直接依赖为 `js-yaml`，原生运行依赖为零。

| 产物 | 字节 | gzip 字节 |
| --- | ---: | ---: |
| ESM | 126,866 | 42,976 |
| IIFE | 127,388 | 43,195 |

基线 TypeScript AST 包含 29 个模块、101 条文件或外部包依赖。把类型引用和重导出计入后，有 1 个循环组件 `ir.ts ↔ ir/layers.ts`。两条边均为类型声明或类型重导出，运行时无循环组件。下图按职责汇总实际导入边。

```mermaid
graph TD
  Entry[index] --> Parse[parse / scanner]
  Entry --> Pipe[pipeline / roundtrip]
  Entry --> Cap[capabilities / rules / core]
  Pipe --> Parse
  Pipe --> Cap
  Pipe --> Final[finalize]
  Pipe --> Audit[audit / semantic]
  Parse --> Audit
  Parse --> Profile[profiles / rule AST]
  Cap --> Reg[registry]
  Audit --> Reg
  Parse --> Reg
  Pipe --> Reg
  Reg --> Fmt[native / Xray / URI / INI]
  Parse --> VPN[WireGuard / OpenVPN]
  Pipe --> VPN
  Audit --> VPN
  Parse --> Fmt
  Profile --> Fmt
  Profile --> Audit
  Fmt --> Audit
  Cap --> Boundary[boundary]
  Final --> Boundary
  Boundary --> IR[ir]
  Fmt --> IR
  VPN --> IR
  IR -. types .-> Layers[ir/layers]
  Layers -. types .-> IR
```

| 模块 | 职责与问题 |
| --- | --- |
| `ir.ts`, `ir/layers.ts`, `boundary.ts` | IR、API 选项、诊断和值转换集中在同一入口。底层类型经由模型入口形成类型循环。运行时边界已有键名、访问器、资源预算检查，需要保留。 |
| `parse.ts`, `scanner.ts`, `registry.ts` | 扫描器自行判断 JSON、INI、VPN 文档。注册表适配单个代理节点。VPN、sing-box 策略组与节点列表的处理绕开适配器。Base64 和 URI 的分派分布于多处。 |
| `native.ts`, `native-output.ts`, `reader.ts`, `xray.ts` | Mihomo 与 sing-box 使用布尔值切换字段名、TLS 层和计时单位。Xray 节点映射已独立，出站依赖由流水线写入。 |
| `uri.ts`, `ssr.ts`, `dialects.ts` | 代理 URI 的 authority、查询参数、传输、协议字段、VMess JSON 和客户端方言集中在一个入口。SSR 已独立。方言为 JSON 等价判断依赖语义验证。 |
| `wireguard.ts`, `openvpn.ts` | WireGuard CONF、sing-box 两种原生结构和版本白名单共置。OpenVPN 能抽取配置及活动指令并产生诊断。 |
| `pipeline.ts` | 585 行，同时执行能力判断、Endpoint 分支、依赖重写、字段审计、核心专属策略拼装、Hydrate、序列化和结果整理。Endpoint 先行路径可以绕开普通节点的失败集合。 |
| `profiles.ts`, `finalize.ts` | Profile 提取识别具体核心字段。去重和引用重建可独立。最终校验混用三家结构和 DNS 版本表达式，新增字段会同时牵涉引擎与校验器。 |
| `capabilities.ts`, `capabilities/` | 格式支持、核心版本规则和客户端导入证据共用节点注册表。sing-box 的代表版本、WireGuard 与 DNS 迁移判断缺少统一来源。 |
| `audit.ts`, `semantic.ts`, `roundtrip.ts` | 字段审计硬编码 WireGuard 解码器，语义快照只采集规则的文本字段，遗漏显式 AST。环形入口已重新解析序列化文本。 |
| `tests/`, `scripts/`, `.github/` | 回归、语义、运行时、核心与客户端样本已有覆盖。部分测试按开发阶段命名。核心脚本校验固定摘要，现有样本覆盖六个历史版本。没有架构约束。 |
