# xform 0.1.0 实现报告

本地验收日期为 2026-12-16。初始仓库只有 Git 元数据。已建立独立 pnpm 工作区、核心、预设、Worker 示例、CI、测试和文档。没有发布、部署或推送。

## 已实现

- 同步 TypeScript SDK，ESM、IIFE、声明、JSON 桥接。核心没有网络、文件、客户端运行控制或动态脚本执行。
- 双层 IR、按来源保存原文、字段追踪、批量解析、语义去重、重名消歧、ID 引用和循环检查。提供 strict、best-effort、节点投影、完整配置保守投影及显式 hydrate。
- URI、Base64、Mihomo、sing-box、Xray 五种节点级双向适配器。公共协议覆盖 SS、VMess、VLESS、Trojan、HTTP 和 SOCKS。另有 SSR、AnyTLS、Hysteria、Hysteria2、TUIC、WireGuard 等按目标能力映射的子集。详见[协议表](protocols.md)。
- Surge、Loon、Quantumult X 支持部分代理段。WireGuard 保留多 Peer，按明确版本生成 sing-box outbound 或 endpoint。OpenVPN 仅提取与提示。
- 提取部分组、链、规则、默认动作、DNS、入站及外部规则集。可选择来源或注入目标预设。预设包含本地监听、日志及可选 Mihomo DNS/规则。Demo 提供表单、诊断、IR、复制及 POST 接口，未启用订阅拉取。

## 实测

| 检查 | 结果 |
| --- | --- |
| pnpm 10.20.0 冻结锁文件安装 | 通过。Windows 使用 hoisted 布局。pnpm 提示忽略 esbuild 安装脚本，平台二进制实际构建成功 |
| TypeScript 5.9.3 strict、NodeNext 声明独立检查、Biome lint | 通过 |
| Node 24.15.0 测试 | 100 通过，0 失败，0 跳过。包含真实文本往返、跨格式、策略、资源上限、1500 次确定性畸形输入及运行时测试 |
| 核心配置校验 | 67/67 通过。Xray 25.6.8 为 8，Mihomo 1.19.10 为 17，sing-box 1.10.0、1.11.0、1.12.0 分别为 13、13、16 |
| IIFE | 本机 Chrome、浏览器 Web Worker、裸 QuickJS WASM 均通过转换冒烟测试 |
| ESM | Node、Bun 1.4.2 验证。workerd 2026-12-14 本地 Worker 入口测试通过 |
| 客户端 | 仅复现 v2rayN AnyTLS 输入样例并查阅部分客户端源码。未验证任何客户端完整导入流程 |

| 产物 | 原始字节 | gzip 字节 |
| --- | ---: | ---: |
| dist/index.js | 94525 | 32648 |
| dist/xform.iife.js | 95035 | 32871 |

产物目录位于 packages/core。两种 JS 均通过禁用宿主标识符的语法树检查。详细样本、依据及版本见[互操作记录](interoperability.md)。外部校验只证明这些样本被程序接受，未验证实际连接效果或协议握手。

## 尚未完成与维护重点

1. P0 的主流程已运行，但尚未覆盖所有协议组合和版本默认值。优先建立可重复的 v2rayN、v2rayNG、NekoBox、Shadowrocket 导入验证。尚未验证 Android 原生 QuickJS、iOS JavaScriptCore、Tauri、线上 Cloudflare 环境。Bun 运行不能替代 iOS 验证。
2. 尚无完整客户端和构建特性数据库。未知参数可能导致节点被拒绝。VLESS 新加密、XHTTP 方言、复杂插件、更多证书和 ECH 选项、HTTP/2、mKCP、QUIC 等需继续核对。字段来源与状态未覆盖每个嵌套叶子；没有完整的默认等价证明。
3. P1 仅实现子集。未生成 Naive、MASQUE、OpenVPN、WireGuard CONF，未展开多用户 Xray、远程 provider 或复杂平台配置。INI 仅支持简单字段，含特殊分隔符时拒绝输出。混合输入边界存在歧义时需要调用方分块。
4. 未实现通用 DNS 迁移、完整逻辑 AST、复杂策略合并及脚本等跨平台功能。现有组与规则投影范围有限。完整 profile 遇到无法表达的内容时保守拒绝。资源保护是预算与回归测试，未进行独立安全审计。
