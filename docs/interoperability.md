# 真实互操作记录

> 本文记录的是 TypeScript 0.3.0 基线的真实核心检查。Rust alpha 尚未执行真实核心配置验证，见 [Rust 实现报告](rust-implementation-report.md)。

2026-12-16 在 Windows x64 上运行官方发行二进制的配置检查。以源码中的样本生成配置，进行 191 次检查，191 次接受、0 次失败。

| 核心 | 版本 | 通过 / 执行 | 样本 |
| --- | --- | ---: | --- |
| sing-box | [1.10.0](https://github.com/SagerNet/sing-box/releases/tag/v1.10.0) | 13 / 13 | vless、ws、ss、trojan、vmess、hy2、tuic、http、socks、plugin、profile、wg、hysteria |
| sing-box | [1.11.0](https://github.com/SagerNet/sing-box/releases/tag/v1.11.0) | 13 / 13 | vless、ws、ss、trojan、vmess、hy2、tuic、http、socks、plugin、profile、wg、hysteria |
| sing-box | [1.12.0](https://github.com/SagerNet/sing-box/releases/tag/v1.12.0) | 17 / 17 | vless、ws、ss、trojan、vmess、anytls、hy2、tuic、http、socks、dns、plugin、profile、timers、hop、wg、hysteria |
| sing-box | [1.13.0](https://github.com/SagerNet/sing-box/releases/tag/v1.13.0) | 17 / 17 | vless、ws、ss、trojan、vmess、anytls、hy2、tuic、http、socks、dns、plugin、profile、timers、hop、wg、hysteria |
| sing-box | [1.14.9](https://github.com/SagerNet/sing-box/releases/tag/v1.14.9) | 26 / 26 | vless、ws、ss、trojan、vmess、anytls、hy2、tuic、http、socks、wireguard、hysteria2Obfs、reality、multi、basicRoute、ech、dnsMigration、openvpn、naive、dns、plugin、profile、timers、hop、wg、hysteria |
| mihomo | [1.19.10](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.10) | 18 / 18 | vless、ws、ss、trojan、vmess、anytls、hy2、tuic、http、socks、plugin、profile、timers、hop、ssr、hysteria、rules、logical |
| mihomo | [1.19.34](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34) | 18 / 18 | vless、ws、ss、trojan、vmess、anytls、hy2、tuic、http、socks、plugin、profile、timers、hop、ssr、hysteria、rules、logical |
| mihomo | [1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) | 25 / 25 | vless、ws、ss、trojan、vmess、anytls、hy2、tuic、http、socks、wireguard、hysteria2Obfs、reality、multi、basicRoute、mihomoXhttp、encryption、plugin、profile、timers、hop、ssr、hysteria、rules、logical |
| xray | [25.6.8](https://github.com/XTLS/Xray-core/releases/tag/v25.6.8) | 9 / 9 | vless、ws、ss、trojan、vmess、http、socks、grpc、xhttp |
| xray | [25.9.5](https://github.com/XTLS/Xray-core/releases/tag/v25.9.5) | 10 / 10 | vless、ws、ss、trojan、vmess、http、socks、grpc、encryption、xhttp |
| xray | [26.10.31](https://github.com/XTLS/Xray-core/releases/tag/v26.10.31) | 10 / 10 | vless、ws、ss、trojan、vmess、http、socks、grpc、encryption、xhttp |
| xray | [26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) | 15 / 15 | vless、ws、ss、trojan、vmess、http、socks、wireguard、reality、multi、basicRoute、tlsPin、grpc、encryption、xhttp |

| 核心 | 官方命令 |
| --- | --- |
| sing-box | `sing-box check -c <sample.json>` |
| Xray | `xray run -test -config <sample.json>` |
| Mihomo | `mihomo -t -d .check/work -f <sample.yaml>` |

样本名对应 `tests/interoperability/cores/cases.js`。其中 `multi` 为多协议合并，`basicRoute` 为带明确默认动作的基础路由，`hysteria2Obfs` 为 salamander 混淆，`tlsPin` 同时携带证书摘要和校验名称。OpenVPN 与 Naive 使用二进制版本输出中的构建标记判定样本适用性。配置验收覆盖解析和构造，连通性与真实握手留待独立测试。

## 二进制摘要

| Windows x64 核心 | 下载 | 归档 SHA256 | 可执行文件 SHA256 |
| --- | --- | --- | --- |
| sing-box 1.10.0 | [官方归档](https://github.com/SagerNet/sing-box/releases/download/v1.10.0/sing-box-1.10.0-windows-amd64.zip) | 8ee3e6beaa94fb961b91c845446e3300cf0e995cb3995448da320ead88b8666b | 0da10a2f1db4fc92dd8db9c301318db457073c23f51d7cc69507f3eda142c331 |
| sing-box 1.11.0 | [官方归档](https://github.com/SagerNet/sing-box/releases/download/v1.11.0/sing-box-1.11.0-windows-amd64.zip) | f7cac29824e80f841ca904fb65ac36e29d350c7096384aaff90a295c2eb9cb7c | 30e7b29f2c3061f88516176d20d858d577588fde42ab50822ba06c6338728c95 |
| sing-box 1.12.0 | [官方归档](https://github.com/SagerNet/sing-box/releases/download/v1.12.0/sing-box-1.12.0-windows-amd64.zip) | 49a5b90b390974a87b4660308446dfd9630f60ac655f76383abbd5f0994b09b3 | f95afe87480d35d0f2a179869f8b81795a5f7c468bc721cd079e3c32430da6ba |
| sing-box 1.13.0 | [官方归档](https://github.com/SagerNet/sing-box/releases/download/v1.13.0/sing-box-1.13.0-windows-amd64.zip) | c080ac4f53f1e92fe44a5440958bfe6ff6a3db75347fe6b31afc6d6517a8d76e | f50c970f321e5942191933ae02c81673127f1564178f4ae70ed763278a061ee2 |
| sing-box 1.14.9 | [官方归档](https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-windows-amd64.zip) | 51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1 | 3b05bed4dcbfcaf2cea3de786486d8bcc0354582b104a31db67c3a7c27ff9b2c |
| mihomo 1.19.10 | [官方归档](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.10/mihomo-windows-amd64-compatible-v1.19.10.zip) | 6ae922b2ced2b5845098eac03877804e8d2a65f24fa77331af5cc54de85d97d6 | 80bd4dc6cdfdd87680cbc6e9aef3e0107ee6a530f88283d10a314c6e85717892 |
| mihomo 1.19.34 | [官方归档](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-windows-amd64-compatible-v1.19.34.zip) | cd6738d4648cc1a5f48049a1343b697ab510889d648f045c5c780fc1ab443a79 | 5a0231811a80b27477ebdee15684b41946d01afbd2114534e9a4b256125ca147 |
| mihomo 1.19.35 | [官方归档](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-compatible-v1.19.35.zip) | ef7dd4dfd66a3c0f89325b6a69a946ca0962f5419c2e35df70d64647cde5dc6a | c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27 |
| xray 25.6.8 | [官方归档](https://github.com/XTLS/Xray-core/releases/download/v25.6.8/Xray-windows-64.zip) | d27c5b986c1debed9c7eab4fa56f7dc3cd199fcb5048e7950edef9f9586a0ca6 | c0cbe83be06619989926b9078c38cc12a9ec661df63150e627bf1fa8eaf1a93f |
| xray 25.9.5 | [官方归档](https://github.com/XTLS/Xray-core/releases/download/v25.9.5/Xray-windows-64.zip) | 5c0b2cef15cd77e32657dd23e5e1c97199a62ab886ba9ff4a7220b0ee7b7f751 | 0a053d7d88e6e4cffcbfa6226e39a4f2c3de1d21b2c203a9358e189fe8328a38 |
| xray 26.10.31 | [官方归档](https://github.com/XTLS/Xray-core/releases/download/v26.10.31/Xray-windows-64.zip) | 2e04a9995a6f2ad1b28c0bb25c708ecb2695e43a1c9c7889c4b6ac2b48cf7a6a | d5b558191cccb1e92a5772b68b8cab67717b26f634b0f15153215f65ae982a7e |
| xray 26.11.9 | [官方归档](https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip) | 1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d | 1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185 |

完整报告由 `pnpm verify` 写入 `.check/interoperability-win32-x64.json`，包含具体文件、版本输出、命令、平台和每个样本的状态。此次也通过了对 sing-box 1.14.9 的显式探测。Linux x64 和 macOS ARM64 的归档摘要已固定，异平台二进制执行留待 CI。

## 客户端

v2rayNG 2.3.15、v2rayN 7.25.6、NekoBox 1.4.2 共核对六份固定源码。xform 使用合成 URI 对照解析和导出字段。客户端实际导入运行仍待验证。 [客户端证据](client-compatibility.md)
