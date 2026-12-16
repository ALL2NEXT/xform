# 互操作记录

所有核心实际运行环境为 Windows amd64，只运行离线配置检查。scripts/verify.js 每次从虚构输入生成文本，连同指定预设写到 .check/work，再检查退出码。样本与缺省参数均见脚本。

| 程序 | 版本 | 通过 | 样本 |
| --- | --- | ---: | --- |
| Xray run -test | 25.6.8 | 9 | 公共七项、XHTTP、gRPC |
| Xray run -test | 25.9.5 | 10 | 同上及 ML-KEM VLESS Encryption |
| Mihomo -t | 1.19.10 | 18 | 公共七项、AnyTLS、HY2、TUIC、插件、组和规则、时间、端口跳跃、SSR、Hysteria、DNS 预设、逻辑规则 |
| sing-box check | 1.10.0 | 13 | 公共七项、HY2、TUIC、插件、组和规则、WireGuard outbound、Hysteria |
| sing-box check | 1.11.0 | 13 | 同上，WireGuard 改为 endpoint |
| sing-box check | 1.12.0 | 16 | 1.11 样本加 AnyTLS、时间和跳跃 |

公共七项为 VLESS TCP、VLESS WS+TLS、SS、Trojan、VMess、HTTP、SOCKS。校验不覆盖实际握手、路由结果、所有字段是否被读取或服务端可用性。WireGuard 使用合成密钥和文档保留地址。没有运行代理服务。

## 复现记录

scripts/binaries.js 固定上游仓库、发布标签、平台和包名，scripts/sha256.json 保存 18 个归档的 SHA256。Windows x64 实际执行 79 次，Linux x64 和 macOS ARM64 各下载并校验 6 份归档，未在本机执行异平台程序。归档摘要是首次下载后的复现基线，不等同独立签名认证。

- sing-box 使用 `sing-box check -c FILE`，发行源为 [SagerNet](https://github.com/SagerNet/sing-box/releases)。
- Xray 使用 `xray run -test -config FILE`，发行源为 [XTLS](https://github.com/XTLS/Xray-core/releases)。
- Mihomo 使用 `mihomo -t -d WORKDIR -f FILE`，发行源为 [MetaCubeX](https://github.com/MetaCubeX/mihomo/releases)。

## 一手资料

- [SIP002](https://shadowsocks.org/doc/sip002.html)、[AnyTLS URI](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md)、[VLESS 分享讨论](https://github.com/XTLS/Xray-core/discussions/716)。
- [sing-box 1.11 WireGuard](https://github.com/SagerNet/sing-box/blob/v1.11.0/option/wireguard.go)、[1.12 AnyTLS](https://github.com/SagerNet/sing-box/blob/v1.12.0/option/anytls.go)、[Hysteria2](https://github.com/SagerNet/sing-box/blob/v1.12.0/option/hysteria2.go)、[TLS](https://github.com/SagerNet/sing-box/blob/v1.12.0/option/tls.go)。
- [Mihomo AnyTLS 时间单位](https://wiki.metacubex.one/config/proxies/anytls/)、[SS 插件](https://github.com/MetaCubeX/mihomo/blob/v1.19.10/adapter/outbound/shadowsocks.go)、[Xray 传输配置](https://github.com/XTLS/Xray-core/blob/v25.6.8/infra/conf/transport_internet.go)。
- [Surge HTTP](https://manual.nssurge.com/policies/http.html)、[Surge SS](https://manual.nssurge.com/policies/shadowsocks.html)、[Loon 示例](https://github.com/Loon0x00/LoonExampleConfig/blob/HEAD/example.conf)、[Quantumult X 示例](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)。

## 客户端证据

第二阶段已固定[客户端源码及证据范围](client-compatibility.md)。以下保留初版样例的来源。

用 [v2rayN AnyTLS 测试](https://github.com/2dust/v2rayN/blob/HEAD/v2rayN/ServiceLib.Tests/Fmt/AnytlsFmtTests.cs) 中的四种省略端口写法验证了 xform 的解析行为。参考了 [v2rayNG VLESS](https://github.com/2dust/v2rayNG/blob/HEAD/V2rayNG/app/src/main/java/com/v2ray/ang/fmt/VlessFmt.kt) 的 encryption 默认值与 [NekoBox](https://github.com/MatsuriDayo/NekoBoxForAndroid/blob/HEAD/app/src/main/java/io/nekohasekai/sagernet/fmt/v2ray/V2RayFmt.kt) 的 allowInsecure 解析。未执行这些客户端的解析器，也未验证 Shadowrocket、Surge、Loon、Quantumult X 的真实导入。

对照 Sub-Store、sub-store-convert、subconverter-rs、subconverter、Proxylink、libXray、all2uri 和 Lychee-VPN 的公开目录、源码片段或说明，未引入这些项目的代码或运行依赖。客户端资料的 HEAD 链接可能移动，不能作为固定版本兼容证明。
