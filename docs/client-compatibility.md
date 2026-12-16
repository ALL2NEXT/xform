# 客户端能力证据

> 本文的客户端证据属于 TypeScript 0.3.0 基线。Rust alpha 尚未迁移或验证这些客户端组合，见 [Rust 实现报告](rust-implementation-report.md)。

| 客户端 | 依据 | 已覆盖的 URI 子集 |
| --- | --- | --- |
| v2rayNG 2.3.15 | [VlessFmt](https://github.com/2dust/v2rayNG/blob/57907cf354d9769200ed4717b4430d605abe0952/V2rayNG/app/src/main/java/com/v2ray/ang/fmt/VlessFmt.kt)、[FmtBase](https://github.com/2dust/v2rayNG/blob/57907cf354d9769200ed4717b4430d605abe0952/V2rayNG/app/src/main/java/com/v2ray/ang/fmt/FmtBase.kt) | VLESS、常用 TLS 和 Reality 参数、gRPC、XHTTP mode 和 extra。导出使用 insecure=0/1 |
| v2rayN 7.25.6 | [VLESSFmt](https://github.com/2dust/v2rayN/blob/1883178b5f1e222b6c6db2782e7a3d989b7cc18f/v2rayN/ServiceLib/Handler/Fmt/VLESSFmt.cs)、[BaseFmt](https://github.com/2dust/v2rayN/blob/1883178b5f1e222b6c6db2782e7a3d989b7cc18f/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs)、[AnytlsFmt](https://github.com/2dust/v2rayN/blob/1883178b5f1e222b6c6db2782e7a3d989b7cc18f/v2rayN/ServiceLib/Handler/Fmt/AnytlsFmt.cs) | VLESS encryption、flow、gRPC、XHTTP 以及基础 AnyTLS。AnyTLS 源码只显式处理 insecure=1，不能推定 0 与未指定一致 |
| NekoBox 1.4.2 | [AnyTLSFmt](https://github.com/MatsuriDayo/NekoBoxForAndroid/blob/5768494d8ae3c74a057bb6d46c0f8dc071b0d821/app/src/main/java/moe/matsuri/nb4a/proxy/anytls/AnyTLSFmt.kt) | AnyTLS 的 SNI 和基础验证标志 |
| Shadowrocket、其他 Mihomo/sing-box 客户端 | unknown | 暂无版本化导入测试，不从核心结果推断 |

三款开源客户端只标为 source-confirmed。node scripts/client-evidence.js 在线核对六份固定提交源码的 SHA256。测试中的 URI 会调用 xform，不会加载 Android、.NET 或 iOS 应用。当前环境无 .NET SDK 或完整 Android 客户端测试工程。runtime-verified 仅用于实际运行的程序与样本，documentation-confirmed 用于有明确文档的行为，inferred 和 unknown 均不能作为成功证据。

AnyTLS [官方 URI](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md) 没有定义空闲参数。参考 [all2uri 历史查询格式](https://github.com/ALL2NEXT/all2uri/blob/805b73cf0ce13e7aa6c420f3e29fb783c296cdf8/src/modules/conversion/domain/parsers/uri/query.ts) 读取 xhttpOptions，输出采用 [XTLS 分享规范](https://github.com/XTLS/Xray-core/discussions/716) 的 mode、extra。字段冲突不会以覆盖顺序解决。
