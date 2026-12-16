# 版本与实际校验

| 核心 | 编码边界 | 证据 |
| --- | --- | --- |
| sing-box 1.10.0 | WireGuard legacy outbound，拒绝 endpoint 专属 listenPort 和 keepalive | 13 项核心配置检查 |
| sing-box 1.11.0 | WireGuard endpoint | 13 项核心配置检查 |
| sing-box 1.12.0 | endpoint、AnyTLS 秒转 duration、Hysteria2 端口范围 | 16 项核心配置检查 |
| Mihomo 1.19.10 | 数值秒、端口范围、简单分组、AND 规则 | 18 项核心配置检查 |
| Xray 25.6.8 | 常规 VLESS、XHTTP、gRPC multiMode | 9 项核心配置检查 |
| Xray 25.9.5 | 增加特定非 none VLESS Encryption 结构 | 10 项核心配置检查 |

其他 1.10.x、1.11.x、1.12.x 按对应结构做保守投影并提示缺少精确验证。Xray 的放行范围依据 [25.9.5 源码](https://github.com/XTLS/Xray-core/blob/v25.9.5/infra/conf/vless.go)，限制为一个符合长度的 URL-safe 密钥段和已列举的模式。只校验了 native.1rtt 样本。没有向更高版本自动外推。

[OpenVPN 客户端文档](https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/) 标明自 sing-box 1.14.0 引入，[构建源码](https://github.com/SagerNet/sing-box/blob/v1.14.9/include/openvpn.go) 要求 with_openvpn。规则仅记录这一事实，尚未验证生成所需的文件、路由、认证和平台语义，故不生成该 endpoint。
