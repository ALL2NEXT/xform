# 能力查询与作用域

格式层的 FormatCapability 描述节点协议、传输、依赖。getSupportedFormats() 补充文档的输入、输出和 profile 范围。列出协议仅说明存在某种映射，例如 OpenVPN 仅能解析。具体组合还要经过 validate、check 和实际编码回读。

核心层将已校验版本、功能生命周期和参数形状分开维护。capabilities/rules.ts 定义 CoreCapability、版本比较和证据，core.ts 处理组合。compareVersion 接受可选 v 前缀的三段非负整数，非法值不参与排序。since 包含下界，until 是证据覆盖的开区间上界，并不表示已被移除。removed 和 deprecated 独立表示移除与弃用。缺少必要构建特性时规则可返回 build-feature-required。

客户端层依据独立版本及 URI 导入字段判断。clientCapabilities 的 keys 表示在不同协议中查阅过的字段集合，不能将所有字段外推到每种协议。getCapabilities(target) 返回规则证据，不会执行外部程序。实际使用先传入 target 调用 analyze 或 convert，再检查诊断。未知核心或客户端组合在严格模式下拒绝。

参见[核心矩阵](version-matrix.md)、[客户端证据](client-compatibility.md)与[互操作记录](interoperability.md)。
