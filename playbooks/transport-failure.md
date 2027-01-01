# TCP、TLS 和代理链路修复手册

## 适用条件

- DNS 结果已经基本正常，但 TCP、TLS 或 HTTPS 探针失败
- 或者 IPv4、IPv6、代理出口表现不一致

## 先检查

- 失败发生在哪一层
- IPv4 和 IPv6 是否分别测试
- 当前系统代理和环境变量
- 目标端口是否可达
- TLS 证书、SNI 和系统时间
- HTTP 状态码是否只是 401/403

## 判断规则

- TCP 超时：优先检查出口、路由、防火墙和代理连接
- TCP 拒绝：检查目标端口、代理转发和本地策略
- TLS 超时：检查中间代理、出口质量和握手链路
- TLS 证书错误：检查系统时间、证书链和代理中间层
- IPv4 成功、IPv6 失败：优先处理 IPv6 路由或双栈选择
- TLS 成功但 HTTP 401/403：通常表示传输链路已建立，不要当作网络故障
- WebSocket 握手失败：先确认 DNS、TCP、TLS，再检查代理是否支持升级
- 模型断流或 Rust Responses/Remote Control 握手失败：检查 [Rust WebSocket 代理绕过](../diagnosis/rust-websocket-proxy.md)，优先验证同版本原生代理特性。
- 普通模型正常但 Node/durable/Dot 控制失败：检查 [Node WebSocket 代理绕过](../diagnosis/node-websocket-proxy.md)；两类均核对实际 socket，不先修改 DNS。

## 允许的修复方向

- 清理确认无效的临时代理环境变量
- 修复用户明确指定的本地代理配置
- 修复已确认错误的 IPv6 或系统时间配置
- 在用户授权后恢复被改动的网络配置

## 禁止操作

- 不凭空更换代理节点
- 不关闭系统安全防护来绕过错误
- 不忽略证书错误
- 不修改账号认证配置
- 不把 HTTP 401/403 当作 DNS 或 TCP 故障

## 修复后验证

- DNS 结果正常
- TCP 连接成功
- TLS 握手成功
- HTTPS 或 WebSocket 达到预期状态
- 其他无关网络配置保持不变
