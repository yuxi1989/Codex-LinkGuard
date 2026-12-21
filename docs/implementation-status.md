# 实现状态

## P0 已实现

- 系统 DNS、配置网关 DNS 与多个 DoH 源的单次 A/AAAA 查询
- DNS RCODE、空答案和解析错误分类
- 完整本机结果、summary/Markdown/JSON 输出
- Fake-IP 信号和基础独立路径判断
- 症状输入和下一层建议
- 离线判定测试

## P1 部分实现

- Clash/Mihomo、VPN 类客户端进程采集
- macOS 系统代理和环境代理采集
- TUN 接口采集
- 本次探针直连/代理路径和 DoH 请求成功证据
- 本机配置 DNS 服务器的 UDP 53 实际查询
- 直连或代理路径的公网出口 IP 观察
- Schema 中记录路径证据和 DoH 判断边界

## P1 尚未实现

- 连接目标和代理出口组的更强确认
- DNS 劫持的跨平台运行时证据
- 告警和报告汇聚

## P2 部分实现

- TCP、TLS、HTTPS、Codex WebSocket 分层探针
- Codex WebSocket 默认端点 `/backend-api/wham/remote/control/`
- 101 握手和短时持续连接观察
- 直连和显式 HTTP 代理的 HTTPS/WebSocket 观察
- WebSocket 结果区分 `101` 升级、非 `101` 握手响应和短时提前断开，并记录持续时间
- 未携带 Codex 登录凭据时，`401/403` 只表示端点已收到请求但认证或会话升级未通过，不作为 DNS 污染结论
- 分层状态、耗时、HTTP 状态码和错误类型写入报告
- 连续采样和间隔调度
- SQLite 历史记录
- JSON 诊断快照
- 趋势聚合和 verdict 漂移标记

## P2 尚未实现

- WebSocket 业务消息和认证后的完整会话验证
- 端到端首个失败层的自动归因
- 历史数据清理策略和快照版本迁移

## P3 范围外

本项目不实现常驻 `watch`、后台告警调度、静默时段、进程守护、失败限频或可插拔扩展机制。需要持续运行时，使用操作系统自己的定时任务调用 P2 历史采样工具。

当前可直接运行的工具是：

- `tools/dns_probe.py`
- `tools/path_probe.py`
- `tools/link_probe.py`
- `tools/history_probe.py`
