# 实现状态

## P0 已实现

- 系统 DNS 与多个 DoH 源的单次 A/AAAA 查询
- DNS RCODE 和空答案分类
- 完整本机结果、summary/Markdown/JSON 输出
- Fake-IP 信号
- 基础独立路径判断
- 症状输入和下一层建议
- 离线判定测试

## P1 部分实现

- Clash/Mihomo、VPN 类客户端进程采集
- macOS 系统代理和环境代理采集
- TUN 接口采集
- 本次探针直连/代理路径和 DoH 请求成功证据
- 明确节点路径和网关上游 DoH 未被证明

## P1 仍在设计中

- 本地网关 DNS 专用探测
- 连接目标和出口组确认
- DNS 劫持的跨平台运行时证据
- 告警和报告汇聚

## P2 设计中

- TCP、TLS、HTTPS、WebSocket 分层探针
- 连续采样和漂移判断
- SQLite 历史与诊断快照
- 端到端首个失败层定位

## P3 规划中

- 常驻 watch
- 告警去重和静默时段
- 可插拔源和目标配置

文档中的 P1-P3 模块不代表当前命令已经实现。当前可直接运行的参考实现是 `tools/dns_probe.py`。
