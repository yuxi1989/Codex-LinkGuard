# 实现状态

## P0 已实现

- 系统 DNS 与多个 DoH 源的单次 A/AAAA 查询
- DNS RCODE 和空答案分类
- 完整本机结果、summary/Markdown/JSON 输出
- Fake-IP 信号
- 基础独立路径判断
- 症状输入和下一层建议
- 离线判定测试

## P1 设计中

- 本地网关 DNS 专用探测
- Clash/VPN/TUN 运行状态采集
- 系统代理、DNS 劫持和实际路径证据
- 出口与节点独立性检查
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
