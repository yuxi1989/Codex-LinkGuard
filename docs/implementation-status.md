# 实现状态

## v0.2.2 变更（2026-12-21）

- 已知注入段检查从「只查明文」扩到全部源，新增 reason code `doh_known_injection_prefix_hit`（DoH 命中），与 `known_injection_prefix_hit`（明文命中）分开。
- `pollution_fingerprint()` 置信度按证据完整度分层：有干净 DoH 基准 0.90/0.84，无干净基准 0.76/0.72；新增 `clean_reference_available` / `no_clean_reference` reason code。置信度不再代表污染严重程度，而是判定可靠度。
- 三份实机 fixture 补置信度与 reason 断言；新增「置信度随基准质量下降」测试。测试总数 27。

## v0.2.1 变更（2026-12-21）

- 判定验证基准切换为离线实机样本：Server 2019（`server2019-chatgpt-pollution.json`）+ 第二台客户端（`client2-chatgpt-pollution.json`、`client2-api-openai-pollution.json`）。本机已修复 DNS 污染，本机实时结果稳定干净，不作为污染判定依据；本机探针只用于观察当前状态。
- 新增 `FixtureTests`：从 fixture 加载样本验证 `suspected_pollution`，并断言样本不可被本机数据替代。第二台客户端 api.openai.com 样本证明「两个 DoH 也被污染、无干净基准」时指纹规则仍能判定。测试总数 26。
- `diagnosis/dns-verdict.md` 写明“本机数据不作判定依据”约束。

## v0.2.0 变更（2026-12-21）

- `dns_probe.py` 默认 DoH 源改为腾讯 `doh.pub` 与阿里 `dns.alidns.com`（`/dns-query` wireformat）；Cloudflare/Google 改为 `--doh` 可选，避免国内默认 `insufficient_evidence`
- `verdict()` 新增 `suspected_pollution`（污染指纹：明文 ≥4 组不同答案 + DoH 答案与全部明文组不同 + 路径独立）与 `blocked_after_dns`（DNS 一致但链路传输失败）
- 已知注入段（Facebook/Twitter/Dropbox）作为加权 reason code，不单独定论
- `link_probe` 的 401/403 不视为传输失败
- `history_probe.aggregate()` 新增 `effective_verdict` 与 `pollution_stable`：连续采样中多数 suspected 不被单次 mismatch 降级
- 新增 `tools/windows/check-codex-dns.ps1` + `run-codex-dns-check.bat`（UTF-8 BOM，Server 2019 兼容）
- 新增 `tools/report_export.py`：JSON 报告回填 `reports/latest.md`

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

- 内置探针尚不执行 WebSocket 业务消息及认证后的完整会话验证（Agent 可按 [Rust](../diagnosis/rust-websocket-proxy.md) / [Node](../diagnosis/node-websocket-proxy.md) 专项人工复验，不是仓库自动探针功能）
- 完整的端到端首个失败层自动归因（`blocked_after_dns` 已覆盖 DNS 正常但传输失败的场景）
- 历史数据清理策略和快照版本迁移

## P3 范围外

本项目不实现常驻 `watch`、后台告警调度、静默时段、进程守护、失败限频或可插拔扩展机制。需要持续运行时，使用操作系统自己的定时任务调用 P2 历史采样工具。

当前可直接运行的工具是：

- `tools/dns_probe.py`
- `tools/path_probe.py`
- `tools/link_probe.py`
- `tools/history_probe.py`
- `tools/report_export.py`
- `tools/windows/check-codex-dns.ps1`（Windows / Server 2019，无需 Python）
