# 实现状态

## v0.3.0 当前实现

- P1：新增 `stream_disconnect` / `websocket_failure` 本机诊断路径和 `--websocket-stack`；macOS/Linux 候选进程 socket、Rust 日志仅聚合允许的事件计数；无权限或不支持则明确未知，Windows 应用进程/WS 仍使用平台专项；独立 PowerShell DNS 工具已改为 A/AAAA、DNS wire、保守来源/采样判定和私有 JSON，配套 Windows PowerShell 5.1 离线测试。
- P1：配置路径、独立探针路径与业务连接证据分开；公网出口 IP 请求仅显式 `--egress`，历史采样超时或无效输出保存为失败样本并继续。污染有效结论仍需至少三次、严格多数。
- P2：版本与 Schema、MIT 许可证、离线 CI、入口和文档统一；原始用户证据留在本机。

### 当前 CLI 合约

- `--version`：三个 Python 入口均为 0.3.0（`tools/version.py` 为运行时唯一版本源，`kb.yml` 由回归测试核对）。
- 单次报告：[diagnostic-report.schema.json](../schemas/diagnostic-report.schema.json)；历史快照：[history-report.schema.json](../schemas/history-report.schema.json)，兼容既有 schema_version=1，新增字段向后兼容。
- 退出码：0 = clean；1 = 有证据支持的异常；4 = 证据不足（应用专项默认4）；2 = 参数错误。其他异常退出不得当作正常。


## v0.2.3：P0 证据与隐私修复

- 防止代理凭据写入报告，真实报告默认放入忽略目录，POSIX 私有权限；修正 DNS 报文、来源独立性/双栈覆盖与 Fake-IP 网段判断。
- 区分直连与显式代理结果，TCP/TLS 层正确归因，严格验证 WebSocket 升级与短时关闭。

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
- 本次探针直连/显式代理路径和 DoH 合法响应证据；本机候选应用 socket 聚合与可选出口探测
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
- 连续采样和间隔调度；失败样本记录、整轮超时上限、保守历史聚合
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
