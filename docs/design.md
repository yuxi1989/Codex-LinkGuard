# Codex-LinkGuard 功能设计说明

> **一句话定位**：为 Agent 提供 Codex 网络链路诊断规则、修复手册和复验流程。
>
> **项目边界**：仓库提供知识和规则，CLI 只生成检测报告。具体修复由用户授权的 Agent 执行，不读取账号凭据。

## 当前实现状态

当前仓库提供四个可直接运行的 P0-P2 工具：`tools/dns_probe.py`、`tools/path_probe.py`、`tools/link_probe.py` 和 `tools/history_probe.py`。它们分别覆盖 DNS 多源查询、代理/TUN/DoH 路径证据、TCP/TLS/HTTPS/WebSocket 分层探测，以及连续采样、SQLite 历史和 JSON 快照。

P1/P2 仍有未实现的增强项，详见 `docs/implementation-status.md`。常驻 watch、后台告警调度和扩展机制不在本项目范围内。文档中的统一 CLI 命令是历史规划，不应当作当前命令；准确运行入口、报告和退出码见 [当前实现状态](implementation-status.md)。

## 1. 项目目标

Codex-LinkGuard 用于回答两个问题：

1. 当前 Codex 相关网络链路是否正常？
2. 如果异常，问题更可能出现在 DNS、连接、TLS 还是出口层？

当前链路问题已经修复，项目用于防止异常复发、缩小故障范围和保存证据。

在中国大陆部分网络环境中，GFW 造成的域名解析污染、访问干扰或连接阻断，可能导致 Codex 请求超时、连接失败或重复重试。域名可能被解析到错误、不可达的地址，或者请求发出后无法收到正确响应，最终被客户端界面显示为“模型繁忙”。

这只是网络侧的一种可能原因。真实的服务端容量限制、账号状态、代理质量和其他链路故障也可能产生类似现象。本项目只判断网络侧事实，不能证明某一次“模型繁忙”一定由 DNS 引起，也不能判断账号是否被限流或封禁。

## 2. 项目形态

- 项目名：`Codex-LinkGuard`
- 当前命令：分别运行 `tools/*.py`；统一 `codex-linkguard` CLI 仍是规划项
- 形式：Markdown 知识库，附带一个 Python 标准库只读 DNS 探针
- `tools/dns_probe.py` 是 P0 参考实现，负责一次性多源 A/AAAA 对比，不修改系统网络配置
- 默认运行方式：手动检查
- 可选运行方式：由用户或系统定时任务调用历史采样工具；不提供常驻监控
- 不提供 GUI
- 不依赖系统级 TCC 权限
- 不修改 DNS、路由器、代理、TUN 或账号配置

## 3. 功能边界

| 提供能力 | 明确不做 |
|---|---|
| DNS 多源对比 | 不修 DNS |
| 本地网关 DNS 只读探测 | 不修改网关配置 |
| 出口地区、ASN 和代理风险信号 | 不做代理、不切换线路 |
| TCP、TLS、HTTPS、WebSocket 分层探测 | 使用 Codex WebSocket 端点 `/backend-api/wham/remote/control/` 做协议升级探测，不调用需要账号凭据的业务接口 |
| 状态历史和诊断快照 | 不读取 Token、Cookie 或会话 |
| Markdown、JSON 报告和本地告警 | 不承诺解除封锁或消除真实容量限制 |

## 4. 版本范围

项目采用四层递进设计，每层可以独立验收。

| 版本 | 模块 | 目标 |
|---|---|---|
| P0 | `config`、`dnsbench`、`analyzer`、`cli` | 完成 DNS 多源对比和基础判断 |
| P1 | `dnsprobe`、`egress`、`reporter` | 增加网关、出口和告警 |
| P2 | `linkprobe`、`state`、`snapshot` | 增加分层链路诊断和历史取证 |
| P3 | 范围外 | 不实现常驻 watch、后台告警和扩展机制 |

第一版只要求完成 P0。P1/P2 逐步补充能力，范围外的 P3 不影响 P0-P2 使用。

## 5. 模块设计

### 5.1 `config`

读取 YAML 或环境变量，生成统一配置对象。配置是所有模块的唯一输入来源。

建议配置：

```yaml
interval_seconds: 30

# 网关地址由 dnsprobe 单独处理，不放入 dnsbench 的 sources。
gateway: 192.168.1.1

sources:
  - id: cloudflare
    role: public_reference
    endpoint: https://cloudflare-dns.com/dns-query

  - id: custom
    role: reference
    endpoint: https://example.com/dns-query
    confidence_weight: 0.5

targets:
  - chatgpt.com
  - api.openai.com
  - example.com

record_types:
  - A
  - AAAA

fake_ip_ranges:
  - 198.18.0.0/15

thresholds:
  dns_timeout_ms: 3000
  alert_after_failures: 2
  recovery_after_successes: 2
  dedup_window_seconds: 1800
```

要求：

- 配置错误时立即退出
- 不自动修改配置
- 配置文件默认使用用户权限保存
- 输出配置哈希，便于确认测试使用的配置版本

### 5.2 `dnsbench`

对每个目标域名并发查询多个独立 DNS 源，保存原始事实，不进行价值判断。

本模块不直接查询本地网关。网关查询由 `dnsprobe` 负责，避免同一网关被重复采集和重复告警。

每条结果至少包含：

```json
{
  "source": "cloudflare",
  "target": "chatgpt.com",
  "record_type": "A",
  "status": "success",
  "rcode": "NOERROR",
  "answers": ["..."],
  "elapsed_ms": 82,
  "transport": "doh",
  "observed_at": "..."
}
```

支持的基本状态：

- `success`
- `timeout`
- `connection_error`
- `tls_error`
- `servfail`
- `nxdomain`
- `invalid_response`

要求：

- 单次探测不重试
- 同时支持 A 和 AAAA
- 记录 IPv4 与 IPv6 结果
- DoH 响应必须校验 HTTP 状态、Content-Type 和 DNS 报文格式
- 不把 HTTP 错误页当成 DNS 响应

### 5.3 `analyzer`

根据 `dnsbench` 和 `dnsprobe` 的原始结果生成分类和最终判断。事实与判断分离保存。

建议状态枚举：

```text
clean
answer_mismatch
cdn_variation
local_override
fake_ip_suspected
resolver_error
suspected_pollution
blocked_after_dns
insufficient_evidence
```

DNS 污染只能作为疑似结论。需要多源、不同路径、连续采样和链路结果共同支持，单次不一致不能直接判定污染。

判定原则：

1. 至少使用两个独立源，其中至少一个不是自建源。
2. 配置了网关时，将网关结果纳入比对，但网关不是必选源。
3. 自建 DNS 只能作为参考源，不能单独形成结论。
4. 同一出口、同一代理链路或同一服务商的源，不能视为完全独立。
5. 海外目标的异常地址差异可以进入污染分析。
6. CDN 多 IP、IPv4/IPv6 差异和地区调度需要先分类为正常差异，再决定是否告警。
7. 命中 Fake-IP 网段只标记为 `fake_ip_suspected`，不能直接证明污染。
8. 源数量不足或结果互相矛盾时，返回 `insufficient_evidence`。

最终结果示例：

```json
{
  "verdict": "clean",
  "confidence": 0.86,
  "reason_codes": [
    "independent_sources_agree",
    "no_fake_ip_match"
  ]
}
```

置信度采用简单规则计算，避免引入复杂模型：

```text
confidence = 基础分 + 独立源一致性加分 - 证据缺失扣分
```

建议规则：

- 两个独立源成功且结果一致：0.80
- 每增加一个独立一致源：+0.05，最高 0.95
- 只有一个有效源：最高 0.50
- 自建源只按配置权重计入，不得单独提高到 0.70 以上
- 结果包含超时、SERVFAIL 或互相矛盾：每项 -0.10，最低 0.00

状态映射：

| 原始状态 | 分析分类 | 说明 |
|---|---|---|
| `success` 且独立源一致 | `clean` | 当前证据支持正常 |
| `success` 但地址集合不同 | `answer_mismatch` 或 `cdn_variation` | 先根据目标类型分类 |
| 命中配置的 Fake-IP 网段 | `fake_ip_suspected` | 仅表示疑似 Fake-IP |
| `timeout`、`connection_error`、`tls_error` | `resolver_unreachable` | DNS 源或其传输层不可用 |
| `servfail`、`invalid_response` | `resolver_unreachable` | DNS 响应异常 |
| `nxdomain` | `answer_mismatch` | 需与其他源结果比较 |
| 有效证据不足 | `insufficient_evidence` | 不形成污染结论 |

### 5.4 `dnsprobe`

只读检查用户配置的本地网关 DNS 或 DoH 地址，并负责网关域名查询。网关结果可以交给 `analyzer` 与 `dnsbench` 的独立源进行比较。

可以判断：

- 地址是否可达
- 查询是否超时
- DoH TLS 是否成功
- DNS 响应是否有效
- 结果是否与参考源明显不一致

不能判断：

- 网关内部是否使用了 DoH
- 网关是否记录或转发了查询
- 网关配置是否被自动修改

### 5.5 `egress`

采集流量出口的有限信息，只输出风险信号：

- ASN
- 国家或地区
- IPv4/IPv6 出口差异
- 是否检测到系统代理环境
- DNS 出口与流量出口是否存在明显差异

地区差异只能作为提示，不能直接判定 DNS 泄露或代理泄露。

### 5.6 `linkprobe`

对配置的目标端点进行分层探测：

```text
DNS → TCP → TLS → HTTPS/WebSocket
```

每层独立记录状态。HTTPS 探针只建立连接并读取响应，不调用需要账号凭据的业务接口。

例如：

```text
DNS: success
TCP: success
TLS: success
HTTPS: 401
结论: 传输链路正常，业务认证未通过
```

支持的错误分类：

- `dns_failed`
- `tcp_timeout`
- `tcp_refused`
- `tls_timeout`
- `tls_certificate_error`
- `http_error`
- `websocket_handshake_error`

### 5.7 `reporter`

生成：

- 终端文本
- JSON
- Markdown

告警规则：

- 连续失败达到阈值后告警
- 连续恢复达到阈值后发送恢复通知
- 同类告警在去重窗口内只发送一次
- 网络异常时仍保留基础探测，不停止整个监控

### 5.8 `state`

P2 使用 SQLite 保存短期历史，建议保存：

- 检查运行记录
- 源结果
- 最终判断
- 告警事件
- 配置哈希
- 工具版本

不保存 Token、Cookie、Authorization 或其他凭据。

### 5.9 `snapshot`

导出一个独立可读的诊断包，包含：

- 当前检查结果
- 最近一段时间的历史摘要
- 工具版本
- 配置哈希
- 测试时间
- 数据源列表
- 证据模式
- 失败层级和原因

诊断快照保留本机完整网络证据。Token、Cookie、Authorization、API Key 和代理密码永远不能写入快照。

### 5.10 常驻监控（范围外）

本项目不提供常驻进程。需要周期运行时，由用户使用系统定时任务调用 `tools/history_probe.py`，默认不改变系统设置。

要求：

- 单次探测不重试
- 主源失败后，下一个周期继续检查
- 支持静默时段
- 支持告警去重
- 支持进程重启后继续工作
- 记录计划次数、成功次数和失败次数

## 6. 本机证据与隐私边界

LinkGuard 当前面向本机私有诊断，默认保留完整域名、IP、CNAME、TTL、端口和 URL，避免关键信息被截断后影响 DNS 污染判断。报告不得包含：

- Token
- Cookie
- Authorization
- API Key
- 代理密码或登录凭据

生成的报告、原始日志、抓包和快照必须留在本机，不得直接提交到公开仓库或发送给他人。若未来增加分享功能，应单独实现导出时脱敏，不能把本机诊断模式和分享模式混在一起。

报告使用：

```json
{
  "privacy_mode": "local",
  "contains_raw_domain": true,
  "contains_raw_ip": true
}
```

## 7. CLI 设计（规划）

下列命令中只有与 P0/P1/P2 对应的能力逐步实现，常驻 `watch` 命令明确不在范围内。当前可执行的是 `tools/dns_probe.py`、`tools/path_probe.py`、`tools/link_probe.py` 和 `tools/history_probe.py`。


```bash
codex-linkguard check
codex-linkguard bench
codex-linkguard diagnose
codex-linkguard snapshot
codex-linkguard config validate
codex-linkguard version
```

通用参数：

```bash
--format text|json|markdown
--quiet
--no-color
--strict
--config <path>
```

`--strict` 会把 `insufficient_evidence`、`answer_mismatch`、`suspected_pollution` 和链路异常都视为失败，适合 CI 或定时任务。默认模式下，只有工具错误返回非零退出码。

历史规划退出码（不代表当前接口；以 [当前 CLI 合约](implementation-status.md#当前-cli-合约) 为准）：

```text
0  检查正常
1  检测到异常
2  配置错误
3  工具运行错误
4  证据不足，无法形成可靠判断
```

## 8. 迭代计划

### I1：P0 MVP

包含：

- 配置读取
- DNS 多源并发查询
- A/AAAA 记录
- 基础分析
- `check` 和 `bench`
- JSON 输出
- 完整本机证据与凭据排除
- `tools/dns_probe.py` 离线判定测试
- 离线 Mock 测试

验收：固定至少 2 个独立源和 5 个目标域名可以稳定运行，配置了网关时额外验证网关结果，字段格式固定。

### I2：P0 收尾

包含：

- 完善污染和 CDN 差异判定
- 置信度
- Markdown 报告
- 退出码
- 已知干净样本和错误样本测试

### I3：P1

包含：

- 网关 DNS 探测
- 出口信息
- 告警去重

### I4：P2

包含：

- TCP/TLS/HTTPS/WebSocket 分层探测
- SQLite 历史
- 诊断快照

### I5：P3（范围外，不实现）

本项目不实现常驻监控、静默时段、失败限频、配置扩展或后台稳定性守护。

## 9. 验收标准

### 功能

- 至少 3 个独立源完成解析
- 固定目标域名可重复运行
- 同时支持 A 和 AAAA
- 源结果差异有分类原因
- 单次探测不重试

### 判定

- 干净样本判定为 `clean`
- 模拟错误地址判定为 `answer_mismatch` 或 `suspected_pollution`
- CDN 多 IP 差异不直接判为污染
- 源不足时返回 `insufficient_evidence`

### 链路

- 能分别记录 DNS、TCP、TLS、HTTPS/WebSocket 状态
- 故障注入时能定位首个失败层
- HTTP 401/403 不直接判为网络失败

### 安全

- 本机报告可以包含完整域名、URL、端口和 IP
- Token、Cookie、Authorization、API Key 和代理密码永远不写入文件
- 快照明确记录 `privacy_mode: local`
- 运行前后不修改系统网络配置

### 稳定性

- 24 小时运行可用率达到 99%
- 告警按窗口去重
- 进程重启后可以继续运行
- 配置版本和工具版本可追溯

## 10. 非目标和能力限制

Codex-LinkGuard 不能：

- 证明某次“模型繁忙”一定由 DNS 引起
- 判断账号是否被封禁、限流或风控
- 证明目标服务端容量是否充足
- 证明网关内部使用了某种 DNS 加密协议
- 证明代理服务商没有记录流量
- 保证所有 Codex 客户端使用相同的 DNS 和代理链路
- 自动修复 DNS、代理、路由或系统网络设置

## 11. 项目结论

Codex-LinkGuard 是一个面向 Agent 的小型网络诊断知识库。

Markdown 文档负责说明判断规则、修复边界和复验方法，检测 CLI 负责生成当前事实报告，Agent 负责在授权范围内检查、修复和复验。项目的价值是让 Agent 基于证据处理网络异常，而不是凭历史经验直接修改用户网络。
