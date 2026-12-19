# Codex-LinkGuard

> 面向 Agent 的 Codex 网络链路诊断与修复知识库。  
> An Agent-ready knowledge base for diagnosing and repairing Codex network links.

**Codex-LinkGuard 是什么？**  
Codex-LinkGuard 是一个公开的 Markdown 知识库，用于分析 Codex 相关的 DNS、TCP、TLS、HTTPS、IPv4/IPv6、代理和出口问题。它帮助 Agent 根据当前检测报告检查网络状态、定位故障层、提出最小修复方案，并在授权后完成复验。

**What is Codex-LinkGuard?**  
Codex-LinkGuard is a public Markdown knowledge base for diagnosing Codex-related DNS, TCP, TLS, HTTPS, IPv4/IPv6, proxy, and egress problems. It helps an Agent inspect current evidence, identify the failing layer, propose a minimal repair, and verify the result after authorization.

Codex-LinkGuard 不直接修改用户电脑。它提供诊断规则、故障判断、修复手册、Agent 工作规范和检测报告模板。用户可以把本仓库和当前检测报告交给 Agent，由 Agent 检查现状、制定修复方案、执行授权范围内的修改，并在修改后复验。

## 项目背景

在中国大陆部分网络环境中，Codex 或 ChatGPT 可能出现“模型繁忙”、请求超时、连接失败或反复网络重试。

其中一种可能原因是 GFW 造成的域名解析污染、访问干扰或连接阻断。域名可能被解析到错误、不可达的地址，或者连接在请求发送后被阻断，导致客户端无法收到正确响应。经过多次超时和重试后，界面可能将最终错误显示为“模型繁忙”。

这只是网络侧的一种可能原因。真实的服务端容量限制、账号状态、代理质量和其他链路故障也可能产生类似现象。Codex-LinkGuard 不直接认定故障原因，而是通过 DNS 多源对比、TCP、TLS、HTTPS、IPv4/IPv6、代理和出口检查，帮助 Agent 区分不同故障层并保存诊断证据。

## 项目目的

Codex-LinkGuard 的目标是：

- 发现 DNS 污染、解析异常和多源结果不一致
- 判断请求失败发生在 DNS、TCP、TLS、HTTPS、IPv4/IPv6、代理或出口哪一层
- 区分网络侧异常与真实服务端容量问题
- 为 Agent 提供结构化检测报告、诊断规则和修复手册
- 在修复后重新验证链路是否恢复

项目不承诺消除所有“模型繁忙”，也不直接修改 DNS、hosts、代理、路由或账号配置。

## Background

In some mainland China network environments, Codex or ChatGPT may show “model busy”, request timeouts, connection failures, or repeated network retries.

One possible cause is GFW-related DNS pollution, domain-resolution interference, or connection blocking. A hostname may resolve to an incorrect or unreachable address, or the connection may be blocked after the request is sent. The client may then fail to receive the expected response, and repeated timeouts and retries may eventually appear as a generic “model busy” error.

This is only one possible network-side cause. Genuine service capacity limits, account status, proxy quality, and other transport failures can produce similar symptoms. Codex-LinkGuard does not assume the cause. It compares DNS sources and checks TCP, TLS, HTTPS, IPv4/IPv6, proxy, and egress signals so an Agent can identify the failing layer and preserve evidence.

## 适合解决的问题

- Codex 或 ChatGPT 客户端出现网络超时、连接失败或疑似“模型繁忙”
- DNS 多源解析结果不一致、SERVFAIL、NXDOMAIN 或疑似 Fake-IP
- DNS 正常但 TCP、TLS、HTTPS 或 WebSocket 连接失败
- IPv4 正常而 IPv6 异常
- 代理环境、出口地区或网关 DNS 结果异常
- 需要把网络检测证据交给 Agent 进行定位、修复和复验

## Suitable for

- Codex or ChatGPT network timeouts, connection failures, or suspected false “model busy” errors
- DNS mismatches, SERVFAIL, NXDOMAIN, or suspected Fake-IP responses
- TCP, TLS, HTTPS, or WebSocket failures after DNS succeeds
- IPv4/IPv6 differences and proxy or egress inconsistencies
- Giving structured network evidence to an Agent for diagnosis, repair, and verification

## 关键词 / Keywords

Codex network diagnostics · DNS troubleshooting · AI Agent repair playbook · TCP TLS debugging · 代理链路排查 · DNS 污染判断 · 网络故障定位知识库

## 使用方式

先运行只读 DNS 探针：

    python3 tools/dns_probe.py --domain chatgpt.com --output markdown

再将输出内容脱敏后填入 `reports/latest.md`，最后把仓库和报告交给 Agent。

1. 运行检测工具，或手动填写 `reports/latest.md`
2. 将本仓库连接给 Agent
3. 要求 Agent 先读取 `AGENTS.md`
4. Agent 根据报告选择对应的诊断和修复手册
5. Agent 检查当前环境后提出最小修改方案
6. 完成授权范围内的修复并重新验证

## 发给 Agent 的提示词

将以下提示词连同本仓库一起发送给 Agent。中文和英文版本含义一致。

### 中文版

```text
知识库仓库：
https://github.com/yuxi1989/Codex-LinkGuard

请使用该仓库 main 分支中的最新内容作为诊断和修复参考。
先阅读 AGENTS.md，再阅读 reports/latest.md、diagnosis/ 和 playbooks/ 中与当前问题相关的文件。

请按以下流程处理：
1. 复核报告是否有真实检测时间、来源和脱敏信息。
2. 检查当前机器实际状态，不要只相信历史报告。
3. 判断问题位于 DNS、TCP、TLS、HTTPS、IPv6、代理或出口哪一层。
4. 说明已确认事实、证据强度、不确定项和可能原因。
5. 提出最小范围修复方案。
6. 修改前说明要修改的文件、配置、影响范围和回滚方式。
7. 只执行我已经授权的修改。
8. 修改后重新检查 DNS、TCP、TLS 和 HTTPS。
9. 汇报修改前后差异、验证结果和剩余风险。

不要读取、输出或修改 Token、Cookie、Authorization、API Key。
不要凭空猜测 DNS IP、代理地址、网关地址或账号状态。
不要把一次解析结果永久写入 hosts。
证据不足时停止扩大操作范围。
```

### English version

```text
Knowledge base repository:
https://github.com/yuxi1989/Codex-LinkGuard

Use the latest content from the main branch as the reference for diagnosis and repair.
Read AGENTS.md first, then read reports/latest.md and the relevant files under diagnosis/ and playbooks/.

Follow this workflow:
1. Check whether the report has a real observation time, source, and privacy mode.
2. Inspect the current machine state. Do not rely only on historical reports.
3. Identify whether the failure is at DNS, TCP, TLS, HTTPS, IPv6, proxy, or egress level.
4. State confirmed facts, evidence strength, uncertainties, and likely causes.
5. Propose the smallest reasonable repair.
6. Before changing anything, describe the files, settings, scope, and rollback plan.
7. Execute only changes that I have explicitly authorized.
8. Re-test DNS, TCP, TLS, and HTTPS after the change.
9. Report the before-and-after differences, verification results, and remaining risks.

Do not read, output, or modify tokens, cookies, Authorization headers, or API keys.
Do not invent DNS IPs, proxy addresses, gateway addresses, or account status.
Do not permanently write a single observed DNS address into hosts.
If the evidence is insufficient, stop expanding the scope of the operation.
```

## 常见问题 / FAQ

### 这个项目能解决“模型繁忙”吗？

它可以检查 DNS、连接和代理链路是否存在异常，并帮助 Agent 区分网络故障与服务端或账号问题。它不能保证消除真实容量限制，也不能证明某次“模型繁忙”一定由 DNS 引起。

### Does it remove model-busy errors?

It checks DNS and network-layer evidence and helps an Agent distinguish connectivity problems from service-side or account issues. It does not remove genuine capacity limits or prove that a specific model-busy error was caused by DNS.

### 它会自动修改 DNS 或 hosts 吗？

不会。仓库提供规则和修复流程，具体修改由用户授权的 Agent 执行。单次解析结果不得直接写入 hosts。

### Does it automatically change DNS or hosts?

No. The repository provides rules and repair playbooks. Changes are performed by an Agent only within the user's authorization. A single observed DNS address must never be written permanently to hosts.

### 这个仓库与代理工具是什么关系？

它不做代理、不切换节点、不修改路由，也不读取账号凭据。它只分析 DNS、连接、TLS、代理环境和出口相关证据。

## 仓库内容

- `AGENTS.md`：Agent 工作规范
- `docs/design.md`：项目设计和能力边界
- `diagnosis/`：诊断规则和故障分类
- `diagnosis/clash-dns-independence.md`：不同 Clash 客户端和内核的 DNS 独立性说明
- `diagnosis/dns-verdict.md`：DNS 异常、疑似污染和证据不足的判定规则
- `schemas/diagnostic-report.schema.json`：机器可读报告格式
- `samples/`：clean、answer mismatch 和 suspected pollution 示例
- `playbooks/*-repair.md`：macOS、Windows、Linux 和 Clash 修复手册
- `tools/dns_probe.py`：无第三方依赖的只读 DNS 多源探针
- `playbooks/`：修复手册
- `prompts/`：可复制给 Agent 的任务提示词
- `reports/`：检测报告模板和当前报告位置
- `kb.yml`：知识库版本和默认工作模式
- `.gitignore`：避免本机报告、日志和数据库被提交

## 公开仓库使用注意

不要把包含完整 IP、完整域名、代理地址、Token、Cookie 或本机路径的真实报告提交到公开仓库。请先脱敏，再填写 `reports/latest.md`。

## 安全边界

- 不读取或输出 Token、Cookie、Authorization、API Key
- 不凭空猜测 DNS IP、代理地址或网关地址
- 不自动修改 hosts、DNS、路由、代理或 TUN
- 修改前说明影响范围，修改后必须复验
- 证据不足时停止扩大操作范围

当前仓库只提供知识和规则，具体修复由用户授权的 Agent 执行。
