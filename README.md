# Codex-LinkGuard

> 面向 Agent 的 Codex 网络链路诊断与修复知识库。

Codex-LinkGuard 不直接修改用户电脑。它提供诊断规则、故障判断、修复手册、Agent 工作规范和检测报告模板。用户可以把本仓库和当前检测报告交给 Agent，由 Agent 检查现状、制定修复方案、执行授权范围内的修改，并在修改后复验。

## 使用方式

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

## 仓库内容

- `AGENTS.md`：Agent 工作规范
- `docs/design.md`：项目设计和能力边界
- `diagnosis/`：诊断规则和故障分类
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
