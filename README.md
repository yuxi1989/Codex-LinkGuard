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

示例请求：

```text
请读取这个 Codex-LinkGuard 仓库，按照 AGENTS.md 和 reports/latest.md 检查当前网络问题。先复核证据，再提出最小修复方案。完成授权范围内的修复后，重新验证并汇报修改前后差异。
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
