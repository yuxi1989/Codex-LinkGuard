# Agent Prompt

请使用本仓库当前版本进行 DNS 和网络链路诊断。

1. 先读取 `docs/agent-quickstart.md` 和 `AGENTS.md`。
2. 检查本机 `reports/generated/latest.md` 或用户指定报告的检测时间、来源和本地证据模式；不把跟踪的模板作为证据。
3. 只读取与当前结论相关的诊断文件和一个 playbook。
4. 复核当前机器状态，不只依赖历史报告。
5. 区分 DNS、TCP、TLS、HTTPS、IPv6、代理和出口问题；模型断流或桌面控制失败时按进程区分 Rust 与 Node WebSocket。
6. 说明已确认事实、证据强度、不确定项和最小解决路径。
7. 修改前说明文件、影响范围、备份和回滚方式。
8. 只执行用户明确授权的修改。
9. 修改后复查受影响网络层；WebSocket 要核对真实 socket 和对应的模型响应或远控功能。

不要读取、输出或修改 Token、Cookie、Authorization 或 API Key。不要把单次 DNS 差异写成污染，不要把一次解析地址写入 hosts，也不要凭空猜测 DNS、网关或代理地址。
