# Agent 最短诊断流程

按症状选择最短取证路径，避免默认加载全部 DNS、代理或历史文档。先读 [AGENTS.md](../AGENTS.md)。模型断流（含 `os error 54`）或 Rust Responses/远控握手失败，直接读 [Rust WebSocket 专项](../diagnosis/rust-websocket-proxy.md)；普通模型可用而 Node/durable/Dot 控制失败，读 [Node WebSocket 专项](../diagnosis/node-websocket-proxy.md)。这两类故障均先检查实际进程路径，不必默认运行 DNS 探针。

## WebSocket 症状：本地优先

```bash
python3 tools/dns_probe.py --symptom stream_disconnect
python3 tools/dns_probe.py --symptom websocket_failure --websocket-stack node
```

不运行 DNS 或出口 IP 查询、不创建模型会话；当前实现仅在 macOS/Linux 上读候选进程 socket 和 Rust 日志计数（没有原始日志或认证数据）。Windows 或权限不足则报告不可用/未知，按专项手册人工取证。若已确认要检查独立探针路径，显式加 `--link-probe`；该探针不证明业务会话成功。不把已配置代理或公网对端直接写成代理验证/绕过结论。应用专项默认返回 `insufficient_evidence`、退出码 4，表示还需要功能复验，不代表程序执行失败。

## DNS 症状：一条命令

```bash
python3 tools/dns_probe.py --domain chatgpt.com --output summary
```

摘要只包含结论、置信度、源数量、状态统计、原因代码和建议动作，不输出重复 IP。需要证据时再运行：

```bash
python3 tools/dns_probe.py --domain chatgpt.com --output markdown
```

## 决策表

| 结果 | 下一步 | 是否修改系统 |
|---|---|---|
| `clean` | 继续观察 | 否 |
| `fake_ip_suspected` | 检查 Clash/代理 Fake-IP、TUN、DNS 劫持 | 未授权时否 |
| `answer_mismatch` | 排除 CDN、IPv4/IPv6、缓存和代理路径，连续采样 | 否 |
| `insufficient_evidence` | 增加独立源或完善报告 | 否 |
| `suspected_pollution` | 读取对应系统 playbook，先备份再请求授权 | 仅授权后 |

## 只读取必要文件

1. [AGENTS.md](../AGENTS.md)：安全和授权
2. [诊断决策树](diagnostic-decision-tree.md)：如果当前症状尚不明确
3. [报告模板](../reports/latest.md) 不是证据；只有本机 Git 忽略的 `reports/generated/latest.md` 或用户指定报告有真实检测时间才作为当前证据
4. 一个与症状对应的诊断文件；仅 DNS 问题才默认读 `diagnosis/dns-verdict.md`
5. 需要修复时，读一个对应 playbook（专项已给出完整修复流程则无需额外加载）

不要默认读取完整历史报告、原始抓包、SQLite、全部 playbooks 或完整 JSON 结果。

## 证据升级

- 摘要显示 `answer_mismatch` 时，再读取完整 Markdown。
- 需要复核 IP、TTL、CNAME 或传输路径时，再读取 JSON。
- 需要修复时，只读取当前系统对应的一个 playbook。
- 单次差异不能写成 DNS 污染，连续三次且有独立源后才可进入 `suspected_pollution`。
- 结果与 DoH 一致不等于经过代理节点，网关返回结果也不等于网关使用 DoH。
- 需要判断路径时，必须检查 Clash/VPN 版本、内核配置、系统代理、TUN、DNS 劫持和实际连接；探针报告中的 `path_evidence` 记录本机可观察证据。
