# Reports

`latest.md` 是 Git 跟踪的固定模板；本机真实报告默认保存至 Git 忽略的 `generated/latest.md`。

## 使用要求

- 只有填入真实检测结果后，Agent 才能使用该报告判断当前状态。
- 检测时间为空时，报告只是模板。
- 报告必须注明来源、工具版本、知识库版本和证据模式。
- 公开仓库中不得提交包含 Token、Cookie、Authorization、API Key、完整代理认证信息或不必要本机路径的报告。
- 本机报告可以保留完整 IP 和域名，但不要把报告、原始日志、抓包或快照提交到公开仓库。

## 回填命令

从探针 JSON 生成本机私有报告（不覆盖模板，不改网络配置）：

```bash
python3 tools/dns_probe.py --domain chatgpt.com --link-probe --output json > /tmp/probe.json
python3 tools/report_export.py --input /tmp/probe.json --output reports/generated/latest.md
```

连续采样用 `history_probe.py --snapshot reports/snapshot.json`，再从快照中取 `samples[-1]` 写入临时 JSON 后导出。工具会脱敏 URL 用户信息和已知敏感字段；仅本机保存报告。POSIX 输出以 0600 权限创建；Windows 需确认本机文件 ACL。切勿手动将原始证据写入跟踪模板。
