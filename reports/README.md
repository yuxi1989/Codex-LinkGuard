# Reports

`latest.md` 是给 Agent 读取的当前检测报告位置。

## 使用要求

- 只有填入真实检测结果后，Agent 才能使用该报告判断当前状态。
- 检测时间为空时，报告只是模板。
- 报告必须注明来源、工具版本、知识库版本和证据模式。
- 公开仓库中不得提交包含 Token、Cookie、Authorization、API Key、完整代理认证信息或不必要本机路径的报告。
- 本机报告可以保留完整 IP 和域名，但不要把报告、原始日志、抓包或快照提交到公开仓库。

## 回填命令

从探针 JSON 生成 `latest.md`（只写报告文件，不改网络配置）：

```bash
python3 tools/dns_probe.py --domain chatgpt.com --link-probe --output json > /tmp/probe.json
python3 tools/report_export.py --input /tmp/probe.json --output reports/latest.md
```

连续采样用 `history_probe.py --snapshot reports/snapshot.json`，再从快照中取 `samples[-1]` 写入临时 JSON 后导出。工具只会复制探针证据字段，不会读取凭据。
