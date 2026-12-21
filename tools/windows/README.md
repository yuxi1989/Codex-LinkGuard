# Windows DNS 只读检测脚本

适用于 Windows 10/11 与 Windows Server 2019，PowerShell 5.1+，无需管理员、无需 Python。

## 文件

- `check-codex-dns.ps1`：主脚本。系统解析 + 网关/公共 UDP DNS（7 源）+ DoH JSON（4 源）交叉比对；检查 Fake-IP、hosts、代理环境、TCP/TLS 链路。
- `run-codex-dns-check.bat`：双击启动器，绕过执行策略并保持窗口。文件名与内容为纯 ASCII，避免中文文件名在某些系统上的关联异常。

## 用法

```powershell
# 推荐：双击 run-codex-dns-check.bat

# 命令行 / Server Core / 计划任务
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-codex-dns.ps1 -NoPause

# 指定采样与域名，导出证据
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-codex-dns.ps1 -Samples 3 -Domains chatgpt.com,api.openai.com -OutJson .\evidence.json
```

参数：`-Samples`（默认 3）、`-Domains`、`-TimeoutSec`（默认 3）、`-Direct`（不走代理做 DoH）、`-SkipLink`、`-OutJson`、`-NoPause`。

退出码：`0` clean / `1` 异常 / `4` 证据不足。

## 判定规则

遵循 `diagnosis/dns-verdict.md`。每个样本支持 `clean`、`answer_mismatch`、`insufficient_evidence`、`suspected_pollution`、`fake_ip_suspected`；连续 3 次命中同一结论才升级为域名级结论。

污染指纹：明文源返回 ≥4 组不同答案，且至少一个 DoH 源答案与全部明文组不同 → `suspected_pollution`。已知注入段（Facebook/Twitter/Dropbox）为加权证据，不单独定论。

## 编码注意事项（重要）

`check-codex-dns.ps1` **必须保存为 UTF-8 with BOM**。PowerShell 5.1 对无 BOM 的 UTF-8 按 ANSI 解码，中文注释会导致语法解析失败。任何编辑器修改后都要保持 BOM。

Server 2019 兼容点：显式设置 TLS 1.2；`Get-DnsClientServerAddress` 失败时回退 `netsh`；`-NoPause` 供无交互桌面使用。

## 只读声明

不修改 DNS、hosts、路由、代理、TUN 或账号配置。不读取凭据。证据 JSON 可能含完整域名、IP 与端口，请私密保存。
