# Windows DNS 只读检测脚本（0.3.0）

支持目标：Windows 10/11、Windows Server 2019（Windows PowerShell 5.1），无需管理员、Python 或安装额外模块。脚本采用标准 .NET API；PowerShell 7 可读诊断，但若运行时不支持创建文件时设置私有 ACL，JSON 写入会安全拒绝。当前 Mac 不能验证 Windows 运行时，仓库提供 Windows 离线 fixture，须以 CI / 真机结果为准。

## 使用

- `check-codex-dns.ps1`：A、AAAA 分开采样，系统解析、配置 DNS / 公共 UDP 与 DoH wire 对比；Fake-IP、本地 hosts 命中和 TCP/TLS/HTTPS 分层观测。
- `run-codex-dns-check.bat`：双击启动入口，保持窗口。

```powershell
# 默认只输出摘要，不生成文件
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-codex-dns.ps1 -NoPause

# 显式直连 HTTP/DoH；连续 3 轮
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-codex-dns.ps1 -NoPause -Direct -Samples 3

# 用户已知的 HTTP CONNECT 代理，仅按真实配置地址填写
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-codex-dns.ps1 -NoPause -Proxy http://127.0.0.1:7897

# 可选新 JSON 报告（目录须存在，不允许覆盖）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\check-codex-dns.ps1 -NoPause -Direct -OutJson .\dns-evidence.json
```

参数：`-Samples`（1–10，默认3）、`-TimeoutSec`（1–30，默认3）、`-Domains`、`-Direct`、`-Proxy`、`-SkipLink`、`-OutJson`、`-NoPause`。不指定 `-Direct` 或 `-Proxy` 时，HTTP 使用 Windows OS 代理策略，路径标为 unknown、所有 DoH 共享同一证据组；此模式不声称知道代理实际出口。显式 `-Proxy` 和 `-Direct` 互斥；只接受无凭据、无路径/查询/片段的 HTTP 代理。UDP 与 TCP/TLS 始终直接探测，代理可能仍由 TUN 等系统行为转发，不能从本探针推断 Codex 实际进程路径。

## 证据与判定

- 协议：连接 UDP socket 只接收指定 UDP 对端；检查 DNS 事务 ID、QR/opcode、TC、唯一问题、名称/类型/class 和长度；仅接受 answer section 中从问题 owner 到 CNAME 目标的合法 A/AAAA。拒绝截断、错误 owner、压缩循环和歧义 CNAME；NXDOMAIN、SERVFAIL、空答案不算成功。DoH 采用固定官方 HTTPS wire POST（application/dns-message），验证 HTTP200、类型、大小和相同 DNS 合同，不跟随重定向、不重试、不关闭证书验证。
- A 与 AAAA 分别比较，按已知 resolver 运营方别名和共享路径组去重。未知系统/网关地址不能证明独立运营方。同一共享代理的两个 DoH 不成为两份独立证据。两组平票只说明答案不同。只有一轮内至少4组独立明文答案、不同且独立 DoH 路径提供另一组，才产生单轮 suspected；同一域、同一地址族至少3轮且严格多数命中才最终 suspected，与 Python 历史聚合一致。单轮 suspected、平票或少数命中只算 answer_mismatch；clean 需要每个尝试的域/地址族所有样本一致且至少两个独立有效源。Fake-IP 识别整个 198.18.0.0/15。详细规则见 [DNS判定](../../diagnosis/dns-verdict.md)。
- 交叉结果不能证明 DNS 污染、网关 DoH 或实际应用代理路径；TCP/TLS 记录同一连接，HTTPS 记录选定路径的实际状态。401/403 不等于网络阻断，407 单独标记代理认证失败。Windows 未实现 WebSocket 握手探针；需要此项时使用 Python 层级探针，不能用 HTTPS 成功代替 WS 或模型/远程控制业务成功。
- 系统 resolver 无法提供可靠 TTL/CNAME；异步等候到期不等于 OS DNS 后台工作已取消。配置 DNS 查询失败时不从本地化 netsh 文本猜测地址。此适配器与 Python 共享保守的严格多数采样标准，未知源处理可以更保守，不声称所有边界条件与 Python 字节级等价。主报告兼容公共 [JSON schema](../../schemas/diagnostic-report.schema.json)，保留 `dns_results`、`link_results`、verdict/confidence/path_evidence，并扩展 Windows sample_verdicts。

退出码：0 clean / 1 异常（含 mismatch、fake IP、suspected、blocked_after_dns）/ 4 证据不足、无效参数或私有报告写入失败。

## 隐私与编码

默认仅打印必要统计及结论，不打印原始 DNS/hosts/代理环境、URL/凭据、记录正文或异常文本，也不生成文件。仅明确 `-OutJson` 才在已有目录创建新 JSON 文件；不覆盖，不穿越 reparse-point 目录，文件 ACL 关闭继承并限制当前用户（不支持则拒绝写入）。完整 DNS 证据含用户指定域名和地址，属于本地私有报告，不能直接公开分享。TLS1.2 是当前 PowerShell 进程内设定并在退出时恢复，不改 OS 网络配置。无真实模型/业务调用。

**PowerShell 5.1 要求脚本使用 UTF-8 with BOM。** 保留主脚本和离线 fixture 的 BOM。静态检查：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ..\..\tests\test_windows_dns.ps1
```

fixture 使用合成 DNS 报文、合成裁决和临时私有报告测试；不联网，也不访问真实账号。当前项目不自动修复任何 DNS、hosts、代理、路由、TUN 或账号设置。
