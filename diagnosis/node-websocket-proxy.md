# 桌面 Node WebSocket 代理绕过

若模型本身断流或日志指向 Rust Responses / Remote Control，先读 [Rust WebSocket 代理绕过](rust-websocket-proxy.md)。本页保留 Node/durable 专项和共享 TCP 取证方法。

## 适用症状

ChatGPT/Codex 桌面端的普通 HTTP 请求、模型回复、终端或文件访问正常，但 Dot 无法读取、创建或续接本地 Codex 会话；Cloud / Long-lived host 长时间重连，或远程设备控制握手超时。日志可能出现：

- `app_server_connection.websocket_error`、`hostKind=durable`、`transport=websocket`
- `ECONNRESET`、`ETIMEDOUT`、WebSocket close code 1006 / `open_timeout`

这些错误是检查线索，不等于 DNS 污染、账号异常或全部 WebSocket 故障。不同桌面版本、平台和功能使用的传输可能不同。

## 为什么系统代理正常仍然失败

桌面应用可能同时使用多个网络栈：

| 网络栈 | 常见用途 | 代理行为 |
|---|---|---|
| Chromium/Electron 网络进程 | 页面、部分 REST 请求 | 通常读取系统代理/PAC |
| NodeService / Node WebSocket 客户端 | 部分后台连接、durable host | 可能需要明确的 HTTP(S) 代理 Agent 或 Node 环境代理开关 |
| Rust Codex app-server | 会话执行、部分模型与远程链路 | 有自己的网络及代理选择逻辑 |

`HTTP_PROXY` / `HTTPS_PROXY` 存在于进程环境，不能证明该次请求经过代理。支持环境代理的 Node 版本可以使用 `NODE_USE_ENV_PROXY=1`，但自定义连接、Agent、SOCKS 路径和较旧运行时仍可能忽略它；桌面应用的内置运行时不等于终端的 Node 版本。

官方网络指南目前列出 ChatGPT 的 `wss://ws.chatgpt.com` 和 Codex 的 `wss://chatgpt.com/`；公开的 durable host 故障报告还涉及 `codex-cloud-backend.chatgpt.com`。使用当前版本实际观察到的目标，不把任一端点当作所有功能的唯一地址，也不以共享 CDN IP 反推出唯一主机名。

## 只读取证

1. 确认桌面版本、故障功能、当前系统代理、TUN 状态及实际代理端口；不要猜测地址。先区分“模型正常、会话控制失败”和模型采样本身失败。
2. 从最近的桌面诊断日志定位**故障时间、进程、transport、hostKind 和错误码**。macOS 可检查 `~/Library/Logs/com.openai.codex/` 下相关日期的日志（位置可能随版本变化），只摘取所需字段，不上传原始日志或私有会话数据。
3. 确认实际出错进程（例如 app-server-host 对应的 NodeService），而不是只检查终端、Codex CLI 或 Chromium 网络进程。查看该进程的环境代理键和 `NODE_USE_ENV_PROXY` 状态；只输出选定字段的存在性或脱敏值，不打印完整环境（可能含认证凭据）。
4. 将重连日志时间与该进程 TCP 对端对应。macOS 示例（先填入**当前观察到的** PID 和公网 IPv6 地址，仅在本机保留详细结果）：

   ```bash
   lsof -nP -a -p "$PID" -iTCP
   route -n get -inet6 "$PEER_IPV6"
   ```

   短连接可能需在一次有限观察窗口内进行数次采样。连接到本地代理端口支持显式代理路径；连接公网地址只有结合物理网卡、TUN/透明代理状态才可判为可能直连，不能仅凭远端 IP 判断。Windows 可使用指定进程的 `Get-NetTCPConnection -OwningProcess <PID>`，Linux 可使用对应 PID 的 `ss -tpn` 与路由证据。不要结束进程或采集无关连接。
5. 在用户允许进行网络探测时，单次比较当前实际目标的显式代理路径与直连路径。使用正常 TLS 验证，不带账号 Token、Cookie 或 Authorization：

   ```bash
   # PROXY_URL 应来自当前确认的本地 HTTP 代理地址，不应包含凭据。
   curl --http1.1 --proxy "$PROXY_URL" --noproxy '' \
     --connect-timeout 4 --max-time 8 -sS -o /dev/null \
     -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
     -H 'Sec-WebSocket-Version: 13' \
     -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
     -w 'http=%{http_code} connect=%{http_connect} tls=%{ssl_verify_result}\n' \
     "https://$TARGET_HOST/"
   ```

   若已确认故障 IPv6 地址属于当前实际域名，可用一次 `curl --noproxy '*' -6 --resolve "$TARGET_HOST:443:[$PEER_IPV6]" …` 作对照；保留相同域名/SNI、TLS 校验及超时，仅改变路径。不要把观察地址持久写入 hosts。HTTP CONNECT/TLS 成功或 200/401/403/404 仅说明收到传输/HTTP 响应；只有 101 表示该探测完成升级，且仍不等于认证后的桌面会话成功。探针的路径也不等于应用路径。

## 判定与证据门槛

- 代理变量存在、HTTPS 成功，但 WebSocket 重连失败：先保持为**疑似应用级代理绕过**。
- 同一故障进程的实际公网直连、物理路由、重置时间一致，且同一目标显式代理可达：支持应用级代理绕过（非单纯 DNS 问题）。
- 单变量修复后进程继承代理开关、socket 改走本地代理、目标连接初始化成功、同一用户功能恢复：支持该版本与该传输的因果诊断。若任何一步未观察到，应明确降级结论。
- 若 WebSocket 已正常连接但仍无法控制会话，单独排查权限、连接注册、服务端与其他传输。不要把其他功能故障或 `model_busy` 直接归因于该问题。

## 修复（仅获得授权后）

### 首选：进程级单次 A/B

先备份或记录现有环境和运行中的任务。等待生产部署、提交、编辑等任务安全结束，请用户正常退出桌面应用。保留已经验证有效的代理地址及 DNS/TUN 配置，只改变一个变量。

在 macOS、应用已经完全退出且 `open -h` 确认支持 `--env` 时，可请用户用实际安装的应用名临时启动：

```bash
/usr/bin/open --env NODE_USE_ENV_PROXY=1 -a ChatGPT
```

如果实际 NodeService 原本缺少 HTTP(S) 代理变量，需单独核对并按用户授权为该次启动提供正确的代理值，不能硬编码本机常见端口或改写所有子进程的网络。若原应用名不同，先确认安装位置。不要修改签名应用包、应用内部 JS、认证或安全设置；禁止强制退出进行中的会话。此命令对已运行进程不生效，此次启动结束后可恢复普通启动。

在支持该开关的其他平台或版本上，同样先做进程级启动验证。没有明确成功前不要跨平台复制持久化命令，也不要把更改 Codex Rust app-server 的配置等同修正 NodeService。

### 可选：macOS 用户级持久化

只有用户明确希望从原图标启动也生效，并接受其他支持此变量的 Node 程序可能受到影响，才考虑用户级方案。在单次 A/B 成功后，记录原有 `launchctl getenv NODE_USE_ENV_PROXY` 值；仅在用户级 GUI session 设置 `launchctl setenv NODE_USE_ENV_PROXY 1`，不写入全局代理 URL 或系统级配置。

若需在重新登录后保持，可创建一个新、无冲突的用户 LaunchAgent（`~/Library/LaunchAgents/`），`ProgramArguments` 为 `/bin/launchctl`、`setenv`、`NODE_USE_ENV_PROXY`、`1`，`RunAtLoad=true`，不使用 KeepAlive。先检查同名项，使用 `plutil -lint`，加载当前 GUI 用户域并确认执行退出码 0，再检查 `launchctl getenv NODE_USE_ENV_PROXY`。不覆盖任何既有启动项，提示登录项可能存在启动顺序、应用更新后的兼容性差异；正常图标冷启动、重新登录后仍须复验。

回滚：卸载并移除**本次新建且已确认的**用户 LaunchAgent，恢复之前记录的环境值；若原值不存在才用 `launchctl unsetenv NODE_USE_ENV_PROXY`，再正常重启相关应用。不要清除用户已有代理配置。若只需一个应用受影响，优先专用启动器而非用户级全局开关。

### 复验与后续

- 确认新进程而不是旧进程继承开关；核对 socket 对端、路由和当前 WebSocket 初始化/重连状态。
- 用独立无项目测试会话验证创建、读取、续接和应答；有新测试权限时仅发送最小测试消息，不读文件、不改项目。
- 确认原有普通模型请求、终端、代理、DNS 和 TUN 配置未被意外改变。
- 如果开关无效，先检查真实 NodeService 的继承、运行时支持及其他连接栈；若确需透明代理/TUN，另行获得授权，并分别验证 IPv4 和 IPv6 捕获。不要自动禁用 IPv6 或扩大网络变更。

## 已验证案例（脱敏）

2026-12-28，macOS 桌面 ChatGPT 26.1218.51550：系统 HTTP/SOCKS 代理已存在，TUN 关闭；普通模型及终端正常，但 Dot 会话控制超时。故障 NodeService 未启用环境代理开关，实际公网 IPv6 直连并出现 `ECONNRESET`；相同目标代理 TLS/HTTP 可达。独立 Node A/B 切换开关后，请求从重置变为 HTTP 成功。桌面单次启动加入开关后，durable host 初始化成功、进程 socket 改走本地代理、独立测试会话创建/读取/续接通过；用户授权的用户级设置随后从原图标冷启动复验成功。该案例不证明所有 WebSocket 或所有版本受同一实现影响。

## 参考资料

- [OpenAI 官方网络建议：ChatGPT 与 Codex WebSocket](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)
- [Node.js 官方环境代理配置](https://nodejs.org/learn/http/enterprise-network-configuration)
- [openai/codex #49829：Dot/Cloud durable WebSocket 代理故障及用户复现](https://github.com/openai/codex/issues/49829)（macOS 及同版本 Linux 有单次启动修复报告）
- [openai/codex #35495：macOS 控制端 WebSocket 与系统代理差异](https://github.com/openai/codex/issues/35495)
- [openai/codex #55557：Windows durable host 代理绕过](https://github.com/openai/codex/issues/55557)
- [openai/codex #66140：另一远程控制传输即使有开关仍失败](https://github.com/openai/codex/issues/66140)

Issue 是公开用户报告，不是官方发布修复或保证；每次以当前机器 A/B 验证结果为准。
