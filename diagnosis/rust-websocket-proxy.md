# Codex Rust WebSocket 代理绕过

## 命中条件

普通网页/API HTTPS 可达，但 Codex 模型断流，报 `stream disconnected before completion: Connection reset by peer (os error 54)`，或模型 WebSocket 预热反复失败。远程控制可能同时报错，也可能是独立故障。

- `codex_api::endpoint::responses_websocket`：模型 Responses 流。
- `codex_app_server_transport::transport::remote_control::websocket`：远程控制连接。
- Chromium、NodeService、Rust 是不同网络栈；`NODE_USE_ENV_PROXY=1` 不保证 Rust 使用代理。[Node/durable 专项手册](node-websocket-proxy.md) 适用于另一传输，不要混用开关。

错误码本身不能证明代理绕过、DNS 污染、限流或账号异常。HTTPS 200 也不能证明实际模型 WebSocket 已走代理。

## 1. 只读取证

1. 确认客户端版本、实际 Rust app-server PID、系统代理/监听端口、TUN/透明代理状态，及是否已有环境代理。只输出相关变量的存在性或脱敏值。
2. 检查当前失败时间和进程的日志。macOS 可能使用 `~/.codex/logs_2.sqlite`（用 SQLite 只读连接，核对当前 schema）及 `~/Library/Logs/com.openai.codex/`；路径和字段随版本变化。仅记录时间、日志 target、错误类型、成功/失败次数和进程归属，不导出完整日志、会话数据或凭据。
3. 采样实际故障 PID 的 TCP 对端（macOS：`lsof -nP -a -p "$PID" -iTCP`）。短连接应在有限观察窗采样；在 TUN 关闭且有物理路由证据的情况下，公网 IPv4/IPv6 对端才支持直连判断。其他 HTTP socket 走本地代理不代表这次 WebSocket 同样走代理。
4. 对当前实际目标做一次经已确认代理的无鉴权探测；401/403 或 400 表示收到 HTTP 响应，不等于 WebSocket 升级成功。取证规则与平台命令见 [共享 socket 证据方法](node-websocket-proxy.md#只读取证)。

## 2. 优先验证 Codex 自身的代理特性

使用 **实际运行的同一版本二进制**，不要拿另一个 PATH 上的 CLI 代替桌面内置版本。在 macOS 可从实际进程定位应用包内的 CLI；不要假定固定安装路径。

```bash
# CODEX_BIN 为刚确认的绝对路径。
"$CODEX_BIN" --version
"$CODEX_BIN" features list
"$CODEX_BIN" doctor --help
```

只有在当前版本列出 `respect_system_proxy` 且支持下列 doctor 选项时才执行。该特性在已验证版本中是 experimental；以后可能改名、稳定、移除或默认开启。若已启用，不要为了重现故障自动关闭。

用相同机器、同一代理、同一二进制、相同环境做两次**独立诊断进程**；基线先记录当前有效状态，避免既有 HTTP_PROXY 等变量混淆。不要改全局变量，不要重启正在工作的 GUI。

```bash
# A：当前默认配置
"$CODEX_BIN" doctor --network-only --summary --no-color
# B：仅本次进程启用原生系统代理
"$CODEX_BIN" doctor --enable respect_system_proxy --network-only --summary --no-color
```

若当地版本只支持配置覆盖，可在确认 `doctor --help` 接受 `-c` 后使用 `-c features.respect_system_proxy=true`。不要假设旧版支持相同选项。doctor 使用正常客户端能力检测，不手动提取认证材料。比较：

- HTTPS 与 Responses WebSocket 是否分别成功；HTTP 101 才代表握手升级成功。
- 实际诊断进程的 socket 是否从公网直连变为当前本地代理。
- 在必要时只复测一轮，避免连续大量请求。若 B 失败，保持未修复结论。

若原生特性不支持或未通过，可在**独立测试进程**内按实际已确认的代理地址尝试显式 `HTTP_PROXY` / `HTTPS_PROXY`（核对大小写冲突、必要的 `NO_PROXY`）；不在登录会话全局注入，不将测试命令中的代理地址硬编码进用户配置。先验证实际 socket，再考虑持久化。两种方案不要同时改变。

## 3. 已授权后持久化与回滚

当原生 A/B 通过时，优先只改变 Codex 这一项：

```toml
[features]
respect_system_proxy = true
```

合并到现有 `[features]`，不要创建重复表或覆盖其它配置。定位实际 CODEX_HOME（默认 `~/.codex`）和 `config.toml`，以原有权限安全备份，记录原值是否存在。若 CLI 提供原生写入接口并确认帮助，使用：

```bash
"$CODEX_BIN" features enable respect_system_proxy
```

解析 TOML 或核对差异，确认仅预期字段改变。新进程再运行不带覆盖参数的 doctor；保留 Node、系统代理、DNS、TUN 现状。等待任务安全结束，请用户完全退出并重开桌面应用；不强杀、不要求重启 macOS。

回滚时恢复原值（原来无该字段则移除新增行，原来为 false 则还原 false）；若无其它并发修改，才可使用备份。不要覆盖重启间用户新增的配置。

## 4. 验收区分三层

| 证据 | 能证明什么 |
|---|---|
| doctor HTTP 101 | 同版本诊断进程握手升级 |
| 临时真实模型请求完成，实际 socket 走代理 | 新 CLI 的业务响应成功 |
| 冷启动桌面新 PID 的 Responses WebSocket 成功、实际 turn 完成、无新 reset 或公网直连 | 桌面模型断流案例恢复 |

如果用户授权一次真实模型测试，可用当前版本支持的 `exec --ephemeral` 执行简短无工具应答（例如 PONG），在无项目目录、只读沙箱运行，不读取文件、不创建持久会话。它可能消耗额度，doctor 本身不证明完整模型应答。

远程控制需要另行验证真实会话创建、读取、续接/手机控制；“连接循环已启动”、Responses HTTP 101 或模型响应成功都不等同于远程控制成功。故障若持续，应单独检查实际传输、权限及注册状态。

## 5. 已验证案例（脱敏）

2027-01-01，macOS 桌面内置 CLI `0.180.0-alpha.5.1`。重启后系统 HTTP/SOCKS 代理正常，TUN 关闭，原 Node 环境代理开关仍有效。Rust app-server 却实际尝试 IPv4、IPv6 公网连接；Responses 握手失败，旧进程日志中的远程控制重连尝试编号升至 337（不能作为新进程故障指标）。

| 实测条件 | 结果 |
|---|---|
| 默认配置（无显式代理环境变量） | 两次 Responses WebSocket 失败，普通 HTTPS 可达；捕获 IPv6 直连 |
| 仅 `--enable respect_system_proxy` | 两次 HTTP 101；4 项诊断全通过，实际 socket 指向本地代理 |
| 仅测试进程显式环境代理 | HTTP 101，同样经已确认本地代理 |
| 持久开启原生特性 | 无覆盖参数 doctor 4/4；临时真实 PONG 7.71 秒完成 |
| 用户正常退出并冷启动桌面 | 新 app-server 两次建立 Responses WebSocket，实际 turn/completed；采样 10 条 TCP 全走本地代理，无新 reset |

结论：该版本的模型 Responses WebSocket 随原生代理开关恢复。无需全局注入代理环境变量，也无需开启 TUN。未独立完成手机 Remote Control 端到端验收，不把它写成已修复；此为单机案例，不保证所有平台或版本。

## 参考

- [OpenAI 官方网络建议](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)
- [openai/codex #52393](https://github.com/openai/codex/issues/52393)：用户报告 Rust Remote Control 的系统代理特性对照，HTTP 101 不代表完整远控成功。
- [openai/codex #53992](https://github.com/openai/codex/issues/53992)：用户报告 Rust 和 Electron 传输的代理差异。

Issue 是社区复现而非官方修复保证；命令和结论以当前安装版本的真实帮助、socket 和验收为准。
