# 分层诊断决策树

LinkGuard 先从用户症状选择检查顺序，再根据证据决定是否进入下一层。每一层只回答自己的问题，不把网络证据直接写成账号结论。

## 症状到检查层

| 症状 | 优先层级 |
|---|---|
| `model_busy` | DNS → TCP → TLS → HTTPS → 账号/服务端边界 |
| `network_retry` | DNS → 代理/TUN → TCP → TLS → HTTPS |
| `request_timeout` | DNS → 代理/TUN → TCP → TLS |
| `connection_failed` | DNS → 代理/TUN → TCP → TLS |
| 模型断流 / `os error 54` / Rust Responses 或 Remote Control 握手失败 | [Rust WebSocket 代理路径](../diagnosis/rust-websocket-proxy.md) → 实际 socket → 同版本 doctor A/B → 对应业务复验 |
| 普通模型正常但 Node/durable/Dot 会话控制失败 | [Node WebSocket 代理路径](../diagnosis/node-websocket-proxy.md) → 实际 socket、路由 → 单次 A/B → 控制功能复验 |
| `account_suspicion` | DNS → 代理/TUN → TCP → TLS → HTTPS → 账号/服务端边界 |

## 结果到下一步

```text
DNS clean
  ├─ TCP/TLS/HTTPS 失败 → blocked_after_dns / 链路问题
  ├─ TCP/TLS/HTTPS 成功 → 仅支持已测路径可达；若桌面 WebSocket 仍失败，检查实际应用进程代理路径
  └─ 结果不一致 → 排除 CDN、IPv4/IPv6、缓存、Fake-IP 和共享代理路径

Fake-IP
  └─ 检查 Clash/VPN 的 Fake-IP、TUN 和 DNS 劫持，不直接判为上游污染

持续 mismatch + 独立路径 + 链路印证
  └─ 才能进入 suspected_pollution，随后请求用户授权修复
```

## 路径证据边界

- `resolution_path=proxy` 表示探针通过显式代理发起请求，不证明所有应用都走该代理。
- `doh_verified=true` 表示该探针成功完成 DoH 请求，不证明系统或网关的所有 DNS 都使用 DoH。
- 系统 DNS 与 DoH 答案一致，只能说明结果一致，不能证明请求经过代理节点。
- 网关 DNS 返回正常，不能证明网关内部使用 DoH。
- `evidence_level=observed` 表示工具直接观察到，`inferred` 表示推断，`unknown` 表示缺少路径证据。
- 环境变量存在或 Chromium/CLI 使用代理不证明 NodeService 或 Rust WebSocket 使用同一代理。
- `--link-probe` 的 HTTPS 阶段可以走显式代理，TCP/TLS 阶段当前是直连观察，不能把两者合并为同一条代理链路。
