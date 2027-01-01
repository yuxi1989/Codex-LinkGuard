# DNS 污染判定证据模型

## 目标

本文件定义“DNS 异常”和“疑似 DNS 污染”的区别。单次解析异常或单个源结果不同，都不能直接证明 GFW DNS 污染。

## 证据要求

### clean

满足以下条件时，可判定当前样本支持正常：

- 至少两个真正独立的 DNS 源成功
- 每个已请求记录类型均有独立成功源且地址结果一致；空答案、仅 CNAME、缺少 AAAA 证据均不能证明全链路干净
- 没有命中配置的 Fake-IP 网段
- 没有发现 hosts 或本地覆盖
- TCP、TLS 或 HTTPS 探针没有对应异常

### answer_mismatch

表示源结果不同，但原因尚未确定。需要继续排除：

- CDN 地区调度
- IPv4/IPv6 差异
- CNAME 链不同
- 解析器缓存差异
- 代理远程解析
- Clash Fake-IP
- hosts 固定映射

### suspected_pollution

只有在以下证据同时出现时，才允许使用该结论：

- 本地或网关 DNS 持续返回异常结果
- 至少两个独立参考源持续返回另一组结果；或命中下方“污染指纹”路径
- 已排除 CDN、IPv4/IPv6、Fake-IP、hosts 和缓存因素
- 参考源的查询路径和本地源不同
- 目标地址或链路结果与异常解析结果相互印证
- 至少连续三次采样保持相同趋势

该结论仍表示“疑似”，不表示已经证明流量一定被 GFW 处理。

#### 污染指纹路径（工具 v0.2.0 起）

当国内网络下只有一个 DoH 源可达、无法满足“两个独立参考源”时，以下组合也允许判为 `suspected_pollution`：

- 明文源（system + UDP 53）返回 **至少 4 组互不相同的答案**（随机假 IP 指纹）
- 至少一个 DoH 源返回与**全部**明文答案组都不同的答案
- 至少一个 DoH 路径与明文路径不同
- 已知注入段命中（如 `157.240.`/`31.13.`/`199.59.`/`162.125.`）作为**加权证据**提升置信度，但不能单独触发结论；明文源命中（`known_injection_prefix_hit`）和 DoH 源命中（`doh_known_injection_prefix_hit`）分开记录

**置信度反映证据完整度，不反映污染严重程度。** 分层如下：

| 情形 | reason code | 置信度 |
|---|---|---|
| 有干净 DoH 基准 + 明文命中注入段 | `clean_reference_available` | 0.90 |
| 有干净 DoH 基准 + 明文未命中注入段 | `clean_reference_available` | 0.84 |
| 无干净基准（DoH 也全异常）+ 明文命中注入段 | `no_clean_reference` | 0.76 |
| 无干净基准 + 明文未命中注入段 | `no_clean_reference` | 0.72 |

“干净基准”指与全部明文答案组都不同、且未命中已知注入段的 DoH 答案组。无干净基准时仍能判 `suspected_pollution`，但证据从「与已知正确值对照」降级为「多源统计异常」——判定成立，可信度降低。此时不能回答“正确 IP 是什么”，也不能定位注入发生在哪一环。

权威样本（判定逻辑回归测试只认这两类实机捕获，不用本机数据）：

- `tests/fixtures/server2019-chatgpt-pollution.json`（Windows Server 2019）：system + 7 个 UDP 源返回 Facebook/Twitter/Dropbox 段地址，腾讯 DoH 返回正确 `104.18.32.47`/`172.64.155.209`。
- `tests/fixtures/client2-{chatgpt,api-openai}-pollution.json`（第二台客户端，直连 DoH=False）：明文源全部发散；chatgpt.com 腾讯 DoH 返回正确 Cloudflare 地址，api.openai.com 两个 DoH 也返回注入地址、无任何干净基准。后者证明指纹规则能在「找不到干净参考源」时仍判出污染，这是旧「两个独立干净源」规则做不到的。

> **本机数据不作为判定依据**：修复后的本机解析结果稳定、干净，不能代表污染场景。测试和证据基线一律使用上面的实机捕获样本，禁止用本机实时 DNS 结果替代或推翻它。本机探针只用于观察当前状态，不参与污染判定结论的校准。

该路径仍要求连续采样复核；单次命中只算 `answer_mismatch` 或单样本 suspected，不能跨域名外推。

### blocked_after_dns

DNS 结果基本正常，但所测路径的 TCP、TLS、HTTPS 或 WebSocket 传输失败时，应使用该分类，不应归为 DNS 污染。若直连失败但显式代理未见传输失败，必须分别报告路径，不将直连异常当成代理失败。HTTP 101 但升级头无效或早断也不是 WebSocket 成功。

### insufficient_evidence

出现以下情况时必须使用：

- 只有一个 DNS 源
- 所有源经过同一代理出口
- 只有单次失败
- 没有记录传输方式和出口路径
- 结果可能由 CDN 或 IPv6 调度解释
- 没有排除 Fake-IP 或 hosts

## 必须记录的来源信息

每个 DNS 结果至少记录：

- source_id
- resolver_operator
- transport
- path
- egress_id
- source_group
- direct_or_proxy
- observed_at
- record_type
- answers
- cname_chain
- ttl
- rcode

## 结果枚举

- clean
- answer_mismatch
- cdn_variation
- local_override
- fake_ip_suspected
- resolver_error
- suspected_pollution
- blocked_after_dns
- insufficient_evidence

### 工具判定与 Agent 判定的边界

`tools/dns_probe.py` v0.2.0 可自动输出 6 种：`clean`、`answer_mismatch`、`insufficient_evidence`、`fake_ip_suspected`、`suspected_pollution`、`blocked_after_dns`。

其余 3 种（`cdn_variation`、`local_override`、`resolver_error`）保留在枚举中，由 Agent 结合多源证据、hosts 检查和链路结果判定，工具不自动输出。`resolver_error` 指所有源均返回 RCODE 错误且无可用答案，工具当前归入 `insufficient_evidence`。

## Agent 规则

Agent 不得把 answer_mismatch、NXDOMAIN、Fake-IP 命中或单次超时直接写成“DNS 污染”。

Agent 还必须区分“解析结果”和“解析路径”：

- 系统 DNS 与 DoH 结果一致，不证明请求经过代理节点。
- 网关 DNS 返回正常，不证明网关内部使用 DoH。
- Clash/VPN 的界面设置不等于内核实际生效配置。
- 判断代理或 DoH 路径必须检查系统代理、TUN、DNS 劫持、内核配置、连接目标或日志。

Agent 必须先复核当前机器状态，并在修复后重新采样。