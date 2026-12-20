# DNS 污染判定证据模型

## 目标

本文件定义“DNS 异常”和“疑似 DNS 污染”的区别。单次解析异常或单个源结果不同，都不能直接证明 GFW DNS 污染。

## 证据要求

### clean

满足以下条件时，可判定当前样本支持正常：

- 至少两个真正独立的 DNS 源成功
- 源结果在目标类型允许的范围内一致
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
- 至少两个独立参考源持续返回另一组结果
- 已排除 CDN、IPv4/IPv6、Fake-IP、hosts 和缓存因素
- 参考源的查询路径和本地源不同
- 目标地址或链路结果与异常解析结果相互印证
- 至少连续三次采样保持相同趋势

该结论仍表示“疑似”，不表示已经证明流量一定被 GFW 处理。

### blocked_after_dns

DNS 结果基本正常，但 TCP、TLS 或 HTTPS 失败时，应使用该分类，不应归为 DNS 污染。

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

## Agent 规则

Agent 不得把 answer_mismatch、NXDOMAIN、Fake-IP 命中或单次超时直接写成“DNS 污染”。

Agent 还必须区分“解析结果”和“解析路径”：

- 系统 DNS 与 DoH 结果一致，不证明请求经过代理节点。
- 网关 DNS 返回正常，不证明网关内部使用 DoH。
- Clash/VPN 的界面设置不等于内核实际生效配置。
- 判断代理或 DoH 路径必须检查系统代理、TUN、DNS 劫持、内核配置、连接目标或日志。

Agent 必须先复核当前机器状态，并在修复后重新采样。