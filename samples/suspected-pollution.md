# 示例：suspected_pollution

> 仅用于说明格式，不是当前机器的真实检测结果。

- 结论：suspected_pollution
- 置信度：0.82
- 证据：本地源连续三次返回同一异常地址，两个独立参考源返回另一组结果
- 已排除：Fake-IP、hosts、CDN 调度和 IPv6 差异
- 链路：异常地址无法完成 TCP/TLS，参考地址可以建立连接

## Agent 应如何处理

先备份当前网络配置，再提出最小修复方案。修复后重新执行至少三轮多源解析和 TCP/TLS 验证。