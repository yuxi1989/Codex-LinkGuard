# 示例：answer_mismatch

> 仅用于说明格式，不是当前机器的真实检测结果。

- 结论：answer_mismatch
- 置信度：0.45
- 现象：本地源与公共源返回不同地址
- 已排除：尚未排除 CDN、IPv6、Fake-IP 和代理远程解析

## Agent 应如何处理

不要直接判断为 DNS 污染。先检查 CNAME、TTL、客户端 DNS 模式、TUN、hosts 和多次采样。