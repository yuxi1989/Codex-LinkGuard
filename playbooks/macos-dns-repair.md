# macOS DNS 修复手册

## 适用条件

只有在报告达到 suspected_pollution、local_override 或 resolver_error，并且用户已授权修改时使用。

## 只读检查

- 读取当前网络服务 DNS
- 读取 scutil --dns 结果
- 检查 hosts 是否存在相关固定映射
- 检查系统代理和 TUN 状态
- 保存修改前配置和检测报告

## 修复原则

- 优先恢复已确认错误的本地 DNS 配置
- 不根据一次查询结果写入固定 IP
- 不直接修改 hosts
- 不关闭系统安全功能
- 修改前保留回滚信息

## 修复后验证

- 多源 DNS 连续三轮结果
- A 和 AAAA
- TCP
- TLS
- HTTPS
- 代理和 TUN 状态