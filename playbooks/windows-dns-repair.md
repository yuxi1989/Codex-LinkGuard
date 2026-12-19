# Windows DNS 修复手册

## 适用条件

只有在报告达到 suspected_pollution、local_override 或 resolver_error，并且用户已授权修改时使用。

## 只读检查

- 读取活动网卡 DNS
- 检查 hosts 文件
- 检查系统代理、TUN 和 VPN
- 检查 DNS Client 状态
- 保存修改前配置

## 修复原则

- 只恢复已确认错误的配置
- 不凭空设置固定 DNS IP
- 不把单次解析结果写入 hosts
- 不修改账号和认证配置
- 修改前保留回滚信息

## 修复后验证

- 多源 DNS 连续三轮结果
- A 和 AAAA
- TCP、TLS、HTTPS
- 系统代理和 TUN 状态