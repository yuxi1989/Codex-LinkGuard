# Linux DNS 修复手册

## 适用条件

只有在报告达到 suspected_pollution、local_override 或 resolver_error，并且用户已授权修改时使用。

## 只读检查

- 识别 systemd-resolved、NetworkManager 或其他解析服务
- 读取当前 resolv.conf 和实际解析器
- 检查 hosts、容器和本地 DNS 转发
- 检查代理、TUN 和路由
- 保存修改前配置

## 修复原则

- 先识别实际管理 DNS 的服务
- 不直接覆盖由其他服务自动生成的配置
- 不凭空设置固定 IP
- 不写入单次观测地址
- 修改前保留回滚信息

## 修复后验证

- 多源 DNS 连续三轮结果
- A 和 AAAA
- TCP、TLS、HTTPS
- DNS 管理服务状态