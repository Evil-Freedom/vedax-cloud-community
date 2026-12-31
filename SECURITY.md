# 安全边界

## 运行假设

RC1 面向受信任管理员维护的单机实例。源码、配置和数据目录的写权限属于本机安全边界。基础服务只监听回环，依赖同机受控的 HTTPS 反向代理提供远程访问。不要直接暴露内置 HTTP 服务。不要在不受信任的多用户主机上使用明文回环会话。

- 本机命令初始化唯一 OWNER。每个口令有独立随机盐，使用 PBKDF2-HMAC-SHA256 和 600,000 轮派生。登录尝试受账户和总量限制。参考 [OWASP 口令存储指南](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)。
- 会话使用随机 Cookie，服务端只保存会话标识摘要并复核过期、吊销和实时权限。HttpOnly 和 SameSite=Strict 始终生效。HTTPS 模式使用 Secure 与 `__Host-` 前缀。浏览器写操作验证来源与 CSRF，登录只验证来源和账号口令。参考 [OWASP 会话管理指南](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)。
- 主机报告和 Telegram 回调是独立认证入口。前者拒绝浏览器会话，后者验证 webhook 密钥、指定私聊、发送者及一次性审批码。敏感任务要求批准后再执行，运行期复核权限和租约。
- 仅服务固定页面与脚本。拒绝任意文件路径。Android 限定相同 HTTPS 源站，关闭本地文件、内容提供器、第三方 Cookie 和明文连接。参考 [Android URI 加载安全指南](https://developer.android.com/privacy-and-security/risks/unsafe-uri-loading)。
- 外部集成默认关闭。配置的提供方可接触用户主动发送的内容。不得在提问、文档或工具输出中放入口令、访问凭据或私人信息。索引文档和模型应答属于不可信输入。自动遮盖不能识别所有秘密。
- 本地数据库、备份和恢复文件没有内置全盘加密。使用文件权限、加密存储及离线副本。检测到泄露时先隔离实例，撤销相关访问，轮换外部密钥，保留必要的受控证据。

## 反馈

在权利人指定的非公开渠道报告可复现的安全问题。说明版本、触发条件、预期与实际行为和影响范围，仅用合成数据演示。请勿提交真实环境的日志、请求头、截图、密钥、配置或数据库。在公开披露前请先协调修复。
