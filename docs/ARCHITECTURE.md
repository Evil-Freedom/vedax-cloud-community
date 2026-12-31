# 架构与接口

## 实例边界

一个进程同时提供回环 HTTP、静态控制台和采样工作线程。`community_config` 解析实例配置，`community_identity` 负责账号、会话、迁移，`vedax_state` 保留角色、吊销代际与租约。一个实例独占一个数据目录。不要在同一进程内装载多个实例。

`community_monitor` 采集本机可用的 CPU、内存和磁盘指标。`community_summary` 只按当前权限投影数据，缺失值保持未知。Web 和 Android 共用同源接口。Android 使用系统 WebView，客户端固定在用户本次选择的 HTTPS 源站。无自动发现、签名更新或后台设备注册。

| 数据 | 位置与用途 |
| --- | --- |
| state.sqlite3 | 账号、会话摘要、权限、迁移记录、采样、事件、维护队列和审批 |
| agent.sqlite3 / knowledge.sqlite3 | 对话、工具调用、用量与本地文档索引，按需建立 |
| security.sqlite3 | 独立报告的摘要、异常变更及事件 |
| monitor.json | 本实例的三个整数阈值 |
| recovery / repair.pending | 变更前内容、事务标志与恢复证据 |
| backups | 经审批的状态快照和校验清单 |

设备配对库 `vedax_mcp_auth` 使用独立的 SQLite 文件，默认签发只读能力。该库没有对外 HTTP 注册入口。离线判定工具可以读取调用者提供的证据，服务不会主动搜寻主机、抓取外部索引或执行系统修补。

## 身份与传输

OWNER 在本机初始化。VIEWER 初始仅有看板读取权限，ADMIN 默认可诊断、查看安全报告和使用只读助手。OWNER 能在授权范围内调整其他账号的能力。角色、会话和工具可用权限在运行时复核。

1. 以相同的 Host 和 Origin 发送 `POST /api/auth/login`，JSON 为 `username` 和 `password`。保存 HttpOnly 会话 Cookie。
2. 调用 `GET /api/session-meta` 获得角色、权限、过期时间与 `csrf`。`GET /api/auth/session` 提供同样的信息。
3. 登录后写入需附 `X-CSRF-Token`、同源 Origin、Cookie 和 `Content-Type: application/json`。退出使用 `POST /api/auth/logout` 和空 JSON 对象。令牌和凭据不得置于 URL。
4. 常见失败有 400 参数不合法、401 未登录、403 权限或来源不符、409 状态已变、429 限速和 503 组件不可用。界面应保留错误或未知状态。

## 主要接口

| 请求 | 返回或动作 |
| --- | --- |
| GET /api/health | 未登录可读的启动状态，独立于备份、策略和资源健康度 |
| GET /api/dashboard | 当前用户可见的状态、曲线、任务和事件 |
| GET /api/ops/desk-summary、/api/app/desk | OWNER 工作台，复用 overview、tasks 和 history 结构 |
| GET /api/maintenance/health、/summary、/runbooks、/tasks | 维护前缀下的检查、摘要、允许的任务模板与队列 |
| POST /api/maintenance/tasks | 提交 `runbook_id`、`params` 和唯一 `idempotency_key`，返回 `task` |
| GET /api/maintenance/tasks/{id} | 步骤、审批、错误和回滚状态 |
| POST /api/maintenance/tasks/{id}/approve | 仅接受显式布尔 `approve`。拒绝会记录 `BLOCKED`、`approval_rejected` |
| POST /api/maintenance/tasks/{id}/cancel | 在允许的状态取消排队任务 |
| GET /api/capabilities | 当前角色、有效能力、版本、到期、目录与预设 |
| GET /api/admin/users | 仅 OWNER 可读本机账号列表，返回调整授权所需的用户编号 |
| GET、POST /api/admin/features | 受控查询或修改能力，变更使用 `target_user_id`、`grant` 和 `revoke` |
| GET /api/security/overview、/api/security/host?host=test-host | 需要 `security.read`，包括当前与已解决记录 |
| POST /api/ops/decision | OWNER 传入 `{"confirm":true}` 获取异常建议，只有存在异常并启用提供方才可能请求模型 |
| GET /api/agent/status、/models、/sessions、/usage | 助手前缀下的状态、模型、自己的会话和用量 |
| POST /api/agent/chat | `message`，可选 `session_id`、`model`、`mode`。默认只读，维护模式同样受工具权限和审批约束 |
| GET /api/agent/runs/{id}、/api/agent/runs/{id}/stream | 查看自己的运行记录或 SSE 事件。取消用 POST 后缀 `/cancel` |
| POST /api/agent/knowledge/reindex | OWNER 重建 README、SECURITY 与两份运维文档的白名单索引 |

## 主机上报

管理员为每个已批准的主机独立生成至少 32 字节的随机值，以 URL 安全字符串交付给该主机。服务端只配置该字符串 UTF-8 字节的 SHA-256 小写十六进制摘要。主机别名使用 1–64 位小写字母、数字、点、下划线、连字符，以字母或数字开头。不能复用其他主机的摘要。

[合成报告](../examples/report.json) 的时间戳刻意为 0。发送时换为当前 Unix 秒。使用 `POST /api/security/agent/report`、`X-Vedax-Host` 和 `Authorization: Bearer <仅该主机持有的凭据>`。请求不能携带 Origin 和 Cookie。时间偏差限 300 秒，同一主机须严格递增。报告上限 4 MiB 和 500 条异常。

只有 `scan_ok=true` 且 `tracker.status=ok` 的完整报告才能对账。缺失或不完整的检查不能消除旧异常。服务忽略任意附加私有字段，保留经筛选的系统信息、检查状态、异常、摘要和事件。不要上传身份、拓扑、原始日志或凭据。这个接口不会下发命令。

## 决策与执行

规则提供事实，模型输出需经过固定问题与概率、分值校验，结果始终为建议。工具权限取启动范围与实时授权的交集，模型没有审批接口。修复仅限当前实例无效的 `monitor.json`。执行状态经过待审批、排队、领取、预检、快照、应用和复验。失败时进入回滚或阻断。详见 [运维手册](OPERATIONS.md)。

本版保留表中工作台、任务、助手和报告协议。账号改用本机初始化。个人单点登录、远程系统控制、在线更新、私有自动化与既有客户端的完整协议互通不在本候选范围。
