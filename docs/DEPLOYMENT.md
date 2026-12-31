# 部署指南

## 1. 基础环境

使用普通系统账户，准备 CPython 3.11（SQLite 至少 3.35，启用 JSON 和线程支持）与现代浏览器。当前验证组合为 Windows x64、CPython 3.11.9 和 SQLite 3.45.1。Linux 可从本机系统接口采样，其他平台缺失的指标显示为未知。请按 [README](../README.md) 做首次本机启动。

命令均从项目根目录运行。`-I` 隔离用户级 Python 路径，`-B` 不写字节码缓存，`-S` 不加载外部包。使用可选 Agent 的独立虚拟环境时去掉 `-S`。不要把项目根目录作为静态文件目录对外提供。

## 2. 选择配置和数据位置

配置优先级为进程环境、`--config` 指定的文件、内置默认值。没有指定文件时尝试源码根目录的 `.env`。文件用 UTF-8 编码，每行一个 `VC_NAME=value`，整行注释以 `#` 开头，不加外围引号，不执行变量替换。未知文件键和重复项会导致启动失败。

将 `.env.example` 另存为受保护的配置文件。部署时将配置和数据放在代码目录之外。配置路径必须在子命令之前给出，例如以下命令创建一个独立实例。

```sh
python -I -B -S app.py --config ../settings.env init maintainer
python -I -B -S app.py --config ../settings.env add-user reader --role VIEWER
python -I -B -S app.py --config ../settings.env add-user operator --role ADMIN
python -I -B -S app.py --config ../settings.env serve
```

- Windows 为配置和数据目录设置仅服务账户和受信任管理员可访问的 ACL。POSIX 使用配置 600、目录 700。首次初始化需要新目录或空目录，实例标记为 `.community-instance`。避免网络共享和链接。
- 用户名 3–48 位，首字符为英文字母，后续允许英文字母、数字、点、下划线和连字符。口令 14–256 位且不得包含用户名。自动化可从受保护管道提供单行口令并设 `--password-stdin`。避免把口令写入命令行、终端历史或日志。
- 完成初始化后，始终使用同一配置与数据位置。`check`、`migrate` 和 `serve` 都会先准备表结构。先做离线备份再升级。

| 配置项 | 默认值 | 用途 |
| --- | --- | --- |
| VC_BIND / VC_PORT | 127.0.0.1 / 8787 | 仅允许 IPv4 或 IPv6 回环，端口为 1–65535 |
| VC_ORIGIN | 空 | 本地自动推导。远程访问设为完整 HTTPS 源站，不带路径 |
| VC_DATA | .local | 相对配置文件或独立绝对目录。源码内部仅允许根目录的 .local |
| VC_SESSION_MINUTES | 60 | 5–720 分钟，到期重新登录 |
| VC_SAMPLE_SECONDS | 30 | 5–900 秒。新任务完成后也会采样 |
| VC_ALLOW_REPAIR | 0 | 设为 1 才可申请恢复本实例的无效阈值 |
| VC_AGENT_HASHES | {} | 主机名与随机凭据 SHA-256 小写摘要的映射。空对象关闭上报 |
| VC_ENABLE_AI / VC_PROVIDERS | 0 / {} | 显式开启并配置服务商才能推断 |
| VC_AGENT_TOKENS / VC_AGENT_BUDGET_USD | 20000 / 1 | Agent 每日用量检查，实例共享。价格缺失、并发和单次建议的费用需另行限制 |
| VC_ENABLE_TELEGRAM | 0 | 设为 1 才发送通知。其余四个 Telegram 选项均默认为空 |

## 3. HTTPS 入口与 Android

远程访问必须由同机反向代理终止 TLS。示例假定你已为自己的域名配置有效证书，并将 `VC_ORIGIN` 设为该站点，如 `https://ops.example.invalid`。该域名仅用于说明。以下片段放入已配置 TLS 的独立 Nginx 站点。不要让应用直接监听公网。

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $http_host;
    proxy_set_header Origin $http_origin;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_read_timeout 150s;
    client_max_body_size 4m;
}
```

代理必须保留客户端实际的 Host、Origin 和非默认端口，禁止自行补造 Origin。限制连接数、登录频率和正文大小。不要记录 Cookie、Authorization、webhook 密钥和请求体。页面从站点根路径提供。设置远程源站后，应通过这个地址访问。

源码版 Android 构建需要 JDK 17、Android SDK Platform 35 和 Build Tools 36.0.0。将 `ANDROID_HOME` 指向 SDK，将 `java` 和 `javac` 放在 PATH。执行下列命令同时生成服务 ZIP 和 `build/community-unsigned.apk`。

```sh
python -I -B -S tools/build.py --android
```

单独运行 `python -I -B -S android/build.py` 可仅构建 Android。最低 API 26，需要受支持的系统 WebView。客户端要求手工输入可信的 HTTPS 源站。构建不使用签名材料。安装前由发行方在独立环境完成签名和设备测试。

## 4. 可选模型

在源码根目录创建虚拟环境。以下为 Windows x64 的离线安装示例，`../wheels` 由管理员提前按锁文件准备。联网准备包时可使用 `python -m pip download --only-binary=:all: --require-hashes -r requirements-agent-win.lock -d ../wheels`。其他平台使用 `requirements-agent.txt` 单独解析和审核，不能套用 Windows 哈希。

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --no-index --find-links ../wheels --require-hashes --only-binary=:all: -r requirements-agent-win.lock
.venv\Scripts\python.exe -m pip check
.venv\Scripts\python.exe -I -B tools/check.py --agent
.venv\Scripts\python.exe -I -B app.py --config ../settings.env serve
```

`--agent` 在本机启动合成应答服务，不使用外部模型。正式接入须把 `VC_ENABLE_AI` 设为 1，通过受限环境提供 `VC_PROVIDERS`。它是以任意服务商别名为键的 JSON 对象。每项必须包含 `url`（完整的兼容 Chat Completions 端点）、`key` 和 `model`。只接受 HTTPS 或数字回环地址的 HTTP，不携带查询串或内嵌凭据。重定向被禁用。

- 对话工具需要已核实的 `tools` 支持。按实际能力设置 `stream`、`json` 等布尔字段，按 `priority` 配置顺序。需要费用估算时提供 `cost_per_1k_in` 和 `cost_per_1k_out`。
- 启用后，对话、工具结果和选中的文档摘录可能被发送给配置的服务商。单次异常建议由 OWNER 单独确认。请在服务商端设置硬额度，禁用不需要的权限。
- 保持总开关关闭即可完全使用本地规则、维护队列和备份。空模型表不自动寻找服务商。

## 5. 可选消息和报告

通知需设置 `VC_ENABLE_TELEGRAM=1`、`VC_TELEGRAM_TOKEN` 和 `VC_TELEGRAM_CHAT`，仅接受单人私聊。通过独立密钥存储交付这些值。仅通知时保留审批人和 webhook 密钥为空。远程审批需要同一个明确的私聊 ID 作为 `VC_TELEGRAM_APPROVER`、32–128 位随机 URL 安全字符作为 `VC_TELEGRAM_WEBHOOK_SECRET` 以及 HTTPS。由管理员自行在 Bot 侧登记本站 `/api/telegram/webhook`，并启用对应的 secret token。程序不自动登记。

独立监控端只需按 [接口约定](ARCHITECTURE.md) 推送已筛选的报告。禁止用个人登录口令作为主机凭据。撤销主机时，从配置移除摘要并重启服务。

## 6. 升级和回退

先停止唯一实例，在受控存储中保存完整数据目录、旧代码以及受保护的配置。解压新版本至另一目录，配置指向数据副本，先执行 `migrate` 和 `check`，验证副本后再决定启用新版。失败则保持停机，换回原程序、配置和升级前的完整数据目录。禁止以旧版直接打开已经升级的唯一状态库。
