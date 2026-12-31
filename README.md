# VedaX Cloud Community RC1

单机自托管的运维控制台。登录后可查看本机 CPU、内存和磁盘的采样曲线，检查工作进程与 SQLite，按步骤创建并验证状态备份。监控策略异常时，系统会保留证据。启用修复后，只有通过 OWNER 审批的任务才能恢复阈值。

基础版只需要 **CPython 3.11** 和支持现代 JavaScript 的浏览器。默认关闭模型、Telegram、主机接入和策略写入。没有预置账号，也不要求注册云服务。

## 在本机启动

在仅当前账户可写的解压目录或干净源码根目录执行。第一次启动前请确认目录下没有旧实例的 `.local`，进程环境中没有意外继承的 `VC_*` 配置。

```sh
python -I -B -S app.py --config .env.example init maintainer
python -I -B -S app.py --config .env.example check
python -I -B -S app.py --config .env.example serve
```

在终端按提示输入两次独立长口令。`maintainer` 是可自行改名的首个 OWNER。看到 `ready` 后在本机打开 [控制台](http://127.0.0.1:8787/)，用刚建立的账号登录。按 Ctrl+C 停止，下一次仅需运行 `serve`。

1. 在总览确认采样时间。新实例没有近期备份，可能显示降级。
2. 在“维护与审批”运行健康检查，打开任务详情查看每一步。
3. 由 OWNER 提交安全备份并单独审批，成功后运行备份验证。磁盘占用达到 90% 时创建备份会被拦截。

## 从源码验证

```sh
python -I -B -S tools/check.py
python -I -B -S tools/build.py
```

第一条命令用合成实例执行基础测试。第二条还需要 Node.js 22 或更新版本，检查前后端并生成 `build/community.zip`。部署该 ZIP 只需解压后按上面的步骤启动。可选 Android 构建和本地模型测试见 [部署指南](docs/DEPLOYMENT.md)。

## 文档

- [部署指南](docs/DEPLOYMENT.md) 说明配置、反向代理、可选组件与升级。
- [架构与接口](docs/ARCHITECTURE.md) 说明组件、角色、状态和 HTTP 接口边界。
- [运维手册](docs/OPERATIONS.md) 说明备份范围、故障演练、恢复和排查。
- [安全说明](SECURITY.md) 与 [贡献指南](CONTRIBUTING.md) 说明安全假设和评审要求。
- [第三方归属](THIRD_PARTY_NOTICES.md) 列出可选依赖与其许可。

## 源码与许可

VedaX Cloud Community 采用 [GNU Affero 通用公共许可证第 3 版](LICENSE)，仅限第 3 版（`AGPL-3.0-only`）。在适用法律允许的范围内，本软件不提供担保。第三方组件保留各自的[许可证和归属声明](THIRD_PARTY_NOTICES.md)。

- [完整源码与构建脚本](https://github.com/Evil-Freedom/vedax-cloud-community) 在仓库中提供。`v1.0.0-community-rc.1` 是许可文件加入前的验收快照。本授权也涵盖该快照中的项目原创内容。请使用包含 `LICENSE` 的版本进行分发。
- 你可以自建或提供商业服务。修改程序后，如果用户通过网络与修改版交互，请按许可证第 13 条，在显著位置向所有这些用户提供免费获取该版本对应源码的途径。只链接未包含修改的上游仓库无法满足这一要求。
- 提供源码时请包含实际使用的修改和必要的构建、安装脚本。请勿上传实例密钥、运行数据库或用户记录。

Copyright © 2026 VedaX Cloud Community contributors
