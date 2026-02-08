# CLAUDE.md

本文件为 Claude Code (claude.ai/code) 在本仓库中工作时提供指导。

## 项目概述

SSLChecker 是一个**宝塔面板插件**，用于批量监控 SSL 证书状态。它可以检查多个域名的证书状态和到期时间，并通过钉钉 Webhook 发送告警通知。界面及所有用户可见文本均为中文。

## 架构

**后端：** `src/ssl_checker_main.py` — 单个 Python 文件，包含：
- `CertResult` 数据类，用于结构化证书数据
- `check_certificate()` / `check_domains_concurrent()`，使用标准库 `ssl`/`socket` 配合 `ThreadPoolExecutor` 进行 SSL 验证
- 钉钉 Webhook 集成，使用 HMAC-SHA256 签名
- `ssl_checker_main` 类，其方法映射到宝塔插件 API 端点（如 `GetConfig`、`SaveConfig`、`CheckAll`、`GetResults`）
- 通过 subprocess 调用系统 `crontab` 管理定时任务

**前端：** `src/index.html` — 单页面 UI，使用 jQuery + Layui layer.js（无构建步骤）。五个标签页：证书检查、域名管理、钉钉通知、定时任务、高级设置。

**配置文件：** `src/config.json` — 运行时配置（超时时间、预警天数、最大并发数、钉钉 Webhook、Cron 表达式）。`src/domains.txt` — 每行一个域名，支持 `域名:端口` 格式和 `#` 注释。

**插件元数据：** `src/info.json` — 宝塔插件清单（名称、版本、最低宝塔版本 7.0.0）。

## 安装与运行

```bash
# 安装为宝塔插件（将文件复制到 /www/server/panel/plugin/ssl_checker/）
cd src && ./install.sh install

# 卸载
./install.sh uninstall

# 手动执行定时检查（使用宝塔自带的 Python）
/www/server/panel/pyenv/bin/python3 /www/server/panel/plugin/ssl_checker/ssl_checker_main.py cron_run
```

本项目无构建步骤、测试套件或代码检查工具。

## 关键技术细节

- 需要 **Python 3.7+**（使用 dataclasses）。仅依赖标准库，无需 `requirements.txt`。
- 安装脚本在重新安装时会保留已有的 `domains.txt`。
- 证书检查结果缓存在插件目录下的 `check_results.json` 中。
- 钉钉告警仅针对即将过期或已过期的证书发送，正常证书不会触发通知。
- 支持自定义端口，通过 `parse_domain()` 解析 `host:port` 格式的字符串。
- 宝塔插件 API 方法接收 `get`（参数）作为入参，返回字典由宝塔序列化为 JSON。
