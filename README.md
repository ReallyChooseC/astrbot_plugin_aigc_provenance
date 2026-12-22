# astrbot_plugin_aigc_provenance

AstrBot 图片／视频来源检测插件（`v1.0.0`）。先查离线 C2PA，再调用已启用的 OpenAI 来源接口与 synthid.com，最后可用多模态模型看图辅助判断。

## 检测方式

- **C2PA（默认开启）**：独立子进程运行 `c2pa-python` 并核对官方证书。可信 AI 凭证直接返回，不上传；无凭证时继续后面的检查。
- **OpenAI（可选）**：配置 API Key 后调用官方 `content_provenance_checks`，支持图片和视频，文件原样上传。
- **SynthID（可选）**：只需 `synthid_refresh_token`。登录 <https://synthid.com> 后从浏览器 IndexedDB 的 `firebaseLocalStorage` 记录复制 `stsTokenManager.refreshToken`，也可用 `env:SYNTHID_REFRESH_TOKEN`。每次检测启动随机对象路径并生成新令牌；令牌续期产生的轮换值保存在插件数据目录 `synthid-manual/`。
- **模型看图（默认开启，仅图片）**：使用 AstrBot 已配置的多模态模型，校验送入模型的图片字节，只给辅助意见。

支持 PNG、JPEG、WebP、BMP、TIFF、AVIF、HEIC/HEIF、静态 GIF（图片上限 20 MiB）及 MP4、MOV、WebM（视频上限 100 MiB）。检测会按启用的渠道上传文件；`/ai吗 本地` 只查 C2PA。

## 使用

- 发图或视频后输入 `ai吗`，或回复媒体消息输入 `ai吗`；无媒体时静默放行。
- `/ai吗` 检测；`/ai吗 本地` 只查凭证；`/ai吗 状态` 查看开关；`/ai吗 更新信任库` 由管理员刷新证书。
- 图片与视频的判定、缓存和失败原因都在回复中区分；同一会话有冷却（默认 10 秒），结果缓存默认 300 秒且按用户、会话和模型隔离。

SynthID 相关配置：`synthid_enabled`（默认关闭）、`synthid_refresh_token`、`synthid_timeout`（5–120 秒，默认 60）。`push_filename`、`bg_token` 只为兼容旧配置保留，留空即使用自动模式。代理等配置在 AstrBot 插件设置中按组显示；旧版扁平配置自动迁移。本地附件路径直接读取。

## 浏览器准备

SynthID 优先使用系统的 Chrome、Edge 或 Chromium，也可用 `SYNTHID_BROWSER_PATH`。没有浏览器时，首次使用会把官方 `chrome-headless-shell` 下载到插件数据目录 `synthid-browser/`。Linux 精简镜像缺共享库时，会以 root 或免密 sudo 自动用 apt 补装 Chromium 运行库；以 `SYNTHID_BROWSER_AUTO_APT=0` 可关闭。临时 profile 用完即清理。

页面辅助脚本放在 `core/browser_scripts/`，随插件一同加载。BotGuard 解释器按每次挑战提供的地址在线获取最新版本。

失败日志带 `stage` 和 `detail`：`download`、`deps`、`launch`、`network`、`timeout`、`protocol`。下载请求过长时首次预算为 600 秒；失败不会当作未检出。浏览器与检测接口共用「检测接口代理」，浏览器只透传代理主机和端口。

## 代码结构

| 模块 | 职责 |
| --- | --- |
| `main.py` | AstrBot 指令、消息事件、生命周期与日志 |
| `core/models.py` | 数据模型、Settings 与旧配置迁移 |
| `core/network.py` | HTTP 响应限制与媒体下载 |
| `core/images.py` | 消息附件提取、格式验证与输入读取 |
| `core/local.py` | 本地 C2PA、信任库、OpenAI 检测与超时包装 |
| `core/engine.py` | 检测编排、短路、缓存与结果渲染 |
| `core/visual.py` | 模型选择、流式读取与传输层图片校验 |
| `core/synthid.py` | 响应编解码、上传、会话、队列及检测适配 |
| `core/synthid_browser.py` | 浏览器准备、WebSocket、CDP 与令牌生成；页面脚本位于 `core/browser_scripts/` |
| `core/c2pa_worker.py` | 隔离运行的 C2PA 子进程 |

核心实现参考过 [LuckyLillia AI 图片检测](https://github.com/linyuchen/lucky-lillia-plugin-aiimgdetector)。
