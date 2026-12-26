# rex-md-preview

[English](README.md) | **简体中文**

一个 [Rex](https://www.superlogical.com/rex) 插件：把当前聚焦窗格里的编码 Agent 会话（`agy`、`codex`、`claude`、`opencode`、`pi`）在浏览器中渲染为响应式 Markdown（新内容到达时提示刷新，点击后重载），支持 macOS 桌面端和 Rex for iOS。

## 特性

- **Pandoc 真实富文本渲染**：支持 GFM 标题、列表、引用、数学公式、代码块与 HTML 表格，告别终端字符边框与硬换行。
- **本地渲染安全加固**：调用 `pandoc --sandbox` 与 `bin/escape_raw_html.lua`（将原始 HTML 块/行内节点转为转义纯文本）；白名单 HTML/MathML 净化器会平衡标签、移除不可信 `id`/`class`、拦截 `javascript:` / `data:` 等危险协议，并将外链图片转为可点击链接而不自动加载。HTTP 响应附带每请求独立的 CSP nonce（`img-src 'self' data:`）、`Referrer-Policy: no-referrer` 与 `X-Frame-Options: DENY`。
- **移动端与桌面端友好的表格体验**：移除 Pandoc 的等比例 `<colgroup>` 宽度，外包横滑卡片与智能列宽；支持点击表头复制整列纯文本，每张表格自带一键复制 **MD** 与 **TSV** 按钮。
- **Agent 会话 Markdown 模板**（`bin/md_template.py`、`/api/export.md` 与 CLI `export`）：
  - **标准（`standard`）**：规范 YAML frontmatter、目录（3 轮及以上）、可折叠 `<details>` 思考与配对工具调用（含 Unified Diff 与动态围栏）。
  - **纯净对话（`clean`）**：精简 frontmatter + 纯净问答正文，体积最小。
  - **Obsidian（`obsidian`）**：带 `tags` 的 frontmatter 与原生折叠 callout。
  - **交接（`handoff`）**：零 LLM 跨端交接摘要，遵守当前轮/全会话范围及工具开关。
  - 单轮且未显式指定标题的导出会以所选轮次生成标题与下载文件名，避免夹带首轮提问；`scope=one` 或关闭工具时会按导出范围重算统计与 `files_touched`。
  - 内置可选 **敏感信息脱敏**（`redact=1` / `--redact`），覆盖常见 API Key、引号包裹的 JSON/YAML 键、数据库连接串密码、HTTP 认证头、JWT 与私钥等，复制或下载前实时提示检测数量。
- **偏好持久化与更新提示**：过程开关、`单轮 / 全部` 视图（仅 `view=auto` 入口自动读取，显式 `view=one` / `view=all` 优先，存储不可用时回退单轮）、导出模板、范围与 `思考 / 工具 / 脱敏` 开关均持久化到 `localStorage`。后台串行轮询仅在当前模式可见内容变化时显示提示条，点击**刷新查看**后才替换正文。
- **默认英文、内置中文切换**：Web 界面默认 **英文（`en`）**；可在“服务状态”面板中切换为 **中文（`zh-CN`）**，也可通过 `?lang=zh-CN`（Cookie 持久化）、`REX_MD_PREVIEW_LANG` 或 `setup({ lang = "zh-CN" })` 指定。
- **跨设备与零 Hook 解析**：通过 Rex OSC 7577（`program_resume_records`）解析会话，辅以只读 PID / `lsof` / SQLite 回退；支持经 SSH 委托远端 `open_preview.py`（使用 `${XDG_CONFIG_HOME:-$HOME/.config}/rex/plugins/rex-md-preview/bin/open_preview.py` 与 `command -v python3`），再由 `rex open --autostart=false -C <client_label> <url>` 转发回桌面 Rex 客户端打开。
- **仅监听本地与自愈守护进程**：单例绑定 `127.0.0.1`，192-bit 随机 token（`server.json` 权限 `0600`），`fcntl.flock` 串行启动锁与 `instance.lock` 归属锁；`bin/server.py`、`bin/md_template.py`、`bin/escape_raw_html.lua`、`idle_timeout`、`pandoc`（含移除覆盖恢复默认）或 `lang` 变更时自动重启（仅对经过 PID 校验的存活实例热重启复用 token，冷启动轮换新 token 且停止后不探测过期端口）。显式配置的无效 `pandoc` 路径会在停止旧服务前直接报错。

## 支持的 Agent

- **agy**（Google Antigravity CLI）
- **claude**（[Claude Code](https://docs.anthropic.com/en/docs/claude-code)）
- **codex**（[OpenAI Codex CLI](https://github.com/openai/codex)）
- **opencode**（[OpenCode](https://github.com/sst/opencode)，SQLite v1/v2 只读）
- **pi**（[pi-coding-agent](https://github.com/badlogic/pi-mono)）

## 环境要求

- **宿主与桌面客户端**：macOS（已安装 [Rex](https://www.superlogical.com/rex) CLI）。Linux 尚未测试；原生 Windows 客户端暂不支持（`bin/open_preview.py` 依赖 POSIX `fcntl`）。
- Python 3.9+（零第三方 pip 依赖）
- [Pandoc](https://pandoc.org/) 3.11+（`brew install pandoc`；默认输出 MathML，已在 3.15 验证，早期版本如 3.1.12.2 会输出 `<span class="math inline">` 而非 `<math>`）

## 安装与配置

```sh
git clone https://github.com/kravis-lau/rex-md-preview.git
cd rex-md-preview
./install.sh
```

在 `~/.config/rex/init.lua` 中添加：

```lua
require("plugins.rex-md-preview").setup({
  key = { "ctrl+m", "ctrl+[KeyM]" },
  -- lang = "zh-CN", -- 可选：默认界面语言（"en" 或 "zh-CN"）
})
```

检查并重载 Rex 配置：

```sh
rex config check && rex config reload
```

> 使用远端 SSH 委托时，请在每个远端主机的 `${XDG_CONFIG_HOME:-~/.config}/rex/plugins/rex-md-preview` 安装本插件。

## 配置项

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `key` | `false` | 绑定到 `md_preview_pane` 的快捷键（字符串或字符串数组）。 |
| `idle_timeout` | `3600` | 无 HTTP 活动自动退出的秒数（`0` 表示禁用）。 |
| `lang` | `"en"` | 默认界面语言（`"en"` 或 `"zh-CN"`）。 |
| `python` | `"/usr/bin/python3"` | 本地 Python 3 可执行文件路径。 |
| `pandoc` | `nil` | 可选 `pandoc` 路径；未指定时按 `PANDOC_PATH` → `/opt/homebrew/bin/pandoc` → `/usr/local/bin/pandoc` → `PATH` 查找。 |
| `rex` | `nil` | 可选 `rex` CLI 路径覆盖。 |
| `helper` | `<plugin>/bin/open_preview.py` | 可选解析脚本路径覆盖。 |

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `REX_MD_PREVIEW_STATE_DIR` | `~/.local/state/rex-md-preview` | 存放 `server.json`、`server.lock`、`instance.lock`、`server.log` 的目录。 |
| `REX_MD_PREVIEW_IDLE_TIMEOUT` | `3600` | 空闲自动退出超时（秒，`0` 为禁用）。 |
| `REX_MD_PREVIEW_LANG` | `"en"` | 默认 Web 界面语言（`"en"` 或 `"zh-CN"`）。 |
| `PANDOC_PATH` | 未设置 | 显式指定 `pandoc` 路径。 |
| `REX_SERVER` | 未设置 | 连接特定本地 Rex server socket 时传给 `rex open`。 |

## 命令与 CLI

```sh
rex do -b "$REX_BLOCK" md_preview_pane

python3 bin/open_preview.py status
python3 bin/open_preview.py restart --idle-timeout 1800 --lang en
python3 bin/open_preview.py stop
python3 bin/open_preview.py export --agent codex --target ~/.codex/sessions/.../rollout.jsonl --template standard --redact -o ./exports/
python3 bin/server.py --foreground --idle-timeout 0
```

## Rex for iOS 说明

Rex for iOS（`<= 1.0.4`）会读取自定义 `actions` 到命令面板，但暂未应用 `init.lua` 的 `bindings` 数组。目前建议通过：
1. **命令面板**：搜索 `ma` 并点击 **Markdown Preview**。
2. **快捷指令**：调用 Rex for iOS 内置的 **Run Rex Action**（动作名 `md_preview_pane`，无参数）。

## 测试与卸载

```sh
# 单元测试（安装 Node.js 时会同时运行前端 JS 行为测试；未安装时自动跳过）
/usr/bin/python3 -m unittest discover -s tests -v

# 如需同时在真实 Rex 服务中跑 Lua 分屏解析冒烟测试：
REX_MD_PREVIEW_LIVE_REX_TESTS=1 /usr/bin/python3 -m unittest discover -s tests -v

# 卸载（仅清理插件已知文件，保留状态目录中的其他文件）
./install.sh --uninstall
```

卸载后请移除 `~/.config/rex/init.lua` 中的 `require("plugins.rex-md-preview")` 行并执行 `rex config reload`。

## 安全与隐私

- 仅监听 `127.0.0.1`，所有 agent 会话文件均为只读访问。
- 预览 URL 含 `?token=` 凭证，请勿在公开 Issue 或聊天中粘贴原始 URL 或未脱敏截图；调用 `rex open` / `open` 时 URL 会短暂出现在本机进程参数（`ps`）中。
- 正则脱敏为尽力而为（best-effort），不保证捕获全部密钥格式；对外分享前请人工复核。

详见 [SECURITY.md](SECURITY.md)。

## 致谢与声明

- Markdown 模板设计参考了 [mjaverto/ace](https://github.com/mjaverto/ace)、`oh-my-pi` 与 [claude-code-log](https://github.com/daaain/claude-code-log)；面板手势物理模型参考了 [Vaul](https://github.com/emilkowalski/vaul)。
- 本项目为独立社区插件，与 Superlogical（Rex）及 Apple 无官方隶属关系。采用 [MIT](LICENSE) 许可证。
