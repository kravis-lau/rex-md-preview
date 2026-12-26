# rex-md-preview

**English** | [简体中文](README.zh-CN.md)

A [Rex](https://www.superlogical.com/rex) plugin that opens the focused block's coding-agent session (`agy`, `codex`, `claude`, `opencode`, `pi`) as responsive rendered Markdown in your browser — with update prompts when new content arrives — on desktop and Rex for iOS.

## Features

- **Real rich-text Markdown via Pandoc**: renders GFM headings, lists, blockquotes, math, code blocks, and HTML tables — no terminal box-drawing characters (`│`, `─`) or hard line wraps.
- **Hardened local rendering**: Pandoc runs with `--sandbox` and a Lua filter (`bin/escape_raw_html.lua`) that converts raw HTML blocks and inlines to escaped literal text; an allowlist HTML/MathML sanitizer balances tags, strips untrusted classes/IDs, blocks unsafe URL schemes (`javascript:`, `data:`), and converts remote images to clickable links instead of auto-loading them. HTTP responses include per-response CSP nonces (`img-src 'self' data:`), `Referrer-Policy: no-referrer`, and `X-Frame-Options: DENY`.
- **First-class table UX (mobile & desktop)**:
  - Strips Pandoc's proportional `<colgroup>` widths and wraps every table in a smooth horizontal scroll card with top-aligned cells and smart column widths.
  - **Tap any table column header** to copy the entire column as clean plain text.
  - One-tap **MD** and **TSV** copy buttons on every table.
- **Agent Session Markdown Templates** (`bin/md_template.py`, `/api/export.md`, and CLI `export`):
  - **Standard (`standard`)**: canonical YAML frontmatter (omitting empty keys), metadata header, Table of Contents (for 3+ turns), collapsible `<details>` for Thinking and paired Tool Calls with unified diffs and dynamic backtick fences.
  - **Clean (`clean`)**: compact frontmatter + pure User/Assistant dialogue (minimal token footprint for sharing or feeding to another LLM).
  - **Obsidian (`obsidian`)**: vault-ready frontmatter with `tags` and native collapsible callouts (`> [!abstract]-`, `> [!example]-`, `> [!failure]-`).
  - **Handoff (`handoff`)**: zero-LLM cross-agent resume brief (Session Snapshot, Files Touched, Key Commands & Edits, User Requests Timeline, Latest Exchange).
  - Single-turn auto-titled exports derive the title and download filename from the selected turn (never leaking Turn 1's prompt), and scoped exports (`scope=one` or `tools=0`) recompute counts and `files_touched` for the exported slice.
  - Built-in optional **secret redaction** (`redact=1` / `--redact`) with live detection count before copying or downloading `.md`.
- **Responsive Session Viewer (English default, Chinese included)**:
  - Defaults to **English** (`en`); switch anytime to **Chinese** (`zh-CN`) from the Server Status sheet, via `?lang=zh-CN`, or by setting `lang = "zh-CN"` in `setup()`.
  - Persists reading and export preferences in `localStorage` across sessions: process toggle, `Single / All` view choice (applied on `view=auto` entry links while explicit `view=one` / `view=all` always win and blocked storage falls back to `one`), export template, scope, and `thinking` / `tools` / `redact` checkboxes. Background polling shows an update banner when relevant content changes and reloads only when you click **Refresh**.
  - iOS: floating translucent toolbar (sessions drawer, turn stepper `‹ 8 / 12 ›` opening the turn list, process toggle, share sheet with export and resume command) over a large-title header with a `Single / All` segmented control and safe-area bottom padding.
  - macOS (fine pointer): unified window toolbar, denser controls, and centered dialogs. System colors in light and dark mode.
  - Prompts render as trailing message bubbles; thinking and tool calls as an inset grouped list; export and turn list as bottom sheets with drag-to-dismiss gestures and focus management.
  - System font for text; code uses local `"Berkeley Mono", "Maple Mono NF CN"` (CSS names only, graceful system monospace fallback).
  - Paired tool call + result cards with category-colored labels (`shell` / `edit` / `read` / `search` / `web` / `agent` / `error`) and colored unified diffs for file edits.
- **Cross-device via `rex open`, `ctx.server` delegation & `client.url.open`**:
  - Desktop Rex app clients execute actions from their **own** local `init.lua` even when viewing a remote host's session. When `ctx.server` is set, `rex-md-preview` delegates `open_preview.py` over SSH to that remote host (resolving `${XDG_CONFIG_HOME:-$HOME/.config}/rex/plugins/rex-md-preview/bin/open_preview.py` and `command -v python3`, passing the JSON payload on stdin) so transcripts are read on the owning host and `rex open --autostart=false -C <client_label> <url>` forwards `127.0.0.1:<port>` back to the triggering computer before launching its browser.
  - Local desktop sessions also go through `rex open`; Rex for iOS uses `client.url.open` (in-app browser with automatic localhost port forwarding); CLI calls fall back to `open`.
  - **Multi-computer setup**: install `rex-md-preview` and add `require("plugins.rex-md-preview").setup(...)` in each machine's `~/.config/rex/init.lua` (with a unique client Label in *Settings → General → Client Info*). Remote SSH delegation currently supports desktop Rex app clients on POSIX hosts (tested on macOS; Linux is untested; native Windows clients are not yet supported because `bin/open_preview.py` uses `fcntl`).
- **Zero agent hooks required**: resolves the focused block's session via Rex OSC 7577 (`program_resume_records`) with read-only PID / `lsof` / SQLite fallbacks.
- **Local-only & self-healing singleton daemon**:
  - Single managed server bound to `127.0.0.1` with a 192-bit random token (`0600` atomic state file), lifetime `instance.lock` ownership, and strict transcript root whitelist.
  - Serialized startup via kernel `fcntl.flock` lock (`server.lock`), `SIGHUP`-immune, graceful `SIGTERM` shutdown, and automatic restart when `bin/server.py`, `bin/md_template.py`, `bin/escape_raw_html.lua`, `idle_timeout`, `pandoc` (including removing an override to restore the default), or `lang` changes (preserving the port and token only across verified live restarts; cold starts rotate the token). Invalid explicit `pandoc` paths fail fast before stopping a running daemon.
  - Activity-aware idle auto-exit (default 60 minutes without HTTP activity; configurable via `idle_timeout`, set `0` to stay resident).
  - Standalone `--foreground` debug runs stay completely isolated from the managed daemon's `server.json`.

## Supported Agents

- **agy** (Google Antigravity CLI)
- **claude** ([Claude Code](https://docs.anthropic.com/en/docs/claude-code))
- **codex** ([OpenAI Codex CLI](https://github.com/openai/codex))
- **opencode** ([OpenCode](https://github.com/sst/opencode), SQLite v1/v2 read-only)
- **pi** ([pi-coding-agent](https://github.com/badlogic/pi-mono))

## Requirements

- **Host & desktop client**: macOS with [Rex](https://www.superlogical.com/rex) (`rex` CLI on host). The managed daemon, `lsof` fallback, local `open` fallback, and POSIX SSH delegation are tested on macOS. Linux is untested; native Windows clients are not yet supported (`bin/open_preview.py` requires POSIX `fcntl`).
- Python 3.9+ (macOS built-in `/usr/bin/python3` works out of the box, zero pip dependencies)
- [Pandoc](https://pandoc.org/) 3.11+ (`brew install pandoc`; default MathML HTML5 output, tested with 3.15 — older versions such as 3.1.12.2 emit `<span class="math inline">` instead of `<math>`)

## Install

Clone the repository and run the installer:

```sh
git clone https://github.com/kravis-lau/rex-md-preview.git
cd rex-md-preview
./install.sh
```

Or link manually into `${XDG_CONFIG_HOME:-~/.config}/rex/plugins/rex-md-preview`:

```sh
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/rex/plugins"
ln -sfn /path/to/rex-md-preview "${XDG_CONFIG_HOME:-$HOME/.config}/rex/plugins/rex-md-preview"
```

Then add to `~/.config/rex/init.lua`:

```lua
require("plugins.rex-md-preview").setup({
  key = { "ctrl+m", "ctrl+[KeyM]" },
  -- lang = "zh-CN", -- optional: default UI language ("en" or "zh-CN")
})
```

Validate and reload Rex:

```sh
rex config check && rex config reload
```

> For remote SSH delegation, install the plugin at `${XDG_CONFIG_HOME:-~/.config}/rex/plugins/rex-md-preview` on each remote host.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `key` | `false` | Key or list of keys bound to `md_preview_pane` (e.g. `{ "ctrl+m", "ctrl+[KeyM]" }` or `{ "cmd+shift+m", "cmd+shift+[KeyM]" }`). |
| `idle_timeout` | `3600` | Seconds without HTTP activity before the background server auto-exits (`0` disables auto-exit). |
| `lang` | `"en"` | Default web UI language (`"en"` or `"zh-CN"`). Users can also switch from the Server Status sheet or pass `?lang=zh-CN` / `?lang=en`. |
| `python` | `"/usr/bin/python3"` | Python 3 executable path on the local host. |
| `pandoc` | `nil` | Optional explicit `pandoc` binary path. When unset, resolution order is `PANDOC_PATH` → `/opt/homebrew/bin/pandoc` → `/usr/local/bin/pandoc` → `PATH`. |
| `rex` | `nil` | Optional explicit `rex` CLI binary path override (auto-discovered from `PATH`, the standard Rex Server bundle path, or the running server PID). |
| `helper` | `<plugin>/bin/open_preview.py` | Optional override for the resolver script path. |

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `REX_MD_PREVIEW_STATE_DIR` | `~/.local/state/rex-md-preview` | Directory storing `server.json`, `server.lock`, `instance.lock`, and `server.log`. |
| `REX_MD_PREVIEW_IDLE_TIMEOUT` | `3600` | Idle auto-exit timeout in seconds (`0` disables). |
| `REX_MD_PREVIEW_LANG` | `"en"` | Default web UI language (`"en"` or `"zh-CN"`). |
| `PANDOC_PATH` | unset | Explicit path to the `pandoc` binary. |
| `REX_SERVER` | unset | Passed to `rex open` when connecting to a specific local Rex server socket. |

## Actions & CLI

- **Markdown Preview** (`md_preview_pane`): resolves the focused block's agent session and opens it in the triggering device's browser (falls back to the recent sessions index for plain shells).

The recent sessions list and server status (with language switch and two-tap stop) live in the web page: open the top-left sessions drawer, or the toolbar on `/sessions`.

```sh
rex do -b "$REX_BLOCK" md_preview_pane

# Lifecycle management, Markdown export, and isolated foreground debugging
python3 bin/open_preview.py status
python3 bin/open_preview.py restart --idle-timeout 1800 --lang en
python3 bin/open_preview.py stop
python3 bin/open_preview.py export --agent codex --target ~/.codex/sessions/.../rollout.jsonl --template standard --redact -o ./exports/
# Runs on an ephemeral port/token without touching the managed daemon's server.json
python3 bin/server.py --foreground --idle-timeout 0
```

## Rex for iOS Note

Rex for iOS (`<= 1.0.4`) decodes custom `actions` from the server's `client.keymap` for the Command Palette, but does not yet apply the server `init.lua`'s `bindings` array. Shortcuts bound via `rex.bind` do not show a KBD badge or fire on iPhone/iPad yet.

Recommended ways to trigger on iPhone today:
1. **Command Palette**: search `ma` and tap **Markdown Preview**.
2. **Apple Shortcuts**: use Rex for iOS's built-in **Run Rex Action** shortcut with `md_preview_pane` (zero arguments) and bind it to the Action Button, Back Tap, or Control Center.

## Security & Privacy

- Runs a single local Python HTTP server (`bin/server.py`) bound to `127.0.0.1` and invokes `pandoc --sandbox` locally.
- Reads agent transcripts **read-only** from standard local locations:
  - `agy`: `~/.gemini/antigravity-cli/brain/<id>/.system_generated/logs/transcript_full.jsonl` (or `transcript.jsonl`)
  - `claude`: `$CLAUDE_CONFIG_DIR/projects/*/<id>.jsonl` (and `sessions/<pid>.json`)
  - `codex`: `$CODEX_HOME/sessions/*/*/*/rollout-*.jsonl`
  - `opencode`: `$XDG_DATA_HOME/opencode/opencode.db` (opened `?mode=ro`)
  - `pi`: `$PI_CODING_AGENT_DIR/sessions/*/*.jsonl`
- Stores server port/token/log under `~/.local/state/rex-md-preview/` (`server.json` mode `0600`).
- **Keep preview URLs private**: URLs contain the server bearer token in `?token=`. Do not paste raw preview URLs or unredacted screenshots into public issues or chats. Note that passing the URL to `rex open` or `open` also briefly exposes it in local process arguments (`ps`).
- **Redaction is best-effort**: built-in regex secret redaction (`--redact` / `redact=1`) catches common API keys, quoted JSON/YAML secrets, connection URL passwords, HTTP auth headers, JWTs, and private keys, but cannot guarantee detection of every secret format. Always review exported Markdown before sharing.

See [SECURITY.md](SECURITY.md) for the threat model and vulnerability reporting instructions.

## Test

```sh
# Unit & integration tests (Node.js runs the client JS behavior tests; skipped otherwise)
/usr/bin/python3 -m unittest discover -s tests -v

# Include live Rex server Lua smoke check
REX_MD_PREVIEW_LIVE_REX_TESTS=1 /usr/bin/python3 -m unittest discover -s tests -v
```

## Uninstall

```sh
./install.sh --uninstall
```

Then remove the `require("plugins.rex-md-preview")` line from `~/.config/rex/init.lua` and run `rex config reload`.

## Acknowledgements

- Markdown template design draws inspiration from [mjaverto/ace](https://github.com/mjaverto/ace), `oh-my-pi`, and [claude-code-log](https://github.com/daaain/claude-code-log).
- Bottom sheet and drawer gesture physics follow [Vaul](https://github.com/emilkowalski/vaul).

## Disclaimer

`rex-md-preview` is an independent community plugin and is not officially affiliated with or endorsed by Superlogical (Rex) or Apple.

## License

[MIT](LICENSE)
