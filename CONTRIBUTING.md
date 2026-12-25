# Contributing

Thanks for your interest in contributing to `rex-md-preview`!

## Development Setup

Requirements:
- macOS with Rex (for live plugin testing)
- Python 3.9+ (zero pip dependencies)
- Pandoc (`brew install pandoc`)
- Optional: Node.js (to syntax-check embedded JS) and ShellCheck (to lint `install.sh`)

## Repository Layout

- `init.lua` — Rex plugin entry point, `md_preview_pane` action, iOS block resolution, and SSH delegation trigger.
- `bin/open_preview.py` — Session resolver, daemon lifecycle manager (`status`/`stop`/`restart`), remote SSH delegator, and CLI `export`.
- `bin/server.py` — Single-file loopback HTTP server, transcript parsers (`agy`, `claude`, `codex`, `opencode`, `pi`), HTML sanitizer, i18n (`en` / `zh-CN`), CSS, and JS.
- `bin/escape_raw_html.lua` — Pandoc Lua filter converting raw HTML blocks/inlines to escaped plain text.
- `bin/md_template.py` — Markdown export templates (`standard`, `clean`, `obsidian`, `handoff`) and regex secret redaction.
- `tests/test_preview.py` — Unit and integration tests (uses stdlib `unittest`).

## Verification Before Opening a PR

```sh
# 1. Unit & integration tests (set REX_MD_PREVIEW_LIVE_REX_TESTS=1 to include live Rex Lua checks)
python3 -m unittest discover -s tests -v

# 2. Byte-compile check
python3 -m py_compile bin/server.py bin/open_preview.py bin/md_template.py tests/test_preview.py

# 3. Embedded JavaScript syntax check
python3 -B -c "import sys; sys.path.insert(0, 'bin'); import server; open('/tmp/rex_preview_check.js', 'w', encoding='utf-8').write(server.PAGE_JS)" && node --check /tmp/rex_preview_check.js && rm -f /tmp/rex_preview_check.js

# 4. Installer lint
bash -n install.sh
shellcheck install.sh
```

## Guidelines

- Keep runtime dependencies at zero (Python 3.9+ stdlib + Pandoc).
- Keep the default UI language English (`en`) and keep `_I18N["zh-CN"]` in sync when adding or changing user-visible strings.
- Never commit personal paths, usernames, hostnames, LAN IPs, tokens, or real transcripts; use RFC 5737 / RFC 2606 placeholders in tests and docs.
- Add tests covering any parser, sanitizer, HTTP header, or lifecycle change.
