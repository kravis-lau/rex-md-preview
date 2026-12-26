# Changelog

All notable changes to this project will be documented in this file.

## 0.1.0 (Unreleased)

### Added
- Session viewer supporting `agy`, `claude`, `codex`, `opencode` (v1/v2), and `pi` transcripts read-only.
- Four Markdown export templates (`standard`, `clean`, `obsidian`, `handoff`) with optional best-effort secret redaction (covering common API keys, JSON/YAML-quoted keys, URL credentials, HTTP Basic/Bearer auth, JWTs, and private keys).
- Self-healing loopback daemon with `fcntl.flock` startup lock, `instance.lock` ownership, idle auto-exit, isolated `--foreground` mode, verified PID health checks, cold-start token rotation, and automatic reset when overriding `lang` or `idle_timeout` is removed.
- Cross-device previews via `rex open`, POSIX SSH remote delegation (`ctx.server`), and `client.url.open`.
- English (`en`) default web UI with built-in Chinese (`zh-CN`) switcher (`?lang=`, cookie persistence, `lang` option, and `REX_MD_PREVIEW_LANG`).
- Security hardening: Pandoc `--sandbox` + `bin/escape_raw_html.lua`, allowlist HTML/MathML sanitizer (tag balancing, untrusted class/ID stripping, remote images converted to links), per-response CSP nonce (`img-src 'self' data:`), `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, UTF-8 byte token comparison, `view` parameter validation, and consistent `403` target whitelist checks.
- `localStorage` persistence for process toggle, `Single / All` view preference (`view=auto` redirect entry; explicit `view=one` / `view=all` take precedence), export template, scope, and `thinking` / `tools` / `redact` checkboxes, plus `Max-Age=31536000` on the language cookie.
- Strict CLI `export` validation via `argparse`, paired PID-fallback session ID/path resolution, accurate clipboard failure feedback, scoped single-turn auto-titles and metadata, and lazy Pandoc resolution with fail-fast validation for invalid explicit `pandoc` overrides.
- Safe `install.sh` (strict `--uninstall` argument parsing, only deletes known plugin files, preserves non-empty state directories and unrelated symlinks on both install and uninstall, skips self-symlinks, refuses to overwrite non-symlink directories).
- Companion documentation (`README.zh-CN.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`) and issue/PR templates.
