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
- Safe `install.sh` (only deletes known plugin files, preserves non-empty state directories and unrelated symlinks, skips self-symlinks, refuses to overwrite non-symlink directories).
- Companion documentation (`README.zh-CN.md`, `SECURITY.md`, `CONTRIBUTING.md`), GitHub Actions CI (`permissions: contents: read`, explicit `shellcheck` install), and issue/PR templates.
