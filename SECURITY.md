# Security Policy

## Threat Model

`rex-md-preview` reads local coding-agent transcripts read-only and serves rendered HTML on a loopback-only HTTP server (`127.0.0.1`).

Key defenses:
- Loopback binding (`127.0.0.1`) with a 192-bit random bearer token stored in `~/.local/state/rex-md-preview/server.json` (`0600`). Cold starts always rotate the token, and stopped state clears `token` and `pid` so stale ports are never probed.
- Health checks verify `state.pid` belongs to this server script (`_pid_is_our_server`) before probing `/api/health`, and then confirm `health.pid == state.pid`. Stop requests prefer a verified `health.pid`, or fall back to `state.pid` only when `_pid_is_our_server(state.pid)` passes.
- Transcript root whitelist enforced on `/view`, `/api/state`, `/api/export.md`, and CLI `export`.
- Pandoc invoked with `--sandbox` and `bin/escape_raw_html.lua` (converting raw HTML blocks and inlines to escaped text), followed by an allowlist HTML/MathML sanitizer that balances tags, strips untrusted classes/IDs, rejects unsafe URL schemes (`javascript:`, `vbscript:`, `data:`, etc.), and converts remote images to clickable links instead of auto-loading them.
- Per-response CSP nonces (`img-src 'self' data:`), `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
- `POST /api/server/stop` requires both the bearer token (compared as UTF-8 bytes) and the custom `X-Rex-Preview: 1` header.
- Optional regex secret redaction (`--redact` / `redact=1`) is **best-effort** and does not guarantee detection of every secret format.

Known limitations:
- Because the bearer token is carried in the query string (`?token=`) to support Rex iOS localhost forwarding, treat preview URLs as credentials and never share them publicly.
- Passing the preview URL to `rex open` or `open` briefly exposes the URL (including `?token=`) in local process arguments (`ps`) while the launcher executes.
- Any local process running as the same OS user can read `server.json` and access the loopback server.

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:
- Use GitHub **Private Vulnerability Reporting** (Security → Advisories → Report a vulnerability).
- **Maintainer note**: enable Private Vulnerability Reporting in GitHub repository settings when publishing this repository.
- Include reproduction steps, affected version/commit, and the agent transcript type involved — **do not include real secrets or unredacted personal transcripts**.
