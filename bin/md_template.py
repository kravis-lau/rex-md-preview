#!/usr/bin/env python3
"""Agent session Markdown template engine for rex-md-preview.

Synthesizes best-in-class patterns from the coding-agent transcript ecosystem:
- Canonical YAML frontmatter omitting null/empty keys (mjaverto/ace style)
- Paired tool calls with category, primary arg, status & line counts (oh-my-pi / claude-code-log)
- Dynamic backtick fence sizing so embedded ``` blocks never break formatting
- Unified diff rendering for file edit tools via stdlib difflib
- Four templates: standard, clean, obsidian, handoff
- Optional regex-based secret redaction with match counting
"""

import difflib
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple

TEMPLATE_IDS = ("standard", "clean", "obsidian", "handoff")

_SHELL_TOOLS = {
    "run_command", "bash", "shell", "exec_command", "local_shell_call",
    "terminal", "command_status", "send_command_input", "execute_command",
}
_EDIT_TOOLS = {
    "edit", "edit_file", "multiedit", "multi_edit", "write", "write_file",
    "write_to_file", "replace_file_content", "multi_replace_file_content",
    "apply_patch", "notebookedit", "create_file", "patch", "delete_file",
}
_READ_TOOLS = {
    "read", "read_file", "view_file", "view_file_outline", "view_code_item",
    "ls", "list_dir", "find_file",
}
_SEARCH_TOOLS = {
    "grep", "grep_search", "glob", "find_by_name", "rg", "ripgrep",
    "ast_grep", "codegraph", "search_files",
}
_WEB_TOOLS = {
    "search_web", "websearch", "web_search", "webfetch", "web_fetch",
    "read_url_content", "fetch", "browser",
}
_AGENT_TOOLS = {
    "task", "agent", "invoke_subagent", "subagent", "send_message",
    "todowrite", "askuserquestion", "ask_question", "swarm",
}

_PRIMARY_ARG_KEYS = (
    "CommandLine", "command", "cmd",
    "file_path", "Path", "TargetFile", "AbsolutePath", "path",
    "query", "url", "uri", "Url", "pattern", "Pattern", "Query",
    "Role", "Prompt", "prompt", "description", "toolSummary",
)

_PATCH_FILE_RE = re.compile(r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$", re.M)
_BACKTICK_RUN_RE = re.compile(r"`+")

_SECRET_PATTERNS: List[Tuple[re.Pattern, Any]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"\b(?:"
            r"sk-ant-[A-Za-z0-9_-]{16,}"
            r"|sk-proj-[A-Za-z0-9_-]{16,}"
            r"|sk_(?:live|test)_[A-Za-z0-9]{16,}"
            r"|sk-[A-Za-z0-9_-]{20,}"
            r"|AIza[0-9A-Za-z_-]{35}"
            r"|gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|glpat-[A-Za-z0-9_-]{16,}"
            r"|hf_[A-Za-z0-9]{20,}"
            r"|npm_[A-Za-z0-9]{20,}"
            r"|xox[baprs]-[A-Za-z0-9-]{16,}"
            r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
            r")\b"
        ),
        "[REDACTED]",
    ),
    (
        re.compile(r"\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{12,}"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/@]+:)(?!\[REDACTED\])([^@\s/\"']+)(@)",
            re.I,
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    # Quoted or unquoted explicit secret keys (e.g. "password": "hunter2", "api_key":"...", AWS_SECRET_ACCESS_KEY=...)
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])([\"']?(?:[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|PRIVATE_KEY|PASSWORD|PASSWD|CLIENT_SECRET))[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED)([^\s\"'`,;]{6,})([\"']?)"
        ),
        r"\1[REDACTED]\3",
    ),
    # Generic "token" / token: <value> (require 12+ chars to avoid booleans/labels like token: true)
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])([\"']?token[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED)([^\s\"'`,;]{12,})([\"']?)"
        ),
        r"\1[REDACTED]\3",
    ),
]


def _one_line(text: str, limit: int = 90) -> str:
    s = re.sub(r"\s+", " ", (text or "")).strip()
    if len(s) <= limit:
        return s
    return s[: max(1, limit - 1)].rstrip() + "…"


def parse_raw_args(raw: Any) -> Any:
    """Decode JSON-stringified tool arguments when possible."""
    if isinstance(raw, str):
        s = raw.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except Exception:
                return raw
    return raw


def classify_tool(name: str) -> str:
    low = (name or "").strip().lower()
    # Exact registries take precedence over substring fallbacks so e.g. search_web -> web.
    if low in _SHELL_TOOLS:
        return "shell"
    if low in _EDIT_TOOLS:
        return "edit"
    if low in _READ_TOOLS:
        return "read"
    if low in _SEARCH_TOOLS:
        return "search"
    if low in _WEB_TOOLS:
        return "web"
    if low in _AGENT_TOOLS:
        return "agent"
    if "shell" in low or "bash" in low or low.endswith("_command"):
        return "shell"
    if "edit" in low or "write" in low or "patch" in low:
        return "edit"
    if low.startswith("read_") or low.startswith("view_"):
        return "read"
    if "grep" in low or "glob" in low or "find" in low or "search" in low:
        return "search"
    if "web" in low or "url" in low or "http" in low:
        return "web"
    if "agent" in low or "subagent" in low:
        return "agent"
    return "tool"


def extract_file_paths(name: str, raw_args: Any) -> List[str]:
    args = parse_raw_args(raw_args)
    paths: List[str] = []
    if isinstance(args, dict):
        for k in ("file_path", "Path", "TargetFile", "AbsolutePath", "path", "notebook_path"):
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(v.strip())
        for k in ("patch", "input", "raw"):
            v = args.get(k)
            if isinstance(v, str) and "*** " in v:
                paths.extend(m.strip() for m in _PATCH_FILE_RE.findall(v) if m.strip())
    elif isinstance(args, str) and "*** " in args:
        paths.extend(m.strip() for m in _PATCH_FILE_RE.findall(args) if m.strip())
    dedup: List[str] = []
    for p in paths:
        if p not in dedup:
            dedup.append(p)
    return dedup


def extract_primary_arg(name: str, raw_args: Any, limit: int = 90) -> str:
    args = parse_raw_args(raw_args)
    low = (name or "").strip().lower()
    if isinstance(args, dict):
        if low in ("grep", "grep_search", "ripgrep", "ast_grep"):
            pat = args.get("pattern") or args.get("Query") or args.get("query") or args.get("pat")
            pth = args.get("path") or args.get("SearchPath") or args.get("paths")
            if isinstance(pat, str) and pat.strip():
                if isinstance(pth, str) and pth.strip():
                    return _one_line(f"{pat} @ {pth}", limit)
                return _one_line(pat, limit)
        for k in _PRIMARY_ARG_KEYS:
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                first = v.strip().splitlines()[0]
                return _one_line(first, limit)
        # Fallback: first non-empty string field
        for v in args.values():
            if isinstance(v, str) and v.strip():
                return _one_line(v.strip().splitlines()[0], limit)
        try:
            return _one_line(json.dumps(args, ensure_ascii=False), limit)
        except Exception:
            return _one_line(str(args), limit)
    if isinstance(args, str):
        patch_files = _PATCH_FILE_RE.findall(args)
        if patch_files:
            return _one_line(", ".join(dict.fromkeys(p.strip() for p in patch_files)), limit)
        first = args.strip().splitlines()[0] if args.strip() else ""
        return _one_line(first, limit)
    return ""


def _unified_diff(old: str, new: str, label: str) -> str:
    old_lines = old.splitlines(keepends=True)
    new_lines = new.splitlines(keepends=True)
    if old_lines and not old_lines[-1].endswith("\n"):
        old_lines[-1] += "\n"
    if new_lines and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
            n=3,
        )
    )
    return "".join(diff_lines).rstrip("\n")


def build_tool_diff(name: str, raw_args: Any, max_chars: int = 12000) -> str:
    """Build a unified diff for file-editing tool calls when before/after text or patch is present."""
    args = parse_raw_args(raw_args)
    if isinstance(args, str):
        if "*** Begin Patch" in args or ("\n@@ " in args and ("\n+" in args or "\n-" in args)):
            return args[:max_chars]
        return ""
    if not isinstance(args, dict):
        return ""

    file_label = ""
    for k in ("file_path", "Path", "TargetFile", "AbsolutePath", "path"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            file_label = v.strip()
            break
    if not file_label:
        file_label = "file"

    # Patch text nested inside dict
    for k in ("patch", "diff", "input"):
        v = args.get(k)
        if isinstance(v, str) and ("*** Begin Patch" in v or ("\n@@ " in v and "\n+" in v)):
            return v[:max_chars]

    # Single replacement pair
    pair_keys = (
        ("old_string", "new_string"),
        ("Target", "Replacement"),
        ("TargetContent", "ReplacementContent"),
        ("oldString", "newString"),
        ("oldText", "newText"),
    )
    for ok, nk in pair_keys:
        if isinstance(args.get(ok), str) and isinstance(args.get(nk), str):
            diff = _unified_diff(args[ok], args[nk], file_label)
            return diff[:max_chars] if diff else ""

    # Multi-edit list
    for list_key in ("edits", "Edits", "ReplacementChunks"):
        items = args.get(list_key)
        if isinstance(items, list) and items:
            chunks: List[str] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                for ok, nk in pair_keys:
                    if isinstance(item.get(ok), str) and isinstance(item.get(nk), str):
                        d = _unified_diff(item[ok], item[nk], file_label)
                        if d:
                            chunks.append(d)
                        break
            if chunks:
                return "\n\n".join(chunks)[:max_chars]
    return ""


def format_tool_input_body(raw_args: Any, max_chars: int = 4000) -> Tuple[str, str]:
    """Return (formatted_body, fence_lang)."""
    args = parse_raw_args(raw_args)
    if isinstance(args, dict):
        for k in ("CommandLine", "command", "cmd"):
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                return truncate_text(v.strip(), max_chars), "bash"
        try:
            s = json.dumps(args, ensure_ascii=False, indent=2)
            return truncate_text(s, max_chars), "json"
        except Exception:
            return truncate_text(str(args), max_chars), ""
    if isinstance(args, str):
        lang = "diff" if ("*** Begin Patch" in args or args.startswith("--- ")) else ""
        return truncate_text(args.strip(), max_chars), lang
    return truncate_text(str(args or ""), max_chars), ""


def truncate_text(text: str, max_chars: int) -> str:
    if not text or max_chars <= 0 or len(text) <= max_chars:
        return text
    omitted = len(text) - max_chars
    return text[:max_chars].rstrip() + f"\n… [truncated {omitted} chars]"


def fenced_block(text: str, lang: str = "") -> str:
    """Wrap text in a backtick fence sized longer than any internal backtick run."""
    body = (text or "").rstrip("\n")
    runs = _BACKTICK_RUN_RE.findall(body)
    longest = max((len(r) for r in runs), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{body}\n{fence}"


def redact_secrets(text: str) -> Tuple[str, int]:
    """Replace high-confidence secrets with [REDACTED] and return (text, count)."""
    if not text:
        return text, 0
    total = 0
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out, n = pat.subn(repl, out)
        total += n
    return out, total


def count_potential_secrets(text: str) -> int:
    if not text:
        return 0
    _, count = redact_secrets(text)
    return count


def _yaml_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    # JSON string encoding is valid YAML 1.2 for single-line scalars and safely escapes colons/quotes/newlines.
    return json.dumps(str(val), ensure_ascii=False)


def render_frontmatter(fields: List[Tuple[str, Any]]) -> str:
    """Render YAML frontmatter omitting None, empty strings, and empty lists."""
    lines: List[str] = ["---"]
    for key, val in fields:
        if val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        if isinstance(val, list):
            cleaned = [x for x in val if x is not None and str(x).strip()]
            if not cleaned:
                continue
            lines.append(f"{key}:")
            for item in cleaned:
                lines.append(f"  - {_yaml_scalar(item)}")
        elif isinstance(val, dict):
            non_empty = [(k, v) for k, v in val.items() if v is not None and str(v).strip() != ""]
            if not non_empty:
                continue
            lines.append(f"{key}:")
            for k, v in non_empty:
                lines.append(f"  {k}: {_yaml_scalar(v)}")
        else:
            lines.append(f"{key}: {_yaml_scalar(val)}")
    lines.append("---")
    return "\n".join(lines)


def _obsidian_callout(kind: str, title: str, body: str, collapsed: bool = True) -> str:
    marker = "-" if collapsed else ""
    out = [f"> [!{kind}]{marker} {title}"]
    for line in (body or "").splitlines():
        out.append(f"> {line}" if line else ">")
    return "\n".join(out)


def _tool_summary_line(tl: Dict[str, Any]) -> str:
    name = str(tl.get("name") or "tool")
    summary = str(tl.get("summary") or "").strip()
    status = str(tl.get("status") or "ok")
    out_lines = tl.get("output_lines") or 0
    head = f"{name}({summary})" if summary else name
    if status == "error":
        tail = f"error · {out_lines} lines" if out_lines else "error"
    elif status == "pending":
        tail = "pending"
    else:
        tail = f"ok · {out_lines} lines" if out_lines else "ok"
    return f"→ {head} ⇒ {tail}"


def _escape_summary(text: str) -> str:
    return (
        (text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _tool_payload_blocks(tl: Dict[str, Any], max_output: int = 3000) -> List[str]:
    diff = str(tl.get("diff") or "").strip()
    inp = str(tl.get("input") or "").strip()
    inp_lang = str(tl.get("lang") or "")
    out = truncate_text(str(tl.get("output") or "").strip(), max_output)

    inner: List[str] = []
    if diff:
        inner.append(fenced_block(diff, "diff"))
    elif inp:
        inner.append(fenced_block(inp, inp_lang))
    if out:
        inner.append("**Output**\n\n" + fenced_block(out, ""))
    return inner


def _render_tool_md_standard(tl: Dict[str, Any], max_output: int = 3000) -> str:
    cat = str(tl.get("category") or "tool")
    line = _tool_summary_line(tl)
    inner = _tool_payload_blocks(tl, max_output=max_output)

    if not inner:
        return f"- `{cat}` {line}"

    body = "\n\n".join(inner)
    return (
        f"<details>\n"
        f"<summary><code>{_escape_summary(cat)}</code> {_escape_summary(line)}</summary>\n\n"
        f"{body}\n\n"
        f"</details>"
    )


def _render_tool_md_obsidian(tl: Dict[str, Any], max_output: int = 3000) -> str:
    cat = str(tl.get("category") or "tool")
    status = str(tl.get("status") or "ok")
    kind = "failure" if status == "error" else "example"
    title = f"Tool [{cat}]: {_tool_summary_line(tl)}"
    inner = _tool_payload_blocks(tl, max_output=max_output)
    body = "\n\n".join(inner) if inner else "_No payload_"
    return _obsidian_callout(kind, title, body, collapsed=True)


def _slice_turns(
    turns: List[Dict[str, Any]],
    scope: str = "all",
    turn_index: Optional[int] = None,
) -> List[Tuple[int, Dict[str, Any]]]:
    total = len(turns)
    if total == 0:
        return []
    if scope == "one":
        idx = total if turn_index is None else max(1, min(total, int(turn_index)))
        return [(idx, turns[idx - 1])]
    return list(enumerate(turns, 1))


def _meta_pills(meta: Dict[str, Any]) -> List[str]:
    pills: List[str] = []
    if meta.get("agent"):
        pills.append(f"**Agent:** `{meta['agent']}`")
    if meta.get("model"):
        pills.append(f"**Model:** `{meta['model']}`")
    if meta.get("git_branch"):
        pills.append(f"**Branch:** `{meta['git_branch']}`")
    if meta.get("cwd"):
        pills.append(f"**Workspace:** `{meta['cwd']}`")
    turns = meta.get("turn_count")
    tools = meta.get("tool_call_count")
    errs = meta.get("error_count") or 0
    if turns is not None:
        stat = f"{turns} turns"
        if tools:
            stat += f" · {tools} tools"
        if errs:
            stat += f" · {errs} errors"
        pills.append(f"**Activity:** {stat}")
    if meta.get("started_at"):
        span = str(meta["started_at"])
        if meta.get("ended_at") and meta["ended_at"] != meta["started_at"]:
            span += f" → {meta['ended_at']}"
        pills.append(f"**Time:** {span}")
    return pills


def _scoped_meta(
    selected: List[Tuple[int, Dict[str, Any]]],
    meta: Dict[str, Any],
    *,
    scope: str = "all",
    show_tools: bool = True,
) -> Dict[str, Any]:
    scoped = dict(meta)
    if scope == "one":
        sel_turns = [t for _, t in selected]
        scoped["turn_count"] = len(sel_turns)
        scoped["tool_call_count"] = sum(len(t.get("tools") or []) for t in sel_turns) if show_tools else 0
        scoped["error_count"] = (
            sum(1 for t in sel_turns for tl in (t.get("tools") or []) if tl.get("status") == "error")
            if show_tools else 0
        )
        scoped_files: List[str] = []
        if show_tools:
            for t in sel_turns:
                for tl in t.get("tools") or []:
                    if tl.get("category") == "edit":
                        for fp in tl.get("file_paths") or ([tl["file_path"]] if tl.get("file_path") else []):
                            if fp and fp not in scoped_files:
                                scoped_files.append(fp)
        scoped["files_touched"] = scoped_files
    elif not show_tools:
        scoped["tool_call_count"] = 0
        scoped["error_count"] = 0
        scoped["files_touched"] = []
    return scoped


def effective_title(
    turns: List[Dict[str, Any]],
    meta: Dict[str, Any],
    *,
    scope: str = "all",
    turn_index: Optional[int] = None,
) -> str:
    """Resolve display title without leaking Turn 1 prompt into single-turn auto-titled exports."""
    raw_title = str(meta.get("title") or "").strip()
    is_explicit = meta.get("title_explicit")
    if scope == "one" and is_explicit is False:
        selected = _slice_turns(turns, scope="one", turn_index=turn_index)
        if selected:
            prompt = (selected[-1][1].get("prompt") or "").strip()
            if prompt:
                return _one_line(prompt.splitlines()[0], 80)
            return f"Turn {selected[-1][0]}"
    return raw_title or str(meta.get("session_id") or "Agent Session").strip()


def render_session_markdown(
    turns: List[Dict[str, Any]],
    meta: Dict[str, Any],
    *,
    template: str = "standard",
    scope: str = "all",
    turn_index: Optional[int] = None,
    include_thinking: Optional[bool] = None,
    include_tools: Optional[bool] = None,
    redact: bool = False,
) -> Tuple[str, int]:
    """Render a normalized session into Markdown using one of the supported templates.

    Returns (markdown_text, redacted_secret_count).
    """
    tmpl = template if template in TEMPLATE_IDS else "standard"
    norm_scope = "one" if scope == "one" else "all"
    selected = _slice_turns(turns, scope=norm_scope, turn_index=turn_index)
    title = effective_title(turns, meta, scope=norm_scope, turn_index=turn_index)
    exported_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    if tmpl == "clean":
        show_thinking = False if include_thinking is None else bool(include_thinking)
        show_tools = False if include_tools is None else bool(include_tools)
        scoped = _scoped_meta(selected, meta, scope=norm_scope, show_tools=show_tools)
        out = _render_clean(selected, scoped, title, show_thinking, show_tools, scope=norm_scope)
    elif tmpl == "obsidian":
        show_thinking = True if include_thinking is None else bool(include_thinking)
        show_tools = True if include_tools is None else bool(include_tools)
        scoped = _scoped_meta(selected, meta, scope=norm_scope, show_tools=show_tools)
        out = _render_obsidian(selected, scoped, title, show_thinking, show_tools, scope=norm_scope)
    elif tmpl == "handoff":
        show_tools = True if include_tools is None else bool(include_tools)
        scoped = _scoped_meta(selected, meta, scope=norm_scope, show_tools=show_tools)
        out = _render_handoff(turns, selected, scoped, title, exported_at, scope=norm_scope, show_tools=show_tools)
    else:
        show_thinking = True if include_thinking is None else bool(include_thinking)
        show_tools = True if include_tools is None else bool(include_tools)
        scoped = _scoped_meta(selected, meta, scope=norm_scope, show_tools=show_tools)
        out = _render_standard(selected, scoped, title, exported_at, show_thinking, show_tools, scope=norm_scope)

    out = out.rstrip() + "\n"
    if redact:
        return redact_secrets(out)
    return out, 0


def _render_standard(
    selected: List[Tuple[int, Dict[str, Any]]],
    meta: Dict[str, Any],
    title: str,
    exported_at: str,
    show_thinking: bool,
    show_tools: bool,
    *,
    scope: str = "all",
) -> str:
    fm = render_frontmatter([
        ("schema", "rex-session-md/v1"),
        ("title", title),
        ("agent", meta.get("agent")),
        ("session_id", meta.get("session_id")),
        ("model", meta.get("model")),
        ("cwd", meta.get("cwd")),
        ("git_branch", meta.get("git_branch")),
        ("cli_version", meta.get("cli_version")),
        ("started_at", meta.get("started_at")),
        ("ended_at", meta.get("ended_at")),
        ("exported_at", exported_at),
        ("scope", scope if scope == "one" else None),
        ("turn", selected[-1][0] if (scope == "one" and selected) else None),
        ("turns", meta.get("turn_count", len(selected))),
        ("tool_calls", meta.get("tool_call_count") or None),
        ("errors", meta.get("error_count") or None),
        ("files_touched", (meta.get("files_touched") or [])[:30]),
        ("resume", meta.get("resume_command")),
    ])
    parts: List[str] = [fm, "", f"# {title}"]

    pills = _meta_pills(meta)
    if pills:
        parts.append("")
        parts.append("> " + "  \n> ".join(pills))

    if len(selected) >= 3:
        toc = ["", "## Contents", ""]
        for idx, t in selected:
            excerpt = _one_line((t.get("prompt") or "(no prompt)").splitlines()[0], 72)
            stamp = f" `{t['timestamp']}`" if t.get("timestamp") else ""
            toc.append(f"- [Turn {idx}](#turn-{idx}){stamp} — {excerpt}")
        parts.append("\n".join(toc))

    for pos, (idx, t) in enumerate(selected):
        if pos > 0:
            parts.append("\n---")
        stamp = f" · {t['timestamp']}" if t.get("timestamp") else ""
        parts.append(f'\n<a id="turn-{idx}"></a>\n## Turn {idx}{stamp}')
        if t.get("prompt"):
            parts.append("\n### User\n\n" + t["prompt"].strip())

        if show_thinking and t.get("thinking"):
            th_blocks = t["thinking"]
            th_body = "\n\n---\n\n".join(x.strip() for x in th_blocks if x.strip())
            if th_body:
                label = f"Thinking ({len(th_blocks)} blocks)" if len(th_blocks) > 1 else "Thinking"
                parts.append(
                    f"\n<details>\n<summary>{label}</summary>\n\n{th_body}\n\n</details>"
                )

        if show_tools and t.get("tools"):
            tools = t["tools"]
            err_n = sum(1 for tl in tools if tl.get("status") == "error")
            err_note = f" · {err_n} error{'s' if err_n != 1 else ''}" if err_n else ""
            rendered_tools = [_render_tool_md_standard(tl) for tl in tools]
            parts.append(
                f"\n<details>\n<summary>Tools ({len(tools)} calls{err_note})</summary>\n\n"
                + "\n\n".join(rendered_tools)
                + "\n\n</details>"
            )

        replies = [r.strip() for r in (t.get("replies") or []) if r and r.strip()]
        if replies:
            parts.append("\n### Assistant\n\n" + "\n\n".join(replies))

    return "\n".join(parts)


def _render_clean(
    selected: List[Tuple[int, Dict[str, Any]]],
    meta: Dict[str, Any],
    title: str,
    show_thinking: bool,
    show_tools: bool,
    *,
    scope: str = "all",
) -> str:
    fm = render_frontmatter([
        ("title", title),
        ("agent", meta.get("agent")),
        ("session_id", meta.get("session_id")),
        ("model", meta.get("model")),
        ("started_at", meta.get("started_at")),
        ("scope", scope if scope == "one" else None),
        ("turn", selected[-1][0] if (scope == "one" and selected) else None),
        ("turns", meta.get("turn_count", len(selected))),
    ])
    parts: List[str] = [fm, "", f"# {title}"]
    for pos, (idx, t) in enumerate(selected):
        if pos > 0:
            parts.append("\n---")
        stamp = f" [{t['timestamp']}]" if t.get("timestamp") else ""
        if t.get("prompt"):
            parts.append(f"\n## User{stamp}\n\n{t['prompt'].strip()}")
        if show_thinking and t.get("thinking"):
            th = "\n\n".join(x.strip() for x in t["thinking"] if x.strip())
            if th:
                parts.append(f"\n<details>\n<summary>Thinking</summary>\n\n{th}\n\n</details>")
        if show_tools and t.get("tools"):
            tool_lines = [f"- `{_tool_summary_line(tl)}`" for tl in t["tools"]]
            parts.append("\n" + "\n".join(tool_lines))
        replies = [r.strip() for r in (t.get("replies") or []) if r and r.strip()]
        if replies:
            parts.append(f"\n## Assistant{stamp}\n\n" + "\n\n".join(replies))
    return "\n".join(parts)


def _render_obsidian(
    selected: List[Tuple[int, Dict[str, Any]]],
    meta: Dict[str, Any],
    title: str,
    show_thinking: bool,
    show_tools: bool,
    *,
    scope: str = "all",
) -> str:
    agent = str(meta.get("agent") or "agent")
    cwd = str(meta.get("cwd") or "")
    project = cwd.rstrip("/").split("/")[-1] if cwd else ""
    fm = render_frontmatter([
        ("title", title),
        ("source", "rex-md-preview"),
        ("agent", agent),
        ("session_id", meta.get("session_id")),
        ("project", project or None),
        ("workspace", cwd or None),
        ("branch", meta.get("git_branch")),
        ("model", meta.get("model")),
        ("created", meta.get("started_at")),
        ("updated", meta.get("ended_at")),
        ("scope", scope if scope == "one" else None),
        ("turn", selected[-1][0] if (scope == "one" and selected) else None),
        ("turns", meta.get("turn_count", len(selected))),
        ("tags", ["ai-session", f"agent/{agent}"]),
    ])
    parts: List[str] = [fm, "", f"# {title}"]
    pills = _meta_pills(meta)
    if meta.get("resume_command"):
        pills.append(f"**Resume:** `{meta['resume_command']}`")
    if pills:
        parts.append("")
        parts.append(_obsidian_callout("info", "Session Info", "\n".join(f"- {p}" for p in pills), collapsed=False))

    for pos, (idx, t) in enumerate(selected):
        if pos > 0:
            parts.append("\n---")
        stamp = f" · {t['timestamp']}" if t.get("timestamp") else ""
        parts.append(f"\n## Turn {idx}{stamp}")
        if t.get("prompt"):
            parts.append("\n" + _obsidian_callout("quote", "User", t["prompt"].strip(), collapsed=False))
        if show_thinking and t.get("thinking"):
            th = "\n\n---\n\n".join(x.strip() for x in t["thinking"] if x.strip())
            if th:
                parts.append("\n" + _obsidian_callout("abstract", "Thinking", th, collapsed=True))
        if show_tools and t.get("tools"):
            for tl in t["tools"]:
                parts.append("\n" + _render_tool_md_obsidian(tl))
        replies = [r.strip() for r in (t.get("replies") or []) if r and r.strip()]
        if replies:
            parts.append("\n" + "\n\n".join(replies))
    return "\n".join(parts)


def _render_handoff(
    all_turns: List[Dict[str, Any]],
    selected: List[Tuple[int, Dict[str, Any]]],
    scoped_meta: Dict[str, Any],
    title: str,
    exported_at: str,
    *,
    scope: str = "all",
    show_tools: bool = True,
) -> str:
    fm_fields: List[Tuple[str, Any]] = [
        ("schema", "rex-session-handoff/v1"),
        ("title", title),
        ("agent", scoped_meta.get("agent")),
        ("session_id", scoped_meta.get("session_id")),
        ("model", scoped_meta.get("model")),
        ("cwd", scoped_meta.get("cwd")),
        ("git_branch", scoped_meta.get("git_branch")),
        ("exported_at", exported_at),
        ("scope", scope if scope == "one" else None),
        ("turn", selected[-1][0] if (scope == "one" and selected) else None),
        ("turns", len(selected) if scope == "one" else len(all_turns)),
        ("resume", scoped_meta.get("resume_command")),
    ]
    fm = render_frontmatter(fm_fields)
    parts: List[str] = [fm, "", f"# Handoff: {title}", ""]

    snap_lines = [f"- {p}" for p in _meta_pills(scoped_meta)]
    if scoped_meta.get("resume_command"):
        snap_lines.append(f"- **Resume:** `{scoped_meta['resume_command']}`")
    if snap_lines:
        parts.append("## Session Snapshot\n\n" + "\n".join(snap_lines))

    if show_tools:
        files = scoped_meta.get("files_touched") or []
        if files:
            parts.append("\n## Files Touched\n\n" + "\n".join(f"- `{p}`" for p in files[:40]))

        # Recent commands & failed tools within the selected scope
        recent_tools: List[str] = []
        for idx, t in selected:
            for tl in t.get("tools") or []:
                if tl.get("category") in ("shell", "edit") or tl.get("status") == "error":
                    recent_tools.append(f"- [Turn {idx}] `{_tool_summary_line(tl)}`")
        if recent_tools:
            parts.append("\n## Key Commands & Edits\n\n" + "\n".join(recent_tools[-20:]))

    # Chronological user requests timeline within the selected scope
    req_lines: List[str] = []
    for idx, t in selected:
        pr = (t.get("prompt") or "").strip()
        if pr:
            stamp = f" ({t['timestamp']})" if t.get("timestamp") else ""
            req_lines.append(f"{idx}. {_one_line(pr.splitlines()[0], 120)}{stamp}")
    if req_lines:
        parts.append("\n## User Requests Timeline\n\n" + "\n".join(req_lines))

    # Verbatim latest exchange (or selected turn if scope=one)
    if selected:
        last_idx, last_t = selected[-1]
        parts.append(f"\n## Latest Exchange (Turn {last_idx})")
        if last_t.get("prompt"):
            parts.append("\n### Last User Prompt\n\n" + last_t["prompt"].strip())
        replies = [r.strip() for r in (last_t.get("replies") or []) if r and r.strip()]
        if replies:
            parts.append("\n### Last Assistant Reply\n\n" + "\n\n".join(replies))

    return "\n".join(parts)


def export_filename(
    meta: Dict[str, Any],
    template: str = "standard",
    *,
    turns: Optional[List[Dict[str, Any]]] = None,
    scope: str = "all",
    turn_index: Optional[int] = None,
) -> str:
    """Build a readable, path-safe .md filename."""
    date_prefix = ""
    started = str(meta.get("started_at") or "")
    m = re.match(r"(\d{4}-\d{2}-\d{2})", started)
    if m:
        date_prefix = m.group(1)
    else:
        mt = meta.get("mtime")
        if isinstance(mt, (int, float)) and mt > 0:
            date_prefix = time.strftime("%Y-%m-%d", time.localtime(mt))
        else:
            date_prefix = time.strftime("%Y-%m-%d", time.localtime())

    if turns is not None and scope == "one":
        raw_title = effective_title(turns, meta, scope="one", turn_index=turn_index)
    else:
        raw_title = str(meta.get("title") or meta.get("agent") or "session")
    slug = re.sub(r"[^\w\u4e00-\u9fff-]+", "-", raw_title.lower()).strip("-_")
    slug = re.sub(r"-{2,}", "-", slug)[:48] or "session"
    sid = re.sub(r"[^A-Za-z0-9_-]", "", str(meta.get("session_id") or ""))
    suffix = f"-{sid[-8:]}" if sid else ""
    tmpl_part = f"-{template}" if template and template != "standard" else ""
    return f"{date_prefix}-{slug}{suffix}{tmpl_part}.md"
