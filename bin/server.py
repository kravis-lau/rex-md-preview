#!/usr/bin/env python3
"""Mobile-first + desktop local Markdown viewer for coding-agent sessions in Rex.

Supports agy, codex, claude, opencode (v1/v2), and pi transcripts (read-only).
Single loopback HTTP server (127.0.0.1) with token auth and no strict Host port
rejection so Rex iOS automatic localhost port forwarding works seamlessly.
"""

import argparse
import fcntl
import glob
import hashlib
import html
import json
import os
import re
import secrets
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SCRIPT_DIR = Path(__file__).resolve().parent
_ESCAPE_LUA_FILTER = _SCRIPT_DIR / "escape_raw_html.lua"
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import md_template  # noqa: E402

HOME = Path.home()
DEFAULT_IDLE_TIMEOUT = 3600.0


def _state_dir() -> Path:
    override = os.environ.get("REX_MD_PREVIEW_STATE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return HOME / ".local" / "state" / "rex-md-preview"


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _bundle_sha256(server_script: Path) -> str:
    """Hash server.py together with sibling md_template.py and escape_raw_html.lua."""
    h = hashlib.sha256()
    for p in (server_script, server_script.parent / "md_template.py", server_script.parent / "escape_raw_html.lua"):
        if not p.is_file():
            continue
        h.update(p.name.encode("utf-8") + b"\0")
        with open(p, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
    return h.hexdigest()


def _write_state_atomic(state_file: Path, state: Dict[str, Any]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_file.with_name(f".{state_file.name}.{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp), str(state_file))
    except Exception:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise


def _mark_state_stopped(state_file: Path, my_pid: int) -> None:
    if not state_file.is_file():
        return
    try:
        cur = json.loads(state_file.read_text(encoding="utf-8"))
    except Exception:
        return
    if not isinstance(cur, dict) or cur.get("pid") != my_pid:
        return
    cur["pid"] = None
    cur["token"] = None
    cur["stopped_at"] = time.time()
    try:
        _write_state_atomic(state_file, cur)
    except Exception:
        pass


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


STATE_DIR = _state_dir()
SERVER_STATE_FILE = STATE_DIR / "server.json"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
OPENCODE_ID_RE = re.compile(r"^ses_[A-Za-z0-9_-]+$")
USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.S)
REMINDER_RE = re.compile(r"<system-reminder>.*?</system-reminder>", re.S)

_RENDER_CACHE: Dict[str, Tuple[float, str]] = {}
_CACHE_LOCK = threading.Lock()
_RENDER_CACHE_MAX = 256
_SESSION_CACHE: Dict[Tuple[str, str], Tuple[Any, List[Dict[str, Any]], Dict[str, Any]]] = {}
_SESSION_CACHE_LOCK = threading.Lock()
_SESSION_CACHE_MAX = 64


def _find_pandoc() -> str:
    env_p = os.environ.get("PANDOC_PATH", "").strip()
    if env_p and os.path.isfile(env_p):
        return os.path.realpath(env_p)
    for cand in ("/opt/homebrew/bin/pandoc", "/usr/local/bin/pandoc"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return os.path.realpath(cand)
    found = shutil.which("pandoc")
    if found:
        return os.path.realpath(found)
    raise RuntimeError("pandoc not found")


PANDOC_BIN = _find_pandoc()


def _sha16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _clock(iso: Any) -> str:
    if isinstance(iso, (int, float)) and iso > 0:
        ts = iso / 1000.0 if iso > 1e12 else float(iso)
        return time.strftime("%m-%d %H:%M", time.localtime(ts))
    if isinstance(iso, str):
        m = re.search(r"(\d{2}-\d{2})T(\d{2}:\d{2})", iso)
        if m:
            return m.group(1) + " " + m.group(2)
        m2 = re.search(r"T(\d{2}:\d{2})", iso)
        if m2:
            return m2.group(1)
    return ""


def _iso_ts(val: Any) -> str:
    if isinstance(val, (int, float)) and val > 0:
        ts = val / 1000.0 if val > 1e12 else float(val)
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
    if isinstance(val, str):
        s = val.strip()
        if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", s):
            return s
    return ""


def _make_tool_call(
    name: str,
    raw_args: Any,
    output: str = "",
    is_error: bool = False,
    pending: bool = False,
) -> Dict[str, Any]:
    tool_name = str(name or "tool")
    inp_body, inp_lang = md_template.format_tool_input_body(raw_args)
    file_paths = md_template.extract_file_paths(tool_name, raw_args)
    diff = md_template.build_tool_diff(tool_name, raw_args)
    out_clean = (output or "")[:8000]
    out_lines = len(out_clean.splitlines()) if out_clean.strip() else 0
    if is_error:
        status = "error"
    elif pending and not out_clean.strip():
        status = "pending"
    else:
        status = "ok"
    return {
        "kind": "call",
        "name": tool_name,
        "category": md_template.classify_tool(tool_name),
        "summary": md_template.extract_primary_arg(tool_name, raw_args),
        "status": status,
        "input": inp_body,
        "body": inp_body,
        "lang": inp_lang,
        "output": out_clean,
        "output_lines": out_lines,
        "diff": diff,
        "file_path": file_paths[0] if file_paths else "",
        "file_paths": file_paths,
    }


def _attach_tool_result(tool_item: Dict[str, Any], output: str, is_error: bool = False) -> None:
    chunk = (output or "").strip()
    if chunk:
        prev = (tool_item.get("output") or "").strip()
        combined = (prev + "\n\n" + chunk) if prev else chunk
        combined = combined[:8000]
        tool_item["output"] = combined
        tool_item["output_lines"] = len(combined.splitlines())
    if is_error:
        tool_item["status"] = "error"
    elif tool_item.get("status") == "pending":
        tool_item["status"] = "ok"


def _make_orphan_result(name: str, output: str, is_error: bool = False) -> Dict[str, Any]:
    out_clean = (output or "")[:8000]
    out_lines = len(out_clean.splitlines()) if out_clean.strip() else 0
    return {
        "kind": "result",
        "name": str(name or "tool"),
        "category": md_template.classify_tool(str(name or "tool")),
        "summary": "",
        "status": "error" if is_error else "ok",
        "input": "",
        "body": out_clean,
        "lang": "",
        "output": out_clean,
        "output_lines": out_lines,
        "diff": "",
        "file_path": "",
        "file_paths": [],
    }


def _resume_command_for(agent: str, session_id: str) -> str:
    if not session_id:
        return ""
    if agent == "agy":
        return f"agy --conversation {session_id}"
    if agent == "codex":
        return f"codex resume {session_id}"
    if agent == "claude":
        return f"claude --resume {session_id}"
    if agent == "opencode":
        return f"opencode -s {session_id}"
    if agent == "pi":
        return f"pi --session {session_id}"
    return ""


def _finalize_meta(
    agent: str,
    target: str,
    turns: List[Dict[str, Any]],
    raw: Dict[str, Any],
) -> Dict[str, Any]:
    title = str(raw.get("title") or "").strip()
    if not title:
        for t in turns:
            if t.get("prompt"):
                title = t["prompt"].splitlines()[0].strip()[:80]
                break
    if not title:
        title = os.path.basename(target) or agent

    session_id = str(raw.get("session_id") or "").strip()
    if not session_id:
        if agent == "opencode":
            session_id = target
        else:
            m = UUID_RE.search(target)
            session_id = m.group(0) if m else Path(target).stem

    tool_calls = 0
    error_count = 0
    files_touched: List[str] = []
    for t in turns:
        for tl in t.get("tools") or []:
            tool_calls += 1
            if tl.get("status") == "error":
                error_count += 1
            if tl.get("category") == "edit":
                for fp in tl.get("file_paths") or ([tl["file_path"]] if tl.get("file_path") else []):
                    if fp and fp not in files_touched:
                        files_touched.append(fp)

    meta: Dict[str, Any] = {
        "agent": agent,
        "session_id": session_id,
        "title": title,
        "model": str(raw.get("model") or "").strip(),
        "cwd": str(raw.get("cwd") or "").strip(),
        "git_branch": str(raw.get("git_branch") or "").strip(),
        "cli_version": str(raw.get("cli_version") or "").strip(),
        "started_at": str(raw.get("started_at") or "").strip(),
        "ended_at": str(raw.get("ended_at") or "").strip(),
        "mtime": float(raw.get("mtime") or 0.0),
        "turn_count": len(turns),
        "tool_call_count": tool_calls,
        "error_count": error_count,
        "files_touched": files_touched,
        "resume_command": _resume_command_for(agent, session_id),
    }
    return meta


def _clean_md(text: Any) -> str:
    if not isinstance(text, str):
        return ""
    cleaned = REMINDER_RE.sub("", text).strip()
    return cleaned


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    parts = []
    for item in content:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict):
            t = item.get("text")
            if isinstance(t, str):
                parts.append(t)
            elif item.get("type") in ("image", "input_image"):
                parts.append("[image]")
    return "\n".join(parts)


def _format_tool_input(raw: Any) -> str:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            return raw
    if isinstance(raw, dict):
        for k in ("CommandLine", "command", "cmd"):
            v = raw.get(k)
            if isinstance(v, str) and v.strip():
                return v
        try:
            return json.dumps(raw, ensure_ascii=False, indent=2)
        except Exception:
            return str(raw)
    return str(raw or "")


def _read_jsonl(path: str) -> List[Dict[str, Any]]:
    records = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        records.append(obj)
                except Exception:
                    continue
    except OSError:
        return []
    return records


def _parse_agy_with_meta(path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    records = _read_jsonl(path)
    turns: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    pending_tools: List[Dict[str, Any]] = []
    raw_meta: Dict[str, Any] = {}

    def ensure_turn(stamp: str) -> Dict[str, Any]:
        nonlocal cur
        if cur is None:
            cur = {"prompt": "", "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
            turns.append(cur)
        return cur

    for d in records:
        kind = d.get("type")
        iso = _iso_ts(d.get("created_at"))
        if iso:
            if not raw_meta.get("started_at"):
                raw_meta["started_at"] = iso
            raw_meta["ended_at"] = iso
        stamp = _clock(d.get("created_at"))

        if kind == "USER_INPUT":
            raw = d.get("content") or ""
            m = USER_REQ_RE.search(raw)
            prompt = (m.group(1) if m else raw).strip()
            if not prompt:
                continue
            pending_tools.clear()
            cur = {"prompt": prompt, "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
            turns.append(cur)
        elif kind == "PLANNER_RESPONSE":
            t = ensure_turn(stamp)
            if stamp and not t["timestamp"]:
                t["timestamp"] = stamp
            if isinstance(d.get("model"), str) and d["model"].strip():
                raw_meta["model"] = d["model"].strip()
            th = (d.get("thinking") or "").strip()
            if th:
                t["thinking"].append(th)
            txt = _clean_md(d.get("content"))
            if txt:
                t["replies"].append(txt)
            calls = d.get("tool_calls")
            if isinstance(calls, list):
                for c in calls:
                    if isinstance(c, dict):
                        name = str(c.get("name") or "tool")
                        args = c.get("args")
                        # agy transcript.jsonl sometimes double-encodes string args
                        if isinstance(args, dict):
                            decoded = {}
                            for k, v in args.items():
                                if isinstance(v, str):
                                    try:
                                        decoded[k] = json.loads(v)
                                    except Exception:
                                        decoded[k] = v
                                else:
                                    decoded[k] = v
                            args = decoded
                        tool_item = _make_tool_call(name, args, pending=True)
                        t["tools"].append(tool_item)
                        pending_tools.append(tool_item)
        elif kind == "GENERIC":
            t = ensure_turn(stamp)
            body = d.get("content") or ""
            err = d.get("error")
            if err:
                body = str(err) + ("\n\n" + body if body else "")
            exit_code = d.get("exit_code")
            is_err = (
                d.get("status") == "ERROR"
                or bool(err)
                or (isinstance(exit_code, int) and exit_code != 0)
            )
            if pending_tools:
                target_tool = pending_tools.pop(0)
                _attach_tool_result(target_tool, body, is_error=is_err)
            elif body.strip():
                label = "result (error)" if is_err else "result"
                t["tools"].append(_make_orphan_result(label, body, is_error=is_err))
    return [t for t in turns if t["prompt"] or t["replies"]], raw_meta


def _parse_agy(path: str) -> List[Dict[str, Any]]:
    turns, _ = _parse_agy_with_meta(path)
    return turns


def _parse_claude_with_meta(path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    records = _read_jsonl(path)
    turns: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    tool_by_id: Dict[str, Dict[str, Any]] = {}
    raw_meta: Dict[str, Any] = {}

    def ensure_turn(stamp: str) -> Dict[str, Any]:
        nonlocal cur
        if cur is None:
            cur = {"prompt": "", "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
            turns.append(cur)
        return cur

    for d in records:
        if isinstance(d.get("sessionId"), str) and not raw_meta.get("session_id"):
            raw_meta["session_id"] = d["sessionId"].strip()
        if isinstance(d.get("cwd"), str) and d["cwd"].strip() and not raw_meta.get("cwd"):
            raw_meta["cwd"] = d["cwd"].strip()
        if isinstance(d.get("gitBranch"), str) and d["gitBranch"].strip():
            raw_meta["git_branch"] = d["gitBranch"].strip()
        if isinstance(d.get("version"), str) and d["version"].strip():
            raw_meta["cli_version"] = d["version"].strip()
        if d.get("type") == "summary" and isinstance(d.get("summary"), str) and d["summary"].strip():
            raw_meta["title"] = d["summary"].strip()[:80]
        elif isinstance(d.get("aiTitle"), str) and d["aiTitle"].strip():
            raw_meta["title"] = d["aiTitle"].strip()[:80]

        if d.get("isSidechain") or d.get("isMeta") or d.get("isCompactSummary"):
            continue
        m = d.get("message")
        if not isinstance(m, dict) or m.get("isMeta"):
            continue
        iso = _iso_ts(d.get("timestamp"))
        if iso:
            if not raw_meta.get("started_at"):
                raw_meta["started_at"] = iso
            raw_meta["ended_at"] = iso
        kind = d.get("type")
        stamp = _clock(d.get("timestamp"))
        content = m.get("content")
        if kind == "user":
            if isinstance(content, str):
                prompt = _clean_md(content)
                if prompt:
                    cur = {"prompt": prompt, "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
                    turns.append(cur)
            elif isinstance(content, list):
                tool_results = [c for c in content if isinstance(c, dict) and c.get("type") == "tool_result"]
                non_tr = [c for c in content if not (isinstance(c, dict) and c.get("type") == "tool_result")]
                if tool_results:
                    t = ensure_turn(stamp)
                    for c in tool_results:
                        tid = str(c.get("tool_use_id") or "")
                        is_err = bool(c.get("is_error"))
                        body = _clean_md(_text_of(c.get("content")))
                        if tid and tid in tool_by_id:
                            _attach_tool_result(tool_by_id[tid], body, is_error=is_err)
                        elif body:
                            t["tools"].append(_make_orphan_result("tool", body, is_error=is_err))
                if non_tr:
                    prompt = _clean_md(_text_of(non_tr))
                    if prompt:
                        cur = {"prompt": prompt, "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
                        turns.append(cur)
        elif kind == "assistant" and isinstance(content, list):
            t = ensure_turn(stamp)
            if stamp and not t["timestamp"]:
                t["timestamp"] = stamp
            if isinstance(m.get("model"), str) and m["model"].strip():
                raw_meta["model"] = m["model"].strip()
            for c in content:
                if not isinstance(c, dict):
                    continue
                ct = c.get("type")
                if ct == "text":
                    txt = _clean_md(c.get("text"))
                    if txt:
                        t["replies"].append(txt)
                elif ct == "thinking":
                    th = (c.get("thinking") or "").strip()
                    if th:
                        t["thinking"].append(th)
                elif ct in ("tool_use", "server_tool_use"):
                    tid = str(c.get("id") or "")
                    name = str(c.get("name") or "tool")
                    tool_item = _make_tool_call(name, c.get("input"), pending=True)
                    if tid:
                        tool_by_id[tid] = tool_item
                    t["tools"].append(tool_item)
    return [t for t in turns if t["prompt"] or t["replies"]], raw_meta


def _parse_claude(path: str) -> List[Dict[str, Any]]:
    turns, _ = _parse_claude_with_meta(path)
    return turns


def _parse_codex_with_meta(path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    records = _read_jsonl(path)
    turns: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    tool_by_id: Dict[str, Dict[str, Any]] = {}
    raw_meta: Dict[str, Any] = {}

    def ensure_turn(stamp: str) -> Dict[str, Any]:
        nonlocal cur
        if cur is None:
            cur = {"prompt": "", "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
            turns.append(cur)
        return cur

    for d in records:
        rtype = d.get("type")
        p = d.get("payload")
        iso = _iso_ts(d.get("timestamp"))
        if iso:
            if not raw_meta.get("started_at"):
                raw_meta["started_at"] = iso
            raw_meta["ended_at"] = iso
        if rtype == "session_meta" and isinstance(p, dict):
            if isinstance(p.get("id"), str) and p["id"].strip():
                raw_meta["session_id"] = p["id"].strip()
            if isinstance(p.get("cwd"), str) and p["cwd"].strip():
                raw_meta["cwd"] = p["cwd"].strip()
            if isinstance(p.get("cli_version"), str) and p["cli_version"].strip():
                raw_meta["cli_version"] = p["cli_version"].strip()
            git = p.get("git")
            if isinstance(git, dict) and isinstance(git.get("branch"), str) and git["branch"].strip():
                raw_meta["git_branch"] = git["branch"].strip()
            continue
        if rtype == "turn_context" and isinstance(p, dict):
            if isinstance(p.get("model"), str) and p["model"].strip():
                raw_meta["model"] = p["model"].strip()
            if isinstance(p.get("cwd"), str) and p["cwd"].strip() and not raw_meta.get("cwd"):
                raw_meta["cwd"] = p["cwd"].strip()
            continue
        if rtype != "response_item" or not isinstance(p, dict):
            continue
        pt = p.get("type")
        stamp = _clock(d.get("timestamp"))
        if pt == "message" and p.get("role") == "user":
            meta = p.get("internal_chat_message_metadata_passthrough") or {}
            kinds = meta.get("content_item_kinds") or []
            if kinds and "user.text" not in kinds:
                continue
            txt = _clean_md(_text_of(p.get("content")))
            if not txt or txt.startswith("# AGENTS.md") or txt.startswith("<environment_context>"):
                continue
            cur = {"prompt": txt, "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
            turns.append(cur)
        elif pt == "message" and p.get("role") == "assistant":
            t = ensure_turn(stamp)
            txt = _clean_md(_text_of(p.get("content")))
            if txt:
                t["replies"].append(txt)
        elif pt == "reasoning":
            t = ensure_turn(stamp)
            th = _clean_md(_text_of(p.get("summary")))
            if th:
                t["thinking"].append(th)
        elif pt in ("function_call", "custom_tool_call", "local_shell_call"):
            t = ensure_turn(stamp)
            name = str(p.get("name") or pt)
            cid = str(p.get("call_id") or "")
            raw_arg = p.get("arguments") or p.get("input") or p.get("action")
            tool_item = _make_tool_call(name, raw_arg, pending=True)
            if cid:
                tool_by_id[cid] = tool_item
            t["tools"].append(tool_item)
        elif pt in ("function_call_output", "custom_tool_call_output"):
            t = ensure_turn(stamp)
            cid = str(p.get("call_id") or "")
            out = p.get("output")
            is_err = False
            if isinstance(out, dict):
                if out.get("is_error") or out.get("error"):
                    is_err = True
                if "content" in out:
                    out = out["content"]
            body = _text_of(out) if not isinstance(out, str) else out
            if not is_err and isinstance(body, str) and re.search(r"(?:^|\n)Exit code:\s*[1-9]\d*\b", body):
                is_err = True
            if cid and cid in tool_by_id:
                _attach_tool_result(tool_by_id[cid], body, is_error=is_err)
            elif body.strip():
                t["tools"].append(_make_orphan_result("tool", body, is_error=is_err))
    return [t for t in turns if t["prompt"] or t["replies"]], raw_meta


def _parse_codex(path: str) -> List[Dict[str, Any]]:
    turns, _ = _parse_codex_with_meta(path)
    return turns


def _parse_pi_with_meta(path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    records = _read_jsonl(path)
    by_id: Dict[str, Dict[str, Any]] = {}
    last = None
    raw_meta: Dict[str, Any] = {}
    for d in records:
        if d.get("type") == "session":
            if isinstance(d.get("id"), str) and d["id"].strip():
                raw_meta["session_id"] = d["id"].strip()
            if isinstance(d.get("cwd"), str) and d["cwd"].strip():
                raw_meta["cwd"] = d["cwd"].strip()
            iso = _iso_ts(d.get("timestamp"))
            if iso and not raw_meta.get("started_at"):
                raw_meta["started_at"] = iso
            continue
        if d.get("type") == "model_change" and isinstance(d.get("modelId"), str) and d["modelId"].strip():
            raw_meta["model"] = d["modelId"].strip()
        if d.get("id"):
            by_id[str(d["id"])] = d
            last = d
    branch: List[Dict[str, Any]] = []
    seen = set()
    while last and last.get("id") not in seen:
        seen.add(last.get("id"))
        branch.append(last)
        pid = last.get("parentId")
        last = by_id.get(str(pid)) if pid else None
    branch.reverse()

    turns: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    tool_by_id: Dict[str, Dict[str, Any]] = {}

    def ensure_turn(stamp: str) -> Dict[str, Any]:
        nonlocal cur
        if cur is None:
            cur = {"prompt": "", "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
            turns.append(cur)
        return cur

    for d in branch:
        iso = _iso_ts(d.get("timestamp"))
        if iso:
            if not raw_meta.get("started_at"):
                raw_meta["started_at"] = iso
            raw_meta["ended_at"] = iso
        if d.get("type") == "model_change" and isinstance(d.get("modelId"), str) and d["modelId"].strip():
            raw_meta["model"] = d["modelId"].strip()
            continue
        if d.get("type") != "message":
            continue
        m = d.get("message")
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        stamp = _clock(d.get("timestamp"))
        if role == "user":
            txt = _clean_md(_text_of(m.get("content")))
            if txt:
                cur = {"prompt": txt, "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
                turns.append(cur)
        elif role == "assistant":
            t = ensure_turn(stamp)
            if isinstance(m.get("model"), str) and m["model"].strip():
                raw_meta["model"] = m["model"].strip()
            content = m.get("content")
            if isinstance(content, list):
                for c in content:
                    if not isinstance(c, dict):
                        continue
                    ct = c.get("type")
                    if ct == "text":
                        txt = _clean_md(c.get("text"))
                        if txt:
                            t["replies"].append(txt)
                    elif ct == "thinking":
                        th = (c.get("thinking") or "").strip()
                        if th:
                            t["thinking"].append(th)
                    elif ct == "toolCall":
                        cid = str(c.get("id") or "")
                        tool_item = _make_tool_call(str(c.get("name") or "tool"), c.get("arguments"), pending=True)
                        if cid:
                            tool_by_id[cid] = tool_item
                        t["tools"].append(tool_item)
        elif role == "toolResult":
            t = ensure_turn(stamp)
            cid = str(m.get("toolCallId") or "")
            is_err = bool(m.get("isError"))
            body = _text_of(m.get("content"))
            if cid and cid in tool_by_id:
                _attach_tool_result(tool_by_id[cid], body, is_error=is_err)
            elif body.strip():
                t["tools"].append(_make_orphan_result(str(m.get("toolName") or "tool"), body, is_error=is_err))
    return [t for t in turns if t["prompt"] or t["replies"]], raw_meta


def _parse_pi(path: str) -> List[Dict[str, Any]]:
    turns, _ = _parse_pi_with_meta(path)
    return turns


def _opencode_db_path() -> Path:
    xdg = Path(os.environ.get("XDG_DATA_HOME") or str(HOME / ".local" / "share")).expanduser()
    return xdg / "opencode" / "opencode.db"


def _parse_opencode_with_meta(ses_id: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    db_path = _opencode_db_path()
    if not db_path.is_file():
        return [], {"session_id": ses_id, "title": ses_id, "mtime": 0.0}
    uri = f"file:{urllib.parse.quote(str(db_path))}?mode=ro"
    turns: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    raw_meta: Dict[str, Any] = {"session_id": ses_id, "title": ses_id, "mtime": 0.0}

    def ensure_turn(stamp: str) -> Dict[str, Any]:
        nonlocal cur
        if cur is None:
            cur = {"prompt": "", "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
            turns.append(cur)
        return cur

    def _consume_opencode_tool(t: Dict[str, Any], p: Dict[str, Any]) -> None:
        name = str(p.get("tool") or "tool")
        st = p.get("state") if isinstance(p.get("state"), dict) else {}
        out = str(st.get("output") or "")
        err = str(st.get("error") or "")
        if err:
            out = err + ("\n\n" + out if out else "")
        is_err = st.get("status") == "error" or bool(err)
        pending = st.get("status") in ("pending", "running")
        t["tools"].append(_make_tool_call(name, st.get("input"), output=out, is_error=is_err, pending=pending))

    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        # Try v2 schema first
        if "session_v2" in tables and "session_message" in tables:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(session_v2)").fetchall()}
            sel_cols = ["title", "time_updated"]
            for opt in ("directory", "model", "version", "time_created"):
                if opt in cols:
                    sel_cols.append(opt)
            row = conn.execute(
                f"SELECT {', '.join(sel_cols)} FROM session_v2 WHERE id = ?",
                (ses_id,),
            ).fetchone()
            if row:
                rec = dict(zip(sel_cols, row))
                raw_meta["title"] = rec.get("title") or ses_id
                raw_meta["mtime"] = float(rec.get("time_updated") or 0)
                if rec.get("directory"):
                    raw_meta["cwd"] = str(rec["directory"])
                if rec.get("model"):
                    raw_meta["model"] = str(rec["model"])
                if rec.get("version"):
                    raw_meta["cli_version"] = str(rec["version"])
                if rec.get("time_created"):
                    raw_meta["started_at"] = _iso_ts(rec["time_created"])
                if rec.get("time_updated"):
                    raw_meta["ended_at"] = _iso_ts(rec["time_updated"])
                msgs = conn.execute(
                    "SELECT role, data, time_created FROM session_message WHERE session_id = ? ORDER BY seq ASC, time_created ASC",
                    (ses_id,),
                ).fetchall()
                for role, raw_data, ts in msgs:
                    iso = _iso_ts(ts)
                    if iso:
                        if not raw_meta.get("started_at"):
                            raw_meta["started_at"] = iso
                        raw_meta["ended_at"] = iso
                    stamp = _clock(ts)
                    try:
                        data = json.loads(raw_data) if isinstance(raw_data, str) else {}
                    except Exception:
                        data = {}
                    parts = data.get("parts") if isinstance(data, dict) else []
                    if not isinstance(parts, list):
                        parts = []
                    if role == "user":
                        texts = [p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text"]
                        prompt = _clean_md("\n".join(texts))
                        if prompt:
                            cur = {"prompt": prompt, "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
                            turns.append(cur)
                    elif role == "assistant":
                        t = ensure_turn(stamp)
                        for p in parts:
                            if not isinstance(p, dict):
                                continue
                            pt = p.get("type")
                            if pt == "text":
                                txt = _clean_md(p.get("text"))
                                if txt:
                                    t["replies"].append(txt)
                            elif pt == "reasoning":
                                th = _clean_md(p.get("text"))
                                if th:
                                    t["thinking"].append(th)
                            elif pt == "tool":
                                _consume_opencode_tool(t, p)
                return [t for t in turns if t["prompt"] or t["replies"]], raw_meta

        # Fallback v1 schema (batch-load parts to avoid N+1 queries per message)
        if {"session", "message", "part"}.issubset(tables):
            cols = {r[1] for r in conn.execute("PRAGMA table_info(session)").fetchall()}
            sel_cols = ["title", "time_updated"]
            if "directory" in cols:
                sel_cols.append("directory")
            row = conn.execute(
                f"SELECT {', '.join(sel_cols)} FROM session WHERE id = ?",
                (ses_id,),
            ).fetchone()
            if row:
                rec = dict(zip(sel_cols, row))
                raw_meta["title"] = rec.get("title") or ses_id
                raw_meta["mtime"] = float(rec.get("time_updated") or 0)
                if rec.get("directory"):
                    raw_meta["cwd"] = str(rec["directory"])
                if rec.get("time_updated"):
                    raw_meta["ended_at"] = _iso_ts(rec["time_updated"])
            msgs = conn.execute(
                "SELECT id, data, time_created FROM message WHERE session_id = ? ORDER BY time_created ASC",
                (ses_id,),
            ).fetchall()
            parts_by_msg: Dict[str, List[Dict[str, Any]]] = {}
            part_rows = conn.execute(
                "SELECT p.message_id, p.data FROM part p "
                "JOIN message m ON m.id = p.message_id "
                "WHERE m.session_id = ? ORDER BY p.time_created ASC",
                (ses_id,),
            ).fetchall()
            for p_mid, praw in part_rows:
                try:
                    pobj = json.loads(praw) if isinstance(praw, str) else {}
                    if isinstance(pobj, dict):
                        parts_by_msg.setdefault(p_mid, []).append(pobj)
                except Exception:
                    pass
            for mid, mraw, ts in msgs:
                iso = _iso_ts(ts)
                if iso:
                    if not raw_meta.get("started_at"):
                        raw_meta["started_at"] = iso
                    raw_meta["ended_at"] = iso
                stamp = _clock(ts)
                try:
                    mdata = json.loads(mraw) if isinstance(mraw, str) else {}
                except Exception:
                    mdata = {}
                if isinstance(mdata.get("modelID"), str) and mdata["modelID"].strip():
                    raw_meta["model"] = mdata["modelID"].strip()
                role = mdata.get("role")
                parts = parts_by_msg.get(mid, [])
                if role == "user":
                    texts = [p.get("text", "") for p in parts if p.get("type") == "text"]
                    prompt = _clean_md("\n".join(texts))
                    if prompt:
                        cur = {"prompt": prompt, "timestamp": stamp, "replies": [], "thinking": [], "tools": []}
                        turns.append(cur)
                elif role == "assistant":
                    t = ensure_turn(stamp)
                    for p in parts:
                        pt = p.get("type")
                        if pt == "text":
                            txt = _clean_md(p.get("text"))
                            if txt:
                                t["replies"].append(txt)
                        elif pt == "reasoning":
                            th = _clean_md(p.get("text"))
                            if th:
                                t["thinking"].append(th)
                        elif pt == "tool":
                            _consume_opencode_tool(t, p)
    finally:
        conn.close()
    return [t for t in turns if t["prompt"] or t["replies"]], raw_meta


def _parse_opencode(ses_id: str) -> Tuple[List[Dict[str, Any]], str, float]:
    turns, raw_meta = _parse_opencode_with_meta(ses_id)
    return turns, str(raw_meta.get("title") or ses_id), float(raw_meta.get("mtime") or 0.0)


def _is_allowed_target(agent: str, target: str) -> bool:
    if agent == "opencode":
        return bool(OPENCODE_ID_RE.match(target))
    if not target:
        return False
    try:
        rp = os.path.realpath(os.path.expanduser(target))
    except OSError:
        return False
    allowed_roots = [
        HOME / ".gemini" / "antigravity-cli" / "brain",
        Path(os.environ.get("CLAUDE_CONFIG_DIR") or str(HOME / ".claude")).expanduser() / "projects",
        Path(os.environ.get("CODEX_HOME") or str(HOME / ".codex")).expanduser() / "sessions",
        Path(os.environ.get("PI_CODING_AGENT_DIR") or str(HOME / ".pi" / "agent")).expanduser() / "sessions",
    ]
    for root in allowed_roots:
        try:
            rr = os.path.realpath(str(root))
            if rp == rr or rp.startswith(rr + os.sep):
                return rp.endswith(".jsonl")
        except OSError:
            continue
    return False


def _file_version_sig(path: Path) -> Optional[Tuple[int, int]]:
    try:
        st = os.stat(str(path))
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _opencode_version_sig(db_path: Path) -> Tuple[Optional[Tuple[int, int]], Optional[Tuple[int, int]]]:
    wal_path = db_path.with_name(db_path.name + "-wal")
    return (_file_version_sig(db_path), _file_version_sig(wal_path))


def _load_session_full(agent: str, target: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    if not _is_allowed_target(agent, target):
        return [], _finalize_meta(agent, target, [], {"title": "invalid target", "mtime": 0.0})

    cache_key = (agent, target)
    if agent == "opencode":
        db_path = _opencode_db_path()
        sig: Any = _opencode_version_sig(db_path)
        with _SESSION_CACHE_LOCK:
            cached = _SESSION_CACHE.get(cache_key)
            if cached is not None and cached[0] == sig:
                return cached[1], cached[2]
        turns, raw_meta = _parse_opencode_with_meta(target)
        meta = _finalize_meta(agent, target, turns, raw_meta)
        with _SESSION_CACHE_LOCK:
            if len(_SESSION_CACHE) >= _SESSION_CACHE_MAX:
                _SESSION_CACHE.pop(next(iter(_SESSION_CACHE)))
            _SESSION_CACHE[cache_key] = (sig, turns, meta)
        return turns, meta

    if not os.path.isfile(target):
        return [], _finalize_meta(agent, target, [], {"title": os.path.basename(target), "mtime": 0.0})
    sig = _file_version_sig(Path(target))
    with _SESSION_CACHE_LOCK:
        cached = _SESSION_CACHE.get(cache_key)
        if cached is not None and cached[0] == sig:
            return cached[1], cached[2]
    mtime = os.path.getmtime(target)
    raw_meta: Dict[str, Any] = {}
    if agent == "agy":
        turns, raw_meta = _parse_agy_with_meta(target)
    elif agent == "claude":
        turns, raw_meta = _parse_claude_with_meta(target)
    elif agent == "codex":
        turns, raw_meta = _parse_codex_with_meta(target)
    elif agent == "pi":
        turns, raw_meta = _parse_pi_with_meta(target)
    else:
        turns = []
    raw_meta["mtime"] = mtime
    meta = _finalize_meta(agent, target, turns, raw_meta)
    with _SESSION_CACHE_LOCK:
        if len(_SESSION_CACHE) >= _SESSION_CACHE_MAX:
            _SESSION_CACHE.pop(next(iter(_SESSION_CACHE)))
        _SESSION_CACHE[cache_key] = (sig, turns, meta)
    return turns, meta


def _load_session(agent: str, target: str) -> Tuple[List[Dict[str, Any]], str, float]:
    turns, meta = _load_session_full(agent, target)
    return turns, str(meta.get("title") or ""), float(meta.get("mtime") or 0.0)


def _discover_recent_sessions(limit: int = 40) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    cutoff = time.time() - 7 * 86400

    # agy
    agy_brain = HOME / ".gemini" / "antigravity-cli" / "brain"
    if agy_brain.is_dir():
        for entry in agy_brain.iterdir():
            if not UUID_RE.fullmatch(entry.name):
                continue
            tf = entry / ".system_generated" / "logs" / "transcript_full.jsonl"
            if not tf.is_file():
                tf = entry / ".system_generated" / "logs" / "transcript.jsonl"
            if tf.is_file():
                mt = tf.stat().st_mtime
                if mt >= cutoff:
                    items.append({"agent": "agy", "target": str(tf), "sid": entry.name, "mtime": mt})

    # claude
    claude_root = Path(os.environ.get("CLAUDE_CONFIG_DIR") or str(HOME / ".claude")).expanduser()
    for p in glob.glob(str(claude_root / "projects" / "*" / "*.jsonl")):
        try:
            mt = os.path.getmtime(p)
            if mt >= cutoff:
                items.append({"agent": "claude", "target": p, "sid": Path(p).stem, "mtime": mt})
        except OSError:
            pass

    # codex
    codex_root = Path(os.environ.get("CODEX_HOME") or str(HOME / ".codex")).expanduser()
    for p in glob.glob(str(codex_root / "sessions" / "*" / "*" / "*" / "rollout-*.jsonl")):
        try:
            mt = os.path.getmtime(p)
            if mt >= cutoff:
                m = UUID_RE.search(os.path.basename(p))
                items.append({"agent": "codex", "target": p, "sid": m.group(0) if m else Path(p).stem, "mtime": mt})
        except OSError:
            pass

    # opencode
    db_path = _opencode_db_path()
    if db_path.is_file():
        uri = f"file:{urllib.parse.quote(str(db_path))}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=1.5)
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                seen_oc = set()
                for tbl in ("session_v2", "session"):
                    if tbl not in tables:
                        continue
                    for row_id, row_title, row_dir, row_upd in conn.execute(
                        f"SELECT id, title, directory, time_updated FROM {tbl} ORDER BY time_updated DESC LIMIT 20"
                    ).fetchall():
                        if not isinstance(row_id, str) or row_id in seen_oc or not OPENCODE_ID_RE.match(row_id):
                            continue
                        seen_oc.add(row_id)
                        ts = float(row_upd or 0)
                        if ts > 1e12:
                            ts /= 1000.0
                        if ts >= cutoff:
                            items.append({
                                "agent": "opencode",
                                "target": row_id,
                                "sid": row_id,
                                "title": (row_title or row_id)[:80],
                                "cwd": row_dir or "",
                                "mtime": ts,
                            })
            finally:
                conn.close()
        except Exception:
            pass

    # pi
    pi_root = Path(os.environ.get("PI_CODING_AGENT_DIR") or str(HOME / ".pi" / "agent")).expanduser()
    for p in glob.glob(str(pi_root / "sessions" / "*" / "*.jsonl")):
        try:
            mt = os.path.getmtime(p)
            if mt >= cutoff:
                items.append({"agent": "pi", "target": p, "sid": Path(p).stem, "mtime": mt})
        except OSError:
            pass

    items.sort(key=lambda x: x["mtime"], reverse=True)
    items = items[:limit]
    for it in items:
        if "title" not in it or not it["title"]:
            it["title"] = _quick_title(it["agent"], it["target"], it["sid"])
        it["time_label"] = _clock(it["mtime"])
    return items


def _quick_title(agent: str, path: str, fallback: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                if i > 120:
                    break
                s = line.strip()
                if not s:
                    continue
                try:
                    d = json.loads(s)
                except Exception:
                    continue
                if agent == "agy" and d.get("type") == "USER_INPUT":
                    raw = d.get("content") or ""
                    m = USER_REQ_RE.search(raw)
                    t = (m.group(1) if m else raw).strip()
                    if t:
                        return t.splitlines()[0][:80]
                elif agent == "claude" and d.get("type") == "user" and not d.get("isMeta") and not d.get("isSidechain") and not d.get("isCompactSummary"):
                    msg = d.get("message") or {}
                    t = _clean_md(_text_of(msg.get("content")))
                    if t:
                        return t.splitlines()[0][:80]
                elif agent == "codex" and d.get("type") == "response_item":
                    p = d.get("payload") or {}
                    if p.get("type") == "message" and p.get("role") == "user":
                        t = _clean_md(_text_of(p.get("content")))
                        if t and not t.startswith("# AGENTS.md") and not t.startswith("<environment_context>"):
                            return t.splitlines()[0][:80]
                elif agent == "pi" and d.get("type") == "message":
                    msg = d.get("message") or {}
                    if msg.get("role") == "user":
                        t = _clean_md(_text_of(msg.get("content")))
                        if t:
                            return t.splitlines()[0][:80]
    except OSError:
        pass
    return fallback[:40]


_SAFE_TAGS = frozenset({
    "p", "br", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "code",
    "em", "strong", "del", "s", "sub", "sup", "mark", "small", "kbd", "samp", "var",
    "abbr", "q", "cite", "dfn", "time", "b", "i", "u",
    "ul", "ol", "li", "dl", "dt", "dd",
    "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption",
    "a", "img", "span", "div", "section", "details", "summary", "figure", "figcaption",
    "label", "input",
    # MathML emitted by Pandoc for gfm+tex_math_dollars
    "math", "semantics", "mrow", "mi", "mn", "mo", "ms", "mtext", "mspace",
    "msup", "msub", "msubsup", "mfrac", "msqrt", "mroot", "mover", "munder",
    "munderover", "mtable", "mtr", "mtd", "mstyle", "mpadded", "mphantom",
    "mfenced", "menclose", "annotation",
})
_VOID_TAGS = frozenset({"br", "hr", "img", "input"})
_COMMON_ATTRS = frozenset({"class", "title", "lang", "dir", "aria-hidden", "aria-label"})
_ALLOWED_CLASSES = frozenset({
    "sourceCode", "numberSource", "numberLines", "task-list", "math", "inline", "display",
    "footnote-ref", "footnote-back", "footnotes", "odd", "even", "header",
    # Pandoc skylighting token classes
    "al", "an", "at", "bn", "bu", "cf", "ch", "cn", "co", "cv", "do", "dt", "dv",
    "er", "ex", "fl", "fu", "im", "in", "kw", "op", "ot", "pp", "re", "sc", "ss",
    "st", "va", "vs", "wa",
})
_SAFE_LANG_CLASS_RE = re.compile(r"^(?:language-[A-Za-z0-9_+-]+|[a-z][a-z0-9_+-]{0,23})$")
_TAG_ATTRS: Dict[str, frozenset] = {
    "a": frozenset({"href"}),
    "img": frozenset({"src", "alt", "width", "height"}),
    "ol": frozenset({"start", "type", "reversed"}),
    "th": frozenset({"colspan", "rowspan", "scope", "style"}),
    "td": frozenset({"colspan", "rowspan", "style"}),
    "details": frozenset({"open"}),
    "input": frozenset({"type", "checked", "disabled"}),
    "math": frozenset({"xmlns", "display"}),
    "annotation": frozenset({"encoding"}),
    "mo": frozenset({"stretchy", "fence", "separator", "lspace", "rspace"}),
    "mi": frozenset({"mathvariant"}),
    "mtd": frozenset({"columnalign", "rowalign"}),
}
_SAFE_ALIGN_STYLE_RE = re.compile(r"^text-align\s*:\s*(left|right|center|justify)\s*;?$", re.I)
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9 _.:-]+$")
_SAFE_DIM_RE = re.compile(r"^\d{1,5}$")
_CTRL_WS_RE = re.compile(r"[\x00-\x20\x7f]+")


def _filter_classes(tag: str, raw: str) -> str:
    kept: List[str] = []
    tokens = raw.split()
    is_code = tag in ("pre", "code")
    for tok in tokens:
        if tok in _ALLOWED_CLASSES:
            kept.append(tok)
        elif is_code and _SAFE_LANG_CLASS_RE.match(tok):
            kept.append(tok)
    return " ".join(kept)


def _sanitize_url(url: str, *, allow_mailto: bool = False) -> Optional[str]:
    compact = _CTRL_WS_RE.sub("", url or "")
    if not compact:
        return None
    if compact.startswith("//"):
        return None
    # Reject unknown schemes (any ':' before '/', '?', '#')
    low = compact.lower()
    m = re.match(r"^([a-z][a-z0-9+.-]*):", low)
    if m:
        scheme = m.group(1)
        allowed = ("http", "https", "mailto") if allow_mailto else ("http", "https")
        if scheme not in allowed:
            return None
        return url.strip()
    return url.strip()


class _HtmlSanitizer(HTMLParser):
    """Allowlist HTML/MathML sanitizer that escapes unknown tags, balances open tags, and blocks auto-loading remote images."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: List[str] = []
        self.open_tags: List[str] = []

    def _emit_attrs(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> Tuple[Optional[str], bool]:
        allowed = _COMMON_ATTRS | _TAG_ATTRS.get(tag, frozenset())
        parts: List[str] = []
        is_ext_link = False
        if tag == "input":
            kind = next(((v or "").strip().lower() for k, v in attrs if k.lower() == "type"), "")
            if kind != "checkbox":
                return None, False
            parts.append('type="checkbox"')
            if any(k.lower() == "checked" for k, _ in attrs):
                parts.append('checked=""')
            parts.append('disabled=""')
            return " ".join(parts), True

        for raw_k, raw_v in attrs:
            k = (raw_k or "").lower()
            if k not in allowed:
                continue
            v = raw_v or ""
            if k == "href":
                safe = _sanitize_url(v, allow_mailto=True)
                if safe is None:
                    continue
                if re.match(r"^https?://", safe, re.I):
                    is_ext_link = True
                parts.append(f'href="{html.escape(safe, quote=True)}"')
            elif k == "class":
                filtered = _filter_classes(tag, v)
                if filtered:
                    parts.append(f'class="{html.escape(filtered, quote=True)}"')
            elif k == "style":
                m = _SAFE_ALIGN_STYLE_RE.match(v.strip())
                if m:
                    parts.append(f'style="text-align: {m.group(1).lower()};"')
            elif k in ("width", "height", "colspan", "rowspan", "start"):
                if _SAFE_DIM_RE.match(v.strip()):
                    parts.append(f'{k}="{v.strip()}"')
            elif k in ("lang", "dir", "scope", "display", "encoding", "mathvariant",
                       "columnalign", "rowalign", "stretchy", "fence", "separator", "lspace", "rspace",
                       "aria-hidden", "aria-label"):
                if _SAFE_TOKEN_RE.match(v.strip()):
                    parts.append(f'{k}="{html.escape(v.strip(), quote=True)}"')
            elif k == "xmlns":
                if v.strip() == "http://www.w3.org/1998/Math/MathML":
                    parts.append('xmlns="http://www.w3.org/1998/Math/MathML"')
            elif k in ("open", "reversed"):
                parts.append(f'{k}=""')
            else:
                parts.append(f'{k}="{html.escape(v, quote=True)}"')

        if tag == "a" and is_ext_link:
            parts.append('rel="noopener noreferrer"')
        return " ".join(parts), True

    def _emit_img_as_link(self, attrs: List[Tuple[str, Optional[str]]]) -> None:
        raw_src = next((v or "" for k, v in attrs if (k or "").lower() == "src"), "")
        raw_alt = next((v or "" for k, v in attrs if (k or "").lower() == "alt"), "").strip()
        safe_src = _sanitize_url(raw_src, allow_mailto=False)
        label = raw_alt or safe_src or "image"
        if safe_src and re.match(r"^https?://", safe_src, re.I):
            self.out.append(
                f'<a href="{html.escape(safe_src, quote=True)}" rel="noopener noreferrer">'
                f'[Image: {html.escape(label, quote=False)}]</a>'
            )
        else:
            self.out.append(html.escape(f"[Image: {label}]", quote=False))

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        low = tag.lower()
        if low == "img":
            self._emit_img_as_link(attrs)
            return
        if low not in _SAFE_TAGS:
            raw = self.get_starttag_text() or f"<{tag}>"
            self.out.append(html.escape(raw, quote=True))
            return
        attr_str, ok = self._emit_attrs(low, attrs)
        if not ok or attr_str is None:
            raw = self.get_starttag_text() or f"<{tag}>"
            self.out.append(html.escape(raw, quote=True))
            return
        if low in _VOID_TAGS:
            self.out.append(f"<{low}" + (f" {attr_str}" if attr_str else "") + " />")
        else:
            self.open_tags.append(low)
            self.out.append(f"<{low}" + (f" {attr_str}" if attr_str else "") + ">")

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        low = tag.lower()
        if low == "img":
            self._emit_img_as_link(attrs)
            return
        if low in _VOID_TAGS:
            self.handle_starttag(tag, attrs)
        else:
            self.handle_starttag(tag, attrs)
            if self.open_tags and self.open_tags[-1] == low:
                self.open_tags.pop()
                self.out.append(f"</{low}>")

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low not in _SAFE_TAGS or low in _VOID_TAGS:
            self.out.append(html.escape(f"</{tag}>", quote=True))
            return
        if low not in self.open_tags:
            self.out.append(html.escape(f"</{tag}>", quote=True))
            return
        while self.open_tags:
            top = self.open_tags.pop()
            self.out.append(f"</{top}>")
            if top == low:
                break

    def handle_data(self, data: str) -> None:
        self.out.append(html.escape(data, quote=False))

    def handle_comment(self, data: str) -> None:
        return

    def handle_decl(self, decl: str) -> None:
        return

    def handle_pi(self, data: str) -> None:
        return


def _sanitize_html(raw_html: str) -> str:
    parser = _HtmlSanitizer()
    parser.feed(raw_html)
    parser.close()
    while parser.open_tags:
        parser.out.append(f"</{parser.open_tags.pop()}>")
    return "".join(parser.out)


def _render_markdown(md_text: str) -> str:
    if not md_text.strip():
        return ""
    key = hashlib.sha256(md_text.encode("utf-8")).hexdigest()
    with _CACHE_LOCK:
        hit = _RENDER_CACHE.get(key)
        if hit is not None:
            return hit[1]
    if not _ESCAPE_LUA_FILTER.is_file():
        raise RuntimeError(f"missing Pandoc Lua filter: {_ESCAPE_LUA_FILTER}")
    try:
        res = subprocess.run(
            [
                PANDOC_BIN,
                "--sandbox",
                "--lua-filter",
                str(_ESCAPE_LUA_FILTER),
                "-f",
                "gfm+tex_math_dollars-raw_html",
                "-t",
                "html5",
                "--wrap=none",
            ],
            input=md_text.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        out = res.stdout.decode("utf-8", errors="replace") if res.returncode == 0 else "<pre>" + html.escape(md_text) + "</pre>"
    except Exception:
        out = "<pre>" + html.escape(md_text) + "</pre>"

    # Strip Pandoc's proportional <colgroup> width styles that crush mobile tables.
    out = re.sub(r"<colgroup>.*?</colgroup>", "", out, flags=re.S)
    # Remove inline width attributes on table cells if any.
    out = re.sub(r'(<t[hd]\b[^>]*?)\s+style="[^"]*width:[^"]*"', r"\1", out)
    # Strip hard width percentages from table tags.
    out = re.sub(r'(<table\b[^>]*?)\s+style="[^"]*"', r"\1", out)
    # Defense-in-depth HTML/MathML sanitizer (balances tags, blocks remote images, checks URLs/classes).
    out = _sanitize_html(out)

    with _CACHE_LOCK:
        if len(_RENDER_CACHE) >= _RENDER_CACHE_MAX:
            oldest = sorted(_RENDER_CACHE.items(), key=lambda kv: kv[1][0])[:64]
            for k, _ in oldest:
                _RENDER_CACHE.pop(k, None)
        _RENDER_CACHE[key] = (time.time(), out)
    return out


_ICON_PATHS = {
    "list": "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
    "left": "M14.5 5.5 8 12l6.5 6.5",
    "right": "M9.5 5.5 16 12l-6.5 6.5",
    "up": "M5.5 14.5 12 8l6.5 6.5",
    "down": "M5.5 9.5 12 16l6.5-6.5",
    "close": "M6 6l12 12M18 6 6 18",
    "process": "M13 3 5 13.5h6L10.500 21l8.500-10.500h-6z",
    "share": "M12 15V3.5M8 7l4-4 4 4M8 10.500H6.500A1.500 1.500 0 0 0 5 12v7a1.500 1.500 0 0 0 1.500 1.500h11A1.500 1.500 0 0 0 19 19v-7a1.500 1.500 0 0 0-1.500-1.500H16",
    "search": "M10.500 4a6.500 6.500 0 1 0 0 13 6.500 6.500 0 0 0 0-13zM15.500 15.500 20 20",
    "info": "M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17zM12 11v5.5M12 7.5h.01",
    "clipboard": "M9 4.5h6v3H9zM9 6H7a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-2",
    "refresh": "M19.500 12a7.500 7.500 0 1 1-2.200-5.300M19.500 3.500V8H15",
}


def _icon(name: str) -> str:
    return f'<svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true"><path d="{_ICON_PATHS[name]}"/></svg>'


_SUPPORTED_LANGS = ("en", "zh-CN")
_LANG_COOKIE = "rex_md_preview_lang"

_I18N: Dict[str, Dict[str, str]] = {
    "en": {
        "html_lang": "en",
        "locale": "en-US",
        "no_match": "No matching results",
        "copy_md_table": "Copy Markdown table",
        "copied_md_table": "Copied Markdown table",
        "copy_tsv_table": "Copy TSV table",
        "copied_tsv_table": "Copied TSV (ready to paste into spreadsheets)",
        "copy_column": "Click to copy column",
        "copied_column": 'Copied "{name}" column ({count} rows)',
        "copy": "Copy",
        "copied_code": "Copied code",
        "copied_resume": "Copied resume command",
        "tmpl_desc_standard": "YAML frontmatter + TOC + collapsible thinking, paired tool calls & unified diffs (recommended)",
        "tmpl_desc_clean": "Minimal frontmatter + pure Q&A text for compact sharing or handing to another LLM",
        "tmpl_desc_obsidian": "Obsidian frontmatter + tags + native collapsible callouts ([!abstract]- / [!example]-)",
        "tmpl_desc_handoff": "Zero-LLM resume brief: snapshot, files touched, key commands, request timeline & latest turn",
        "preview_truncated": "… (preview truncated; copy and download include the full output)",
        "preview_stats": "{lines} lines · {chars} chars · ~{tokens} tokens",
        "redacted_count": "Redacted {count} potential secrets",
        "secrets_detected": "Detected {count} potential secrets",
        "preview_failed": "Failed to load preview",
        "copied_template": 'Copied "{name}" Markdown',
        "sessions_load_failed": "Failed to load sessions",
        "stop_server": "Stop server",
        "confirm_stop": "Tap again to stop",
        "stopped": "Stopped",
        "stop_failed": "Failed to stop server",
        "svc_status": "Status",
        "svc_port": "Port",
        "svc_pid": "PID",
        "svc_started": "Started",
        "svc_idle": "Idle exit",
        "svc_version": "Version",
        "svc_pandoc": "Pandoc",
        "svc_running": "Running",
        "svc_unreachable": "Unreachable",
        "svc_idle_mins": "{mins} min",
        "svc_idle_off": "Disabled",
        "loading": "Loading",
        "status_failed_lines": "Failed · {lines} lines",
        "status_failed": "Failed",
        "status_pending": "Running",
        "status_lines": "{lines} lines",
        "status_done": "Done",
        "turn_label": "Turn {idx}",
        "thinking_label": "Thinking",
        "empty_reply": "(No final reply yet — toggle Thinking & Tools in the toolbar to inspect progress.)",
        "tools_count": "{count} tools",
        "errors_count": "{count} errors",
        "files_count": "{count} files",
        "display_scope": "Display scope",
        "view_single": "Single",
        "view_all": "All",
        "search_label": "Search",
        "no_input": "(no prompt)",
        "toc_title": "Turns",
        "toc_heading": "Turns ({count})",
        "toc_placeholder": "Filter prompts",
        "copy_resume": "Copy resume command",
        "share": "Share",
        "template_group": "Template",
        "tmpl_standard": "Standard",
        "tmpl_clean": "Clean",
        "tmpl_obsidian": "Obsidian",
        "tmpl_handoff": "Handoff",
        "scope_group": "Scope",
        "scope_one": "Current turn",
        "scope_all": "Full session",
        "opt_thinking": "Thinking",
        "opt_tools": "Tools & diffs",
        "opt_redact": "Redact secrets",
        "preview_label": "Preview",
        "download_md": "Download .md",
        "service_status": "Server status",
        "stop_hint": "After stopping, opening Markdown Preview in Rex starts the server again automatically.",
        "lang_label": "Language",
        "no_messages": "No readable messages in this session yet.",
        "turn_count_all": "{count} turns",
        "prev_turn": "Previous turn",
        "next_turn": "Next turn",
        "search_inpage_placeholder": "Search this session",
        "search_prev": "Previous match",
        "search_next": "Next match",
        "cancel": "Cancel",
        "session_toolbar": "Session controls",
        "all_sessions": "All sessions",
        "toggle_process": "Thinking & tools",
        "new_content": "New content available",
        "refresh_view": "Refresh",
        "sessions_list_label": "Sessions list",
        "sessions_title": "Sessions",
        "sessions_filter_placeholder": "Filter sessions",
        "no_recent_sessions": "No local sessions found in the last 7 days.",
        "sessions_toolbar": "Sessions controls",
        "sessions_pill": "Rex · {count} sessions",
        "refresh": "Refresh",
        "sessions_search_placeholder": "Filter by agent, title, or session ID",
        "step_diff": "Diff",
        "step_input": "Input",
        "step_output": "Output",
        "cat_think": "think",
        "cat_shell": "shell",
        "cat_edit": "edit",
        "cat_read": "read",
        "cat_search": "search",
        "cat_web": "web",
        "cat_agent": "agent",
        "cat_tool": "tool",
    },
    "zh-CN": {
        "html_lang": "zh-CN",
        "locale": "zh-CN",
        "no_match": "无匹配结果",
        "copy_md_table": "复制 Markdown 表格",
        "copied_md_table": "已复制 Markdown 表格",
        "copy_tsv_table": "复制 TSV 表格",
        "copied_tsv_table": "已复制 TSV（可直接粘贴到表格）",
        "copy_column": "点击复制整列",
        "copied_column": "已复制「{name}」列（{count} 行）",
        "copy": "复制",
        "copied_code": "已复制代码",
        "copied_resume": "已复制恢复命令",
        "tmpl_desc_standard": "YAML Frontmatter + 目录 + 可折叠思考 / 配对工具调用 / Unified Diff（默认推荐）",
        "tmpl_desc_clean": "精简 Frontmatter + 纯净问答正文，体积最小，适合分享或喂给其他 LLM",
        "tmpl_desc_obsidian": "Obsidian 专用 Frontmatter + Tags + 原生 Callout 折叠块（[!abstract]- / [!example]-）",
        "tmpl_desc_handoff": "零 LLM 跨端交接模板：会话快照 + 改动文件 + 关键命令 + 请求时间线 + 最新一轮",
        "preview_truncated": "…（预览已截断，复制与下载均为完整内容）",
        "preview_stats": "{lines} 行 · {chars} 字 · 约 {tokens} tokens",
        "redacted_count": "已脱敏 {count} 处",
        "secrets_detected": "检测到 {count} 处疑似密钥",
        "preview_failed": "预览加载失败",
        "copied_template": "已复制「{name}」模板 Markdown",
        "sessions_load_failed": "会话列表加载失败",
        "stop_server": "停止服务",
        "confirm_stop": "再点一次确认停止",
        "stopped": "已停止",
        "stop_failed": "停止失败",
        "svc_status": "状态",
        "svc_port": "端口",
        "svc_pid": "进程 ID",
        "svc_started": "启动时间",
        "svc_idle": "空闲退出",
        "svc_version": "版本",
        "svc_pandoc": "Pandoc",
        "svc_running": "运行中",
        "svc_unreachable": "无法连接",
        "svc_idle_mins": "{mins} 分钟",
        "svc_idle_off": "已关闭",
        "loading": "加载中",
        "status_failed_lines": "失败 · {lines} 行",
        "status_failed": "失败",
        "status_pending": "进行中",
        "status_lines": "{lines} 行",
        "status_done": "完成",
        "turn_label": "第 {idx} 轮",
        "thinking_label": "思考",
        "empty_reply": "（本轮尚无最终回复，可打开顶栏“思考与工具过程”查看）",
        "tools_count": "{count} 工具",
        "errors_count": "{count} 错误",
        "files_count": "{count} 文件",
        "display_scope": "显示范围",
        "view_single": "单轮",
        "view_all": "全部",
        "search_label": "搜索",
        "no_input": "（无输入）",
        "toc_title": "对话目录",
        "toc_heading": "对话目录（{count} 轮）",
        "toc_placeholder": "搜索提问",
        "copy_resume": "复制恢复命令",
        "share": "分享",
        "template_group": "模板",
        "tmpl_standard": "标准",
        "tmpl_clean": "纯净对话",
        "tmpl_obsidian": "Obsidian",
        "tmpl_handoff": "交接",
        "scope_group": "范围",
        "scope_one": "当前轮",
        "scope_all": "整个会话",
        "opt_thinking": "思考",
        "opt_tools": "工具与 Diff",
        "opt_redact": "敏感信息脱敏",
        "preview_label": "预览",
        "download_md": "下载 .md",
        "service_status": "服务状态",
        "stop_hint": "停止后，下次在 Rex 里打开 Markdown Preview 会自动启动。",
        "lang_label": "语言",
        "no_messages": "当前会话尚无可读消息。",
        "turn_count_all": "{count} 轮",
        "prev_turn": "上一轮",
        "next_turn": "下一轮",
        "search_inpage_placeholder": "搜索当前会话",
        "search_prev": "上一个",
        "search_next": "下一个",
        "cancel": "取消",
        "session_toolbar": "会话控制栏",
        "all_sessions": "所有会话",
        "toggle_process": "思考与工具过程",
        "new_content": "会话有新内容",
        "refresh_view": "刷新查看",
        "sessions_list_label": "会话列表",
        "sessions_title": "会话",
        "sessions_filter_placeholder": "搜索会话",
        "no_recent_sessions": "近 7 天暂无本地会话记录。",
        "sessions_toolbar": "会话列表控制栏",
        "sessions_pill": "Rex · {count} 个会话",
        "refresh": "刷新",
        "sessions_search_placeholder": "搜索 Agent、标题或会话 ID",
        "step_diff": "差异",
        "step_input": "输入",
        "step_output": "输出",
        "cat_think": "思考",
        "cat_shell": "命令",
        "cat_edit": "编辑",
        "cat_read": "读取",
        "cat_search": "搜索",
        "cat_web": "网页",
        "cat_agent": "代理",
        "cat_tool": "工具",
    },
}


def _normalize_lang(raw: Optional[str]) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    low = raw.strip().lower().replace("_", "-")
    if not low:
        return None
    if low == "en" or low.startswith("en-"):
        return "en"
    if low == "zh" or low.startswith("zh-"):
        return "zh-CN"
    return None


def _default_lang() -> str:
    return _normalize_lang(os.environ.get("REX_MD_PREVIEW_LANG")) or "en"


def _tr(lang: str, key: str, **kwargs: Any) -> str:
    table = _I18N.get(lang) or _I18N["en"]
    text = table.get(key, _I18N["en"].get(key, key))
    return text.format(**kwargs) if kwargs else text


def _js_i18n_json(lang: str) -> str:
    keys = (
        "locale", "no_match", "copy_md_table", "copied_md_table", "copy_tsv_table",
        "copied_tsv_table", "copy_column", "copied_column", "copy", "copied_code",
        "copied_resume", "tmpl_desc_standard", "tmpl_desc_clean", "tmpl_desc_obsidian",
        "tmpl_desc_handoff", "preview_truncated", "preview_stats", "redacted_count",
        "secrets_detected", "preview_failed", "copied_template", "sessions_load_failed",
        "stop_server", "confirm_stop", "stopped", "stop_failed", "svc_status",
        "svc_port", "svc_pid", "svc_started", "svc_idle", "svc_version", "svc_pandoc",
        "svc_running", "svc_unreachable", "svc_idle_mins", "svc_idle_off", "loading",
    )
    return json.dumps({k: _tr(lang, k) for k in keys}, ensure_ascii=False).replace("</", "<\\/")


PAGE_CSS = r"""
:root {
  color-scheme: light dark;
  --ease: cubic-bezier(0.32, 0.72, 0, 1);
  /* Design tokens: every control, card and panel takes its size from here */
  --h-bar: 44px;
  --h-ctl: 32px;
  --r-s: 6px;
  --r-m: 16px;
  --r-l: 28px;
  --r-pill: 999px;
  --bar-h: calc(60px + env(safe-area-inset-top, 0px));
  --font-body: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", system-ui, sans-serif;
  --font-mono: "Berkeley Mono", "Maple Mono NF CN", ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;

  /* Apple system colors (light) */
  --bg: #ffffff;
  --bg-elevated: #ffffff;
  --grouped: #f2f2f7;
  --cell: #ffffff;
  --label: #000000;
  --label-2: rgba(60, 60, 67, 0.68);
  --label-3: rgba(60, 60, 67, 0.36);
  --separator: rgba(60, 60, 67, 0.18);
  --fill: rgba(120, 120, 128, 0.12);
  --fill-2: rgba(120, 120, 128, 0.20);
  --surface: #f5f5f7;
  --blue: #007aff;
  --blue-fill: rgba(0, 122, 255, 0.12);
  --green: #34c759;
  --red: #d70015;
  --orange: #b25000;
  --purple: #8944ab;
  --teal: #0071a4;
  --indigo: #3634a3;
  --add: #1b7f36;
  --seg-on: #ffffff;
  --glass: rgba(249, 249, 251, 0.72);
  --glass-edge: rgba(0, 0, 0, 0.06);
  --glass-shadow: inset 0 0.5px 0.5px rgba(255, 255, 255, 0.9), 0 8px 28px rgba(0, 0, 0, 0.12);
  --scrim: rgba(0, 0, 0, 0.24);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #000000;
    --bg-elevated: #1c1c1e;
    --grouped: #1c1c1e;
    --cell: #2c2c2e;
    --label: #ffffff;
    --label-2: rgba(235, 235, 245, 0.62);
    --label-3: rgba(235, 235, 245, 0.32);
    --separator: rgba(84, 84, 88, 0.55);
    --fill: rgba(118, 118, 128, 0.24);
    --fill-2: rgba(118, 118, 128, 0.36);
    --surface: #1c1c1e;
    --blue: #0a84ff;
    --blue-fill: rgba(10, 132, 255, 0.20);
    --green: #30d158;
    --red: #ff6961;
    --orange: #ffb340;
    --purple: #da8fff;
    --teal: #70d7ff;
    --indigo: #a7aaff;
    --add: #4be07a;
    --seg-on: #636366;
    --glass: rgba(44, 44, 46, 0.66);
    --glass-edge: rgba(255, 255, 255, 0.10);
    --glass-shadow: inset 0 0.5px 0.5px rgba(255, 255, 255, 0.22), 0 10px 32px rgba(0, 0, 0, 0.5);
    --scrim: rgba(0, 0, 0, 0.5);
  }
  /* macOS dark windows are graphite rather than OLED black */
  @media (hover: hover) and (pointer: fine) {
    :root { --bg: #1e1e1e; --bg-elevated: #2a2a2c; --grouped: #2a2a2c; --cell: #353537; --surface: #282829; }
  }
}
* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--label);
  font-family: var(--font-body);
  font-size: 14px;
  line-height: 1.58;
  -webkit-font-smoothing: antialiased;
  padding-bottom: calc(112px + env(safe-area-inset-bottom, 0px));
}
@media (pointer: fine) { body:has(.sheet-backdrop.open) { overflow: hidden; } }
button, input { font-family: inherit; color: inherit; }
button { cursor: pointer; }
a { color: var(--blue); }
:focus-visible { outline: 3px solid var(--blue); outline-offset: 2px; }
.icon-svg {
  width: 22px;
  height: 22px;
  flex: none;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.8;
  stroke-linecap: round;
  stroke-linejoin: round;
}

/* Toolbar: floating Liquid Glass capsules (iOS) */
.pill-dock {
  position: sticky;
  top: 0;
  z-index: 50;
  padding: calc(8px + env(safe-area-inset-top, 0px)) 16px 8px;
  pointer-events: none;
}
.pill-dock::before {
  content: "";
  position: absolute;
  inset: 0 0 -8px;
  z-index: -1;
  background: linear-gradient(to bottom, var(--bg), color-mix(in srgb, var(--bg) 94%, transparent) 62%, color-mix(in srgb, var(--bg) 72%, transparent) 84%, transparent);
}
.pill-island {
  max-width: 728px;
  margin: 0 auto;
  display: grid;
  grid-template-columns: 1fr auto 1fr;
  align-items: center;
  gap: 8px;
}
.tb-group {
  pointer-events: auto;
  display: inline-flex;
  align-items: center;
  height: var(--h-bar);
  padding: 0;
  border-radius: var(--r-pill);
  background: var(--glass);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  backdrop-filter: blur(24px) saturate(180%);
  border: 0;
  box-shadow: 0 0 0 0.5px var(--glass-edge), var(--glass-shadow);
}
.tb-lead { grid-column: 1; justify-self: start; width: var(--h-bar); justify-content: center; }
.tb-center { grid-column: 2; }
.tb-trail { grid-column: 3; justify-self: end; padding: 0; }
.pill-btn {
  position: relative;
  isolation: isolate;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  min-width: var(--h-bar);
  height: var(--h-bar);
  padding: 0;
  border: 0;
  border-radius: var(--r-pill);
  background: transparent;
  color: var(--label);
  font-size: 15px;
  font-weight: 600;
  text-decoration: none;
  white-space: nowrap;
  user-select: none;
  -webkit-user-select: none;
  transition: background 0.18s, color 0.18s, transform 0.18s;
}
.pill-btn::before {
  content: "";
  position: absolute;
  inset: 4px;
  z-index: -1;
  border-radius: var(--r-pill);
  transition: background 0.2s;
}
.pill-btn:active::before { background: var(--fill-2); }
.pill-btn:active > svg { transform: scale(0.88); }
.pill-btn > svg { transition: transform 0.2s cubic-bezier(0.32, 0.72, 0, 1); }
.pill-btn.active { color: #fff; }
.pill-btn.active::before { background: var(--blue); }
.pill-btn.disabled { color: var(--label-3); pointer-events: none; }
.pill-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  min-width: 60px;
  height: var(--h-bar);
  padding: 0 4px;
  border: 0;
  border-radius: var(--r-pill);
  background: transparent;
  font-size: 15px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.pill-count .icon-svg { width: 12px; height: 12px; stroke-width: 2.4; color: var(--label-2); }
.pill-label { padding: 0 18px; font-size: 14px; font-weight: 600; white-space: nowrap; }
@media (max-width: 374px) and (pointer: coarse) {
  .pill-island:has(.tb-lead) { grid-template-columns: auto minmax(0, 1fr) auto; gap: 4px; }
  .tb-lead + .tb-center { justify-self: center; max-width: 100%; }
  .tb-lead ~ .tb-trail .pill-btn { min-width: 44px; }
  .pill-count { min-width: 0; padding: 0 2px; font-size: 12px; white-space: normal; overflow-wrap: anywhere; }
  .pill-count .icon-svg { display: none; }
}

body.search-stuck .pill-dock::before { bottom: -70px; }

/* Content column */
.container { max-width: 760px; margin: 0 auto; padding: 8px 16px 24px; }
.update-banner {
  display: none;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
  padding: 10px 10px 10px 16px;
  border-radius: var(--r-m);
  background: var(--blue-fill);
  color: var(--blue);
  font-size: 12px;
  font-weight: 600;
}
.update-banner.show { display: flex; }
.btn {
  display: inline-flex;
  align-items: center;
  height: var(--h-ctl);
  padding: 0 14px;
  border-radius: var(--r-pill);
  background: var(--blue);
  color: #fff;
  font-size: 12px;
  font-weight: 600;
  text-decoration: none;
  white-space: nowrap;
}

/* Large-title header */
.doc-header { margin-bottom: 24px; }
.doc-crumb {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0 6px;
  margin-bottom: 4px;
  font-size: 12px;
  color: var(--label-2);
}
.doc-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); margin-right: 1px; }
.doc-title {
  margin: 0 0 6px;
  font-size: 20px;
  font-weight: 700;
  line-height: 1.22;
  letter-spacing: 0.005em;
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 3;
  overflow: hidden;
  overflow-wrap: anywhere;
}
.doc-meta-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0 6px;
  font-size: 12px;
  color: var(--label-2);
  font-variant-numeric: tabular-nums;
}
.doc-sep { color: var(--label-3); }
.doc-err { color: var(--red); font-weight: 600; }
.ghost-link {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 4px 0;
  border: 0;
  background: transparent;
  color: var(--blue);
  font-size: 12px;
}
.ghost-link .icon-svg { width: 12px; height: 12px; stroke-width: 2.4; transition: transform 0.2s; }
.ghost-link[aria-expanded="true"] .icon-svg { transform: rotate(180deg); }
.doc-files-panel {
  display: grid;
  grid-template-rows: 0fr;
  visibility: hidden;
  opacity: 0;
  transition: grid-template-rows 0.32s cubic-bezier(0.32, 0.72, 0, 1), margin 0.32s, opacity 0.24s, visibility 0s linear 0.32s;
  margin-top: 0;
  padding: 0 14px;
  border-radius: var(--r-m);
  background: var(--surface);
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--label-2);
}
.doc-files-panel.open {
  grid-template-rows: 1fr;
  margin-top: 8px;
  visibility: visible;
  opacity: 1;
  transition: grid-template-rows 0.32s cubic-bezier(0.32, 0.72, 0, 1), margin 0.32s, opacity 0.24s;
}
.doc-files-panel ul { min-height: 0; overflow: hidden; margin: 0; padding: 0; list-style: none; overflow-wrap: anywhere; }
.doc-files-panel li { padding: 9px 0; }
.doc-files-panel li + li { border-top: 0.5px solid var(--separator); }
.doc-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 14px;
}
.segmented {
  display: inline-flex;
  padding: 2px;
  border-radius: var(--r-pill);
  background: var(--fill);
}
.segmented > * {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 60px;
  height: calc(var(--h-ctl) - 4px);
  padding: 0 14px;
  border: 0;
  border-radius: var(--r-pill);
  background: transparent;
  color: var(--label);
  font-size: 12px;
  font-weight: 500;
  text-decoration: none;
  white-space: nowrap;
}
.segmented > .active {
  background: var(--seg-on);
  font-weight: 600;
  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.14);
}
.chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: var(--h-ctl);
  padding: 0 13px;
  border: 0;
  border-radius: var(--r-pill);
  background: var(--fill);
  color: var(--blue);
  font-size: 12px;
  font-weight: 600;
}
.chip:active { background: var(--fill-2); }
.chip .icon-svg { width: 16px; height: 16px; }

/* Turns */
.turn { margin-bottom: 32px; scroll-margin-top: 72px; }
.turn-divider {
  margin: 32px 0 12px;
  text-align: center;
  font-size: 12px;
  font-weight: 600;
  color: var(--label-2);
  font-variant-numeric: tabular-nums;
}
.prompt-box {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  margin-bottom: 22px;
}
.prompt-label {
  margin: 0 6px 5px;
  font-size: 12px;
  color: var(--label-2);
  font-variant-numeric: tabular-nums;
}
.prompt-inner {
  max-width: 88%;
  padding: 8px 13px;
  border-radius: 18px 18px 5px 18px;
  background: var(--blue-fill);
  line-height: 1.5;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

/* Search: the same capsules as the toolbar, with a text Cancel as on iOS */
.search-bar {
  display: none;
  align-items: center;
  gap: 8px;
  position: sticky;
  top: var(--bar-h);
  z-index: 55;
  margin-bottom: 16px;
}
.search-bar.show { display: flex; animation: drop-in 0.28s var(--ease); }
body.show-process.process-anim .process-block { animation: drop-in 0.28s var(--ease); }
.update-banner.show { animation: drop-in 0.32s var(--ease); }
@keyframes drop-in { from { opacity: 0; transform: translateY(-8px); } }
.search-field { flex: 1; min-width: 0; gap: 8px; padding: 0 14px 0 0; }
.search-field input {
  flex: 1;
  min-width: 0;
  height: 100%;
  padding: 0 0 0 16px;
  border: 0;
  outline: 0;
  background: transparent;
  font-size: 16px;
}
.search-field:focus-within, .search-input:focus { outline: 0; box-shadow: 0 0 0 1.5px var(--blue), var(--glass-shadow); }
.search-field input:focus { outline: 0; }
.search-count { font-size: 12px; color: var(--label-2); font-variant-numeric: tabular-nums; white-space: nowrap; }
.search-cancel { flex: none; padding: 0 14px; color: var(--blue); font-size: 15px; }
mark.rex-hit { background: rgba(255, 204, 0, 0.42); color: inherit; border-radius: var(--r-s); }
mark.rex-hit.current { background: #ffcc00; color: #000; }

/* Process (thinking & tools): inset grouped list */
.process-block {
  display: none;
  margin-bottom: 20px;
  border-radius: var(--r-m);
  overflow: hidden;
  background: var(--surface);
}
body.show-process .process-block { display: block; }
details.step + details.step { border-top: 0.5px solid var(--separator); }
details.step summary {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  min-height: 44px;
  padding: 6px 12px 6px 14px;
  list-style: none;
  cursor: pointer;
  font-size: 14px;
}
details.step summary::-webkit-details-marker { display: none; }
details.step summary::after {
  content: "";
  flex: none;
  width: 6px;
  height: 6px;
  margin: 0 3px;
  border-top: 2px solid var(--label-3);
  border-right: 2px solid var(--label-3);
  transform: rotate(45deg);
  transition: transform 0.2s;
}
details.step[open] summary::after { transform: rotate(135deg); }
.step-cat {
  flex: none;
  min-width: 46px;
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  color: var(--label-2);
}
details.step.step-thinking .step-cat, details.step.tool-search .step-cat { color: var(--purple); }
details.step.tool-shell .step-cat { color: var(--orange); }
details.step.tool-edit .step-cat { color: var(--add); }
details.step.tool-read .step-cat { color: var(--blue); }
details.step.tool-web .step-cat { color: var(--teal); }
details.step.tool-agent .step-cat { color: var(--indigo); }
details.step.step-error .step-cat { color: var(--red); }
.step-name { flex: none; font-weight: 600; }
.step-arg {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--label-2);
}
.step-stat { flex: none; font-size: 12px; color: var(--label-3); font-variant-numeric: tabular-nums; }
.step-stat.err { color: var(--red); font-weight: 600; }
.step-section-label {
  padding: 8px 14px 2px;
  border-top: 0.5px solid var(--separator);
  font-size: 12px;
  font-weight: 600;
  color: var(--label-2);
}
details.step pre {
  margin: 0;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  padding: 8px 14px 12px;
  max-height: 360px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
}
.diff-view {
  max-height: 380px;
  overflow: auto;
  padding: 6px 0 10px;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
}
.diff-line { display: block; min-width: max-content; padding: 0 14px; white-space: pre; }
.diff-add { background: rgba(52, 199, 89, 0.16); color: var(--add); }
.diff-del { background: rgba(255, 59, 48, 0.16); color: var(--red); }
.diff-hunk { background: var(--blue-fill); color: var(--blue); }
.diff-hdr { color: var(--label-2); font-weight: 600; }

/* Sheets */
.sheet-backdrop {
  position: fixed;
  inset: 0;
  z-index: 150;
  display: flex;
  align-items: flex-end;
  justify-content: center;
  visibility: hidden;
  transition: visibility 0s linear 0.5s;
  touch-action: none;
}
.scrim {
  position: absolute;
  inset: 0;
  background: var(--scrim);
  opacity: 0;
  pointer-events: none;
  will-change: opacity;
  transition: opacity 0.5s var(--ease);
}
.sheet-backdrop.open { visibility: visible; transition: none; }
.sheet-backdrop.open .scrim { opacity: 1; }
.sheet {
  position: relative;
  display: flex;
  flex-direction: column;
  width: 100%;
  max-width: 620px;
  max-height: 90vh;
  max-height: 90dvh;
  overflow: hidden;
  border-radius: var(--r-l) var(--r-l) 0 0;
  background: var(--panel-bg, var(--bg-elevated));
  touch-action: pan-y;
  will-change: transform;
  box-shadow: 0 -8px 40px rgba(0, 0, 0, 0.28), 0 48px 0 var(--panel-bg, var(--bg-elevated));
  transform: translateY(105%);
  transition: transform 0.5s var(--ease);
}
.sheet::before {
  content: "";
  flex: none;
  width: 36px;
  height: 5px;
  margin: 6px auto 0;
  border-radius: var(--r-s);
  background: var(--label-3);
}
.sheet-backdrop.open .sheet, .sheet-backdrop.open .drawer { transform: none; }
.sheet-head {
  flex: none;
  min-height: 44px;
  display: grid;
  grid-template-columns: var(--h-bar) 1fr var(--h-bar);
  align-items: center;
  gap: 8px;
  padding: 8px 16px 10px;
}
.sheet-title { grid-column: 2; text-align: center; font-size: 15px; font-weight: 600; }
.sheet-head .sheet-title, .sheet-head .tb-group { grid-row: 1; }
.sheet-head .tb-group { grid-column: 1; width: var(--h-bar); }
.sheet-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  padding: 22px 16px 28px;
  --fade-t: 0px;
  --fade-b: 0px;
  -webkit-mask-image: linear-gradient(to bottom, transparent, #000 var(--fade-t), #000 calc(100% - var(--fade-b)), transparent);
  mask-image: linear-gradient(to bottom, transparent, #000 var(--fade-t), #000 calc(100% - var(--fade-b)), transparent);
}
.sheet-body > * { flex: none; }
.sheet .segmented { display: flex; }
.sheet .segmented > * { flex: 1; min-width: 0; padding: 0 6px; }
.tmpl-desc { margin: -4px 4px 0; font-size: 12px; line-height: 1.45; color: var(--label-2); }
.opt-row { border-radius: var(--r-m); background: var(--cell); }
.opt-row label {
  display: flex;
  align-items: center;
  justify-content: space-between;
  min-height: var(--h-bar);
  margin-left: 16px;
  padding-right: 14px;
  font-size: 14px;
  cursor: pointer;
}
#opt-row-proc { display: contents; }
#opt-row-proc label { border-bottom: 0.5px solid var(--separator); }
@media (prefers-color-scheme: light) {
  .sheet { --panel-bg: var(--grouped); }
}
input[type="checkbox"] {
  -webkit-appearance: none;
  appearance: none;
  position: relative;
  flex: none;
  width: 51px;
  height: 31px;
  margin: 0;
  border-radius: var(--r-pill);
  background: var(--fill-2);
  cursor: pointer;
  transition: background 0.2s;
}
input[type="checkbox"]::after {
  content: "";
  position: absolute;
  top: 2px;
  left: 2px;
  width: 27px;
  height: 27px;
  border-radius: 50%;
  background: #fff;
  box-shadow: 0 2px 5px rgba(0, 0, 0, 0.24);
  transition: transform 0.2s;
}
input[type="checkbox"]:checked { background: var(--green); }
input[type="checkbox"]:checked::after { transform: translateX(20px); }
.secret-badge { display: none; margin: -4px 4px 0; font-size: 12px; font-weight: 600; color: var(--orange); }
.secret-badge.show { display: block; }
.preview-stats {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  margin: 4px 4px -6px;
  font-size: 12px;
  color: var(--label-2);
}
.md-preview-box {
  margin: 0;
  padding: 12px 14px;
  height: 108px;
  overflow: auto;
  border-radius: var(--r-m);
  background: var(--cell);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.5;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.lang-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: var(--h-bar);
  padding: 6px 8px 6px 16px;
  border-radius: var(--r-m);
  background: var(--cell);
  font-size: 14px;
  color: var(--label);
}
.lang-row .segmented {
  flex: none;
  display: inline-grid;
  grid-auto-flow: column;
  grid-auto-columns: 1fr;
}
.lang-row .segmented > * {
  flex: none;
  min-width: 68px;
  padding: 0 14px;
}
.sheet-foot {
  display: flex;
  gap: 10px;
  padding: 10px 16px calc(16px + env(safe-area-inset-bottom, 0px));
}
.btn-primary, .btn-secondary {
  flex: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  height: var(--h-bar);
  border: 0;
  border-radius: var(--r-pill);
  font-size: 15px;
  font-weight: 600;
  text-decoration: none;
}
.btn-primary { background: var(--blue); color: #fff; }
.btn-primary:disabled { opacity: 0.45; cursor: default; }
.btn-secondary { background: var(--fill); color: var(--blue); }
.btn-secondary.disabled { opacity: 0.45; pointer-events: none; }
.search-input {
  width: 100%;
  height: var(--h-bar);
  padding: 0 16px;
  border: 0;
  border-radius: var(--r-pill);
  background: var(--fill);
  font-size: 16px;
}
.toc-list, .sess-list { border-radius: var(--r-m); overflow: hidden; }
.toc-list { background: var(--cell); }
.toc-item {
  display: grid;
  grid-template-columns: 30px minmax(0, 1fr);
  align-items: baseline;
  column-gap: 6px;
  padding: 11px 14px;
  color: var(--label);
  text-decoration: none;
}
.toc-item + .toc-item { border-top: 0.5px solid var(--separator); }
.toc-item.current { background: var(--blue-fill); }
.toc-item:active, .sess-item:active { background: var(--fill-2); }
.toc-num { font-size: 14px; font-weight: 600; color: var(--blue); font-variant-numeric: tabular-nums; }
.toc-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 14px; }
.toc-meta { grid-column: 2; font-size: 12px; color: var(--label-2); font-variant-numeric: tabular-nums; }
.toc-meta:empty { display: none; }

input::placeholder { font-size: 14px; }

/* Share sheet action row */
.action-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  width: 100%;
  min-height: var(--h-bar);
  padding: 0 16px;
  border: 0;
  border-radius: var(--r-m);
  background: var(--cell);
  font-size: 14px;
  text-align: left;
}
.action-row:active { background: var(--fill-2); }
.action-row .icon-svg { width: 16px; height: 16px; }

/* Service status */
.info-list { margin: 0; padding: 0 0 0 16px; border-radius: var(--r-m); background: var(--cell); }
.info-list > div { display: flex; justify-content: space-between; gap: 16px; padding: 11px 16px 11px 0; }
.info-list > div + div { border-top: 0.5px solid var(--separator); }
.info-list dt { flex: none; }
.info-list dd { margin: 0; min-width: 0; color: var(--label-2); text-align: right; overflow-wrap: anywhere; }
.action-row.danger { justify-content: center; color: var(--red); }
.action-row:disabled { color: var(--label-3); }

/* Sessions drawer (leading edge) */
.drawer-backdrop { align-items: stretch; justify-content: flex-start; }
.sheet:focus, .drawer:focus { outline: 0; }
.drawer {
  position: relative;
  display: flex;
  flex-direction: column;
  width: min(86vw, 340px);
  height: 100%;
  padding-top: env(safe-area-inset-top, 0px);
  border-radius: 0 var(--r-l) var(--r-l) 0;
  background: var(--panel-bg, var(--bg-elevated));
  will-change: transform;
  box-shadow: 8px 0 40px rgba(0, 0, 0, 0.28), -48px 0 0 var(--panel-bg, var(--bg-elevated));
  transform: translateX(-105%);
  transition: transform 0.5s var(--ease);
  touch-action: pan-y;
}
@media (prefers-color-scheme: light) { .drawer { --panel-bg: var(--grouped); } }
.drawer .sheet-head { padding-top: 14px; }
.drawer .sheet-body { flex: 1; padding-bottom: calc(96px + env(safe-area-inset-bottom, 0px)); }
.drawer .sess-list { background: var(--cell); }
.drawer .sess-item.current { background: var(--blue-fill); }

/* Pinned search */
.sheet-search { flex: none; padding: 0 16px; }
/* iOS 26 never draws fixed layers under a floating bottom bar, though page content does show there.
   This in-page strip continues the open panel below the layout viewport. */
.underlay { position: absolute; left: 0; right: 0; height: 160px; z-index: 149; background: var(--scrim); touch-action: none; animation: fade-in 0.3s ease; }
.underlay.sheet-under { background: var(--underlay-bg, var(--bg-elevated)); }
.underlay.drawer-under::before { content: ""; position: absolute; inset: 0 auto 0 0; width: min(340px, 86vw); background: var(--underlay-bg, var(--bg-elevated)); }
@media (prefers-color-scheme: light) { .underlay { --underlay-bg: var(--grouped); } }
@media (pointer: fine) { .underlay { display: none; } }
@keyframes fade-in { from { opacity: 0; } }

/* Skeletons */
.skel {
  display: block;
  height: 12px;
  border-radius: var(--r-s);
  background: linear-gradient(90deg, var(--fill) 25%, var(--fill-2) 50%, var(--fill) 75%) 0 0 / 300% 100%;
  animation: shimmer 1.3s linear infinite;
}
@keyframes shimmer { from { background-position: 100% 0; } to { background-position: -50% 0; } }
.skel-list { border-radius: var(--r-m); background: var(--cell); }
.skel-row { padding: 16px; }
.skel-row + .skel-row { border-top: 0.5px solid var(--separator); }
.skel-row .skel + .skel { width: 45%; height: 10px; margin-top: 12px; }
.info-list dd .skel { width: 72px; margin: 5px 0; }
.md-preview-box .skel { margin: 4px 0 11px; height: 10px; }
.md-preview-box { transition: opacity 0.2s; }
.md-preview-box.busy { opacity: 0.45; }
.page-skel {
  position: fixed;
  inset: var(--bar-h) 0 0;
  z-index: 45;
  padding: 12px max(16px, calc(50% - 364px));
  background: var(--bg);
  animation: fade-in 0.2s ease;
}
.page-skel .skel { margin-bottom: 14px; }
@keyframes fade-in { from { opacity: 0; } }

/* Cross-fade between turns and sessions instead of a white/black reload flash */
@view-transition { navigation: auto; }
.pill-dock { view-transition-name: toolbar; }
::view-transition-group(*) { animation-duration: 0.22s; }

body:has(.search-bar.show) #toast { top: calc(var(--bar-h) + 56px); }

/* Press feedback and 44pt hit areas for every control */
:where(button, .btn, .btn-secondary, .segmented > *, summary):active { opacity: 0.55; }
.chip, .segmented > *, .mini-btn, .ghost-link, .btn { position: relative; }
.chip::after, .segmented > *::after, .mini-btn::after, .ghost-link::after, .btn::after { content: ""; position: absolute; inset: -6px 0; }

/* Markdown prose */
.md { overflow-wrap: break-word; }
.md h1, .md h2, .md h3, .md h4 { margin: 1.5em 0 0.5em; line-height: 1.3; font-weight: 700; }
.md h1 { font-size: 1.41em; }
.md h2 { font-size: 1.29em; }
.md h3 { font-size: 1.12em; }
.md h4 { font-size: 1em; }
.md > :first-child { margin-top: 0; }
.md p { margin: 0.75em 0; }
.md ul, .md ol { margin: 0.75em 0; padding-left: 1.4em; }
.md li { margin: 0.4em 0; }
.md li::marker { color: var(--label-2); }
.md li > p { margin: 0.3em 0; }
.md blockquote {
  position: relative;
  margin: 1em 0;
  padding: 0 0 0 16px;
  color: var(--label-2);
}
.md blockquote::before {
  content: "";
  position: absolute;
  top: 2px;
  bottom: 2px;
  left: 0;
  width: 4px;
  border-radius: 2px;
  background: var(--fill-2);
}
.md hr { margin: 1.6em 0; border: 0; border-top: 0.5px solid var(--separator); }
.md a { text-decoration: none; overflow-wrap: anywhere; }
.md a:hover { text-decoration: underline; }
.md img { max-width: 100%; height: auto; border-radius: var(--r-m); }
.md code {
  padding: 0.12em 0.34em;
  border-radius: var(--r-s);
  background: var(--fill);
  font-family: var(--font-mono);
  font-size: 0.86em;
  overflow-wrap: anywhere;
  -webkit-box-decoration-break: clone;
  box-decoration-break: clone;
}

/* Code blocks */
.code-card { margin: 1em 0; overflow: hidden; border-radius: var(--r-m); background: var(--surface); }
.code-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 8px 0 16px;
  font-size: 12px;
  font-weight: 600;
  color: var(--label-2);
}
.md pre { overflow-x: auto; -webkit-overflow-scrolling: touch; font-size: 12px; line-height: 1.55; }
.code-card pre { margin: 0; padding: 8px 16px 14px; }
.md pre code { padding: 0; background: transparent; font-size: inherit; white-space: pre; overflow-wrap: normal; }

/* Tables */
.tbl-wrap { margin: 1.1em 0; }
.tbl-head-actions { display: flex; justify-content: flex-end; gap: 6px; margin-bottom: 6px; }
.mini-btn {
  height: var(--h-ctl);
  padding: 0 12px;
  border: 0;
  border-radius: var(--r-pill);
  background: var(--fill);
  color: var(--blue);
  font-size: 12px;
  font-weight: 600;
}
.mini-btn:active { background: var(--fill-2); }
.tbl-card { overflow: hidden; border: 0.5px solid var(--separator); border-radius: var(--r-m); }
.tbl-scroll { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
.tbl-scroll table {
  width: max-content;
  min-width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: 12px;
  line-height: 1.5;
}
.tbl-scroll th, .tbl-scroll td {
  padding: 10px 14px;
  border-bottom: 0.5px solid var(--separator);
  text-align: left;
  vertical-align: top;
}
.tbl-scroll tbody tr:last-child td { border-bottom: 0; }
.tbl-scroll thead th {
  position: sticky;
  top: 0;
  background: var(--surface);
  color: var(--label-2);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  user-select: none;
  -webkit-user-select: none;
}
.tbl-scroll thead th .col-copy { display: inline-block; margin-left: 5px; vertical-align: -2px; color: var(--label-3); }
.tbl-scroll thead th .col-copy .icon-svg { width: 12px; height: 12px; }
.tbl-scroll td.col-flash, .tbl-scroll th.col-flash { background: var(--blue-fill); }

/* Sessions index */
.page-title { margin: 0 0 12px; font-size: 20px; line-height: 1.2; font-weight: 700; }
.container > .search-input {
  position: sticky;
  top: var(--bar-h);
  z-index: 55;
  margin-bottom: 16px;
  background: var(--glass);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  box-shadow: 0 0 0 0.5px var(--glass-edge), var(--glass-shadow);
  backdrop-filter: blur(24px) saturate(180%);
}
.sess-list { background: var(--surface); }
.sess-item {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  column-gap: 10px;
  padding: 12px 16px;
  color: var(--label);
  text-decoration: none;
}
.sess-item + .sess-item { border-top: 0.5px solid var(--separator); }
.sess-item > .icon-svg { grid-area: 1 / 2 / 3 / 3; width: 12px; height: 12px; stroke-width: 2.4; color: var(--label-3); }
.sess-title {
  grid-area: 1 / 1;
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  overflow: hidden;
  font-size: 14px;
  font-weight: 600;
  line-height: 1.4;
  overflow-wrap: anywhere;
}
.sess-meta { grid-area: 2 / 1; display: flex; gap: 8px; margin-top: 3px; font-size: 12px; color: var(--label-2); }
.badge { color: var(--blue); font-weight: 600; }
.empty { color: var(--label-2); text-align: center; padding: 40px 0; }

/* Toast */
#toast {
  position: fixed;
  top: calc(var(--bar-h) + 4px);
  left: 50%;
  z-index: 200;
  max-width: calc(100vw - 32px);
  padding: 10px 18px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  border-radius: var(--r-pill);
  background: var(--glass);
  -webkit-backdrop-filter: blur(24px) saturate(180%);
  backdrop-filter: blur(24px) saturate(180%);
  border: 0.5px solid var(--glass-edge);
  box-shadow: var(--glass-shadow);
  font-size: 14px;
  font-weight: 600;
  opacity: 0;
  pointer-events: none;
  transform: translate(-50%, -8px) scale(0.96);
  transition: opacity 0.22s, transform 0.22s;
}
#toast.show { opacity: 1; transform: translate(-50%, 0); }

/* macOS: unified window toolbar, denser controls, centered dialogs */
@media (hover: hover) and (pointer: fine) {
  :root { --h-bar: 32px; --h-ctl: 28px; --r-m: 12px; --r-l: 16px; --bar-h: 53px; }
  body { font-size: 14px; line-height: 1.62; padding-bottom: 64px; }
  .pill-dock {
    padding: 10px 16px;
    background: var(--glass);
    -webkit-backdrop-filter: blur(30px) saturate(180%);
    backdrop-filter: blur(30px) saturate(180%);
    border-bottom: 0.5px solid var(--separator);
    pointer-events: auto;
  }
  .pill-dock::before { display: none; }
  .tb-group { box-shadow: none; background: var(--fill); -webkit-backdrop-filter: none; backdrop-filter: none; }
  .pill-btn::before { inset: 2px; }
  .pill-count { min-width: 52px; font-size: 12px; }
  .pill-label { font-size: 12px; }
  .icon-svg { width: 17px; height: 17px; }
  .pill-btn:hover:not(.active)::before, .pill-count:hover, .chip:hover, .mini-btn:hover { background: var(--fill-2); }
  :where(.segmented > *, .action-row, .btn, .btn-primary, .btn-secondary, summary, .search-cancel):hover { filter: brightness(0.92); }
  .container { padding-top: 24px; }
  body.search-stuck .pill-dock::before { display: block; inset: 100% 0 -48px; background: linear-gradient(to bottom, var(--bg) 70%, transparent); }
  .search-field input, .search-input, .search-cancel { font-size: 13px; }
  .sheet-backdrop { align-items: center; padding: 24px; }
  .drawer-backdrop { align-items: stretch; padding: 0; }
  .sheet { max-width: 540px; max-height: 86vh; border-radius: var(--r-l); border: 0.5px solid var(--glass-edge); box-shadow: 0 24px 70px rgba(0, 0, 0, 0.4); transform: scale(0.96); opacity: 0; transition: transform 0.24s var(--ease), opacity 0.2s ease; }
  .sheet-backdrop.open .sheet { opacity: 1; }
  .sheet::before { display: none; }
  .sheet-head { padding-top: 14px; }
  .sheet-title { font-size: 14px; }
  .drawer .sheet-body { padding-bottom: 24px; }
  .opt-row label, .action-row, .lang-row { font-size: 13px; }
  input[type="checkbox"] { width: 38px; height: 22px; }
  input[type="checkbox"]::after { width: 18px; height: 18px; }
  input[type="checkbox"]:checked::after { transform: translateX(16px); }
  .sheet-foot { justify-content: flex-end; padding-bottom: 16px; }
  .btn-primary, .btn-secondary { flex: none; padding: 0 16px; font-size: 13px; }
  .btn-primary { order: 2; }
  .toc-text, .sess-title { font-size: 13px; }
  .sess-item:hover, .toc-item:not(.current):hover { background: var(--fill); }
  .tbl-scroll table { font-size: 13px; }
}

@media (prefers-reduced-transparency: reduce) {
  .tb-group, .container > .search-input, #toast, .pill-dock { background: var(--bg-elevated); -webkit-backdrop-filter: none; backdrop-filter: none; }
}
@media (prefers-reduced-motion: reduce) {
  * { animation: none !important; transition: none !important; }
}
"""

PAGE_JS = r"""
(function() {
  const I18N = window.__REX_I18N__ || {};
  const t = (key, vars) => {
    let s = I18N[key] || key;
    if (vars) Object.keys(vars).forEach((k) => { s = s.replaceAll('{' + k + '}', String(vars[k])); });
    return s;
  };
  // Press states need a touch listener on iOS
  document.addEventListener('touchstart', () => {}, { passive: true });

  // The toolbar's scroll edge grows only while a search field is pinned under it
  function syncStuck() {
    const el = document.querySelector('.search-bar.show, .container > .search-input');
    const stuck = !!el && window.scrollY > 0
      && el.getBoundingClientRect().top <= parseFloat(getComputedStyle(el).top) + 1;
    document.body.classList.toggle('search-stuck', stuck);
  }
  window.addEventListener('scroll', syncStuck, { passive: true });

  // Filter rows by data-search, with a shared "no match" state
  function filterRows(scope, selector, query) {
    const q = query.trim().toLowerCase();
    const rows = Array.from(scope.querySelectorAll(selector));
    let shown = 0;
    rows.forEach((el) => {
      const hit = !q || (el.getAttribute('data-search') || '').toLowerCase().includes(q);
      el.style.display = hit ? '' : 'none';
      if (hit) shown += 1;
    });
    const list = rows.length && rows[0].parentElement;
    if (!list) return;
    let empty = list.parentElement.querySelector(':scope > .empty.no-match');
    if (!empty) {
      empty = document.createElement('p');
      empty.className = 'empty no-match';
      empty.textContent = t('no_match');
      list.after(empty);
    }
    empty.hidden = shown > 0;
    list.hidden = shown === 0;
  }

  const toastEl = document.getElementById('toast');
  let toastTimer = null;
  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('show'), 1800);
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try { await navigator.clipboard.writeText(text); return true; } catch (_) {}
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) {}
    document.body.removeChild(ta);
    return ok;
  }

  function cellText(el) {
    return (el.innerText || el.textContent || '').replace(/\r?\n+/g, ' ').replace(/\s+/g, ' ').trim();
  }

  function enhanceTables() {
    document.querySelectorAll('.md table').forEach((table) => {
      if (table.closest('.tbl-wrap')) return;
      const wrap = document.createElement('div');
      wrap.className = 'tbl-wrap';

      const actions = document.createElement('div');
      actions.className = 'tbl-head-actions';

      const btnMd = document.createElement('button');
      btnMd.type = 'button';
      btnMd.className = 'mini-btn';
      btnMd.textContent = 'MD';
      btnMd.title = t('copy_md_table');
      btnMd.addEventListener('click', async () => {
        const rows = Array.from(table.querySelectorAll('tr')).map((tr) =>
          Array.from(tr.children).map((c) => cellText(c).replace(/\|/g, '\\|'))
        );
        if (!rows.length) return;
        const lines = [];
        lines.push('| ' + rows[0].join(' | ') + ' |');
        lines.push('| ' + rows[0].map(() => '---').join(' | ') + ' |');
        for (let i = 1; i < rows.length; i++) lines.push('| ' + rows[i].join(' | ') + ' |');
        await copyText(lines.join('\n'));
        showToast(t('copied_md_table'));
      });

      const btnTsv = document.createElement('button');
      btnTsv.type = 'button';
      btnTsv.className = 'mini-btn';
      btnTsv.textContent = 'TSV';
      btnTsv.title = t('copy_tsv_table');
      btnTsv.addEventListener('click', async () => {
        const rows = Array.from(table.querySelectorAll('tr')).map((tr) =>
          Array.from(tr.children).map((c) => cellText(c).replace(/\t/g, ' ')).join('\t')
        );
        await copyText(rows.join('\n'));
        showToast(t('copied_tsv_table'));
      });

      actions.appendChild(btnMd);
      actions.appendChild(btnTsv);

      const card = document.createElement('div');
      card.className = 'tbl-card';
      const scroll = document.createElement('div');
      scroll.className = 'tbl-scroll';
      table.parentNode.insertBefore(wrap, table);
      scroll.appendChild(table);
      card.appendChild(scroll);
      wrap.appendChild(actions);
      wrap.appendChild(card);

      // Compute smart readable column widths so mobile never squishes text to 2-char strips
      const allRows = Array.from(table.querySelectorAll('tr'));
      const colCount = allRows.reduce((m, tr) => Math.max(m, tr.children.length), 0);
      const maxLens = new Array(colCount).fill(0);
      for (const tr of allRows) {
        Array.from(tr.children).forEach((cell, idx) => {
          const txt = cellText(cell);
          // Count CJK as ~2 units
          let w = 0;
          for (const ch of txt) w += ch.charCodeAt(0) > 255 ? 2 : 1;
          if (w > maxLens[idx]) maxLens[idx] = w;
        });
      }
      for (const tr of allRows) {
        Array.from(tr.children).forEach((cell, idx) => {
          const w = maxLens[idx];
          if (w <= 12) {
            cell.style.whiteSpace = 'nowrap';
            cell.style.minWidth = '4.5rem';
          } else if (w <= 28) {
            cell.style.minWidth = '10rem';
            cell.style.maxWidth = '18rem';
          } else {
            cell.style.minWidth = '15rem';
            cell.style.maxWidth = '24rem';
          }
        });
      }

      // Click any header cell to copy the entire column
      const headCells = Array.from(table.querySelectorAll('thead th'));
      headCells.forEach((th, colIdx) => {
        const icon = document.createElement('span');
        icon.className = 'col-copy';
        icon.innerHTML = '<svg class="icon-svg" viewBox="0 0 24 24" aria-hidden="true"><path d="M9 4.5h6v3H9zM9 6H7a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-2"/></svg>';
        th.appendChild(icon);
        th.title = t('copy_column');
        th.addEventListener('click', async () => {
          const bodyRows = Array.from(table.querySelectorAll('tbody tr'));
          const vals = bodyRows
            .map((tr) => tr.children[colIdx])
            .filter(Boolean)
            .map((td) => cellText(td))
            .filter((v) => v.length > 0);
          if (!vals.length) return;
          await copyText(vals.join('\n'));
          const targets = [th, ...bodyRows.map((tr) => tr.children[colIdx]).filter(Boolean)];
          targets.forEach((el) => el.classList.add('col-flash'));
          setTimeout(() => targets.forEach((el) => el.classList.remove('col-flash')), 450);
          const colName = cellText(th).trim();
          showToast(t('copied_column', { name: colName, count: vals.length }));
        });
      });
    });
  }

  function enhanceCodeBlocks() {
    document.querySelectorAll('.md pre').forEach((pre) => {
      if (pre.closest('.code-card') || pre.closest('details.step')) return;
      const code = pre.querySelector('code');
      let lang = '';
      if (pre.className) {
        const m = pre.className.match(/sourceCode\s+([A-Za-z0-9_+-]+)/);
        if (m) lang = m[1];
      }
      if (!lang && code && code.className) {
        const m = code.className.match(/language-([A-Za-z0-9_+-]+)/);
        if (m) lang = m[1];
      }
      const card = document.createElement('div');
      card.className = 'code-card';
      const bar = document.createElement('div');
      bar.className = 'code-bar';
      const label = document.createElement('span');
      label.textContent = lang || 'code';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'mini-btn';
      btn.textContent = t('copy');
      btn.addEventListener('click', async () => {
        await copyText(code ? code.textContent : pre.textContent);
        showToast(t('copied_code'));
      });
      bar.appendChild(label);
      bar.appendChild(btn);
      pre.parentNode.insertBefore(card, pre);
      card.appendChild(bar);
      card.appendChild(pre);
    });
  }

  // Toggle process (thinking & tool calls); remembered across sessions via localStorage
  const procBtn = document.getElementById('btn-process');
  let onProcessToggle = () => {};
  if (procBtn) {
    const setProcess = (on) => {
      document.body.classList.toggle('show-process', on);
      procBtn.classList.toggle('active', on);
      procBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
    };
    try { setProcess(localStorage.getItem('rex_md_preview_process') === '1'); } catch (_) {}
    procBtn.addEventListener('click', () => {
      const on = !document.body.classList.contains('show-process');
      document.body.classList.add('process-anim');
      setProcess(on);
      try { localStorage.setItem('rex_md_preview_process', on ? '1' : '0'); } catch (_) {}
      onProcessToggle();
    });
  }

  // Persist Single / All view mode choice
  document.querySelectorAll('.doc-actions .segmented a[data-view]').forEach((link) => {
    link.addEventListener('click', () => {
      const v = link.getAttribute('data-view');
      if (v === 'one' || v === 'all') {
        try { localStorage.setItem('rex_md_preview_view', v); } catch (_) {}
      }
    });
  });

  // Copy resume command button
  const resumeBtn = document.getElementById('btn-copy-resume');
  if (resumeBtn) {
    resumeBtn.addEventListener('click', async () => {
      const cmd = resumeBtn.getAttribute('data-cmd') || '';
      if (!cmd) return;
      await copyText(cmd);
      showToast(t('copied_resume'));
    });
  }

  // Toggle touched files list in editorial header
  const filesBtn = document.getElementById('btn-files-toggle');
  const filesPanel = document.getElementById('doc-files-panel');
  if (filesBtn && filesPanel) {
    filesBtn.addEventListener('click', () => {
      const open = filesPanel.classList.toggle('open');
      filesBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }

  // Turn list sheet (opened from the toolbar turn counter)
  const tocModal = document.getElementById('toc-modal');
  const openTocTriggers = document.querySelectorAll('#btn-pill-toc');
  const tocFilter = document.getElementById('toc-filter');
  function closeToc() {
    if (tocModal) tocModal.classList.remove('open');
  }
  if (openTocTriggers.length && tocModal) {
    openTocTriggers.forEach((trigger) => {
      trigger.addEventListener('click', () => {
        tocModal.classList.add('open');
        if (tocFilter) {
          tocFilter.value = '';
          filterRows(tocModal, '.toc-item', '');
          if (matchMedia('(pointer: fine)').matches) tocFilter.focus();
        }
      });
    });
    tocModal.addEventListener('click', (e) => { if (e.target === tocModal) closeToc(); });
    tocModal.querySelectorAll('.toc-item').forEach((el) => {
      el.addEventListener('click', () => closeToc());
    });
    if (tocFilter) {
      tocFilter.addEventListener('input', () => filterRows(tocModal, '.toc-item', tocFilter.value));
    }
  }

  // In-page search (all mode)
  const searchBar = document.getElementById('search-bar');
  const searchOpenBtn = document.getElementById('btn-search');
  const searchInput = document.getElementById('inpage-search');
  const searchCount = document.getElementById('search-count');
  const searchPrev = document.getElementById('search-prev');
  const searchNext = document.getElementById('search-next');
  const searchClose = document.getElementById('search-close');
  let searchHits = [];
  let searchPos = -1;

  function clearHighlights() {
    document.querySelectorAll('mark.rex-hit').forEach((mark) => {
      const parent = mark.parentNode;
      if (parent) {
        parent.replaceChild(document.createTextNode(mark.textContent || ''), mark);
        parent.normalize();
      }
    });
    searchHits = [];
    searchPos = -1;
    if (searchCount) searchCount.textContent = '';
  }

  function focusHit(idx) {
    if (!searchHits.length) return;
    searchHits.forEach((el) => el.classList.remove('current'));
    searchPos = ((idx % searchHits.length) + searchHits.length) % searchHits.length;
    const cur = searchHits[searchPos];
    cur.classList.add('current');
    cur.scrollIntoView({ behavior: 'smooth', block: 'center' });
    if (searchCount) searchCount.textContent = (searchPos + 1) + '/' + searchHits.length;
  }

  function runInpageSearch(query) {
    clearHighlights();
    const q = (query || '').trim();
    if (!q) return;
    const ql = q.toLowerCase();
    const roots = document.querySelectorAll('.turn .prompt-box, .turn .md');
    roots.forEach((root) => {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
      const nodes = [];
      let n;
      while ((n = walker.nextNode())) {
        if (n.nodeValue && n.nodeValue.toLowerCase().includes(ql)) nodes.push(n);
      }
      nodes.forEach((tn) => {
        const text = tn.nodeValue;
        const lower = text.toLowerCase();
        const frag = document.createDocumentFragment();
        let last = 0;
        let pos = lower.indexOf(ql, last);
        while (pos !== -1) {
          if (pos > last) frag.appendChild(document.createTextNode(text.slice(last, pos)));
          const mk = document.createElement('mark');
          mk.className = 'rex-hit';
          mk.textContent = text.slice(pos, pos + q.length);
          frag.appendChild(mk);
          searchHits.push(mk);
          last = pos + q.length;
          pos = lower.indexOf(ql, last);
        }
        if (last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
        if (tn.parentNode) tn.parentNode.replaceChild(frag, tn);
      });
    });
    if (searchHits.length) {
      focusHit(0);
    } else if (searchCount) {
      searchCount.textContent = '0/0';
    }
  }

  if (searchBar && searchInput) {
    const openSearch = () => {
      if (document.querySelector('.sheet-backdrop.open')) return;
      searchBar.classList.add('show');
      syncStuck();
      searchInput.focus();
      searchInput.select();
    };
    const closeSearch = () => {
      searchBar.classList.remove('show');
      syncStuck();
      searchInput.value = '';
      clearHighlights();
      if (searchOpenBtn) searchOpenBtn.focus({ preventScroll: true });
    };
    if (searchOpenBtn) searchOpenBtn.addEventListener('click', openSearch);
    if (searchClose) searchClose.addEventListener('click', closeSearch);
    if (searchPrev) searchPrev.addEventListener('click', () => focusHit(searchPos - 1));
    if (searchNext) searchNext.addEventListener('click', () => focusHit(searchPos + 1));
    let searchDebounce = null;
    searchInput.addEventListener('input', () => {
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(() => runInpageSearch(searchInput.value), 160);
    });
    searchInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.isComposing) {
        e.preventDefault();
        focusHit(e.shiftKey ? searchPos - 1 : searchPos + 1);
      }
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const tag = (document.activeElement && document.activeElement.tagName) || '';
        if (tag !== 'INPUT' && tag !== 'TEXTAREA') {
          e.preventDefault();
          openSearch();
        }
      }
    });
  }

  // Markdown Template Export / Copy Sheet
  const meta = window.__REX_PREVIEW__;
  const mdSheet = document.getElementById('md-sheet');
  const openMdBtn = document.getElementById('btn-copy-md');
  const mdPreviewEl = document.getElementById('md-preview');
  const mdStatsEl = document.getElementById('md-stats');
  const mdDescEl = document.getElementById('tmpl-desc');
  const mdCopyAction = document.getElementById('btn-md-copy-now');
  const mdDownloadAction = document.getElementById('btn-md-download');
  const optThinking = document.getElementById('opt-thinking');
  const optTools = document.getElementById('opt-tools');
  const optRedact = document.getElementById('opt-redact');
  const secretBadge = document.getElementById('secret-badge');
  const optRowProc = document.getElementById('opt-row-proc');

  const TMPL_DESC = {
    standard: t('tmpl_desc_standard'),
    clean: t('tmpl_desc_clean'),
    obsidian: t('tmpl_desc_obsidian'),
    handoff: t('tmpl_desc_handoff'),
  };

  if (mdSheet && openMdBtn && meta && meta.exportBaseUrl) {
    const readPref = (k) => {
      try { return localStorage.getItem(k); } catch (_) { return null; }
    };
    const writePref = (k, v) => {
      try { localStorage.setItem(k, v); } catch (_) {}
    };
    const templateDefaults = (tmpl) => {
      if (tmpl === 'clean') return { thinking: false, tools: false };
      if (tmpl === 'handoff') return { thinking: true, tools: true };
      return { thinking: true, tools: true };
    };

    let curTemplate = 'standard';
    const savedTmpl = readPref('rex_md_preview_template');
    if (savedTmpl && TMPL_DESC[savedTmpl]) curTemplate = savedTmpl;
    let curScope = meta.viewMode === 'all' ? 'all' : 'one';
    const savedScope = readPref('rex_md_preview_export_scope');
    if (savedScope === 'one' || savedScope === 'all') curScope = savedScope;
    let lastRenderedMd = '';
    let previewReady = false;
    let fetchSeq = 0;

    function restoreExportOptions() {
      const st = readPref('rex_md_preview_template');
      if (st && TMPL_DESC[st]) curTemplate = st;
      const sc = readPref('rex_md_preview_export_scope');
      curScope = (sc === 'one' || sc === 'all') ? sc : (meta.viewMode === 'all' ? 'all' : 'one');
      const defs = templateDefaults(curTemplate);
      const sTh = readPref('rex_md_preview_export_thinking');
      const sTl = readPref('rex_md_preview_export_tools');
      const sRd = readPref('rex_md_preview_export_redact');
      if (optThinking) optThinking.checked = (sTh === '1' || sTh === '0') ? (sTh === '1') : defs.thinking;
      if (optTools) optTools.checked = (sTl === '1' || sTl === '0') ? (sTl === '1') : defs.tools;
      if (optRedact) optRedact.checked = sRd === '1';
    }

    function saveExportOptions() {
      if (optThinking) writePref('rex_md_preview_export_thinking', optThinking.checked ? '1' : '0');
      if (optTools) writePref('rex_md_preview_export_tools', optTools.checked ? '1' : '0');
      if (optRedact) writePref('rex_md_preview_export_redact', optRedact.checked ? '1' : '0');
    }

    function syncTemplateControls(resetDefaults) {
      mdSheet.querySelectorAll('[data-tmpl]').forEach((btn) => {
        btn.classList.toggle('active', btn.getAttribute('data-tmpl') === curTemplate);
      });
      mdSheet.querySelectorAll('[data-scope]').forEach((btn) => {
        btn.classList.toggle('active', btn.getAttribute('data-scope') === curScope);
      });
      if (mdDescEl) mdDescEl.textContent = TMPL_DESC[curTemplate] || '';
      if (optThinking && optThinking.parentElement) {
        optThinking.parentElement.style.display = curTemplate === 'handoff' ? 'none' : '';
      }
      if (optRowProc) optRowProc.style.display = '';
      if (resetDefaults) {
        const defs = templateDefaults(curTemplate);
        if (optThinking && curTemplate !== 'handoff') optThinking.checked = defs.thinking;
        if (optTools) optTools.checked = defs.tools;
        saveExportOptions();
      }
    }

    function buildExportUrl(format, download) {
      let u = meta.exportBaseUrl
        + '&template=' + encodeURIComponent(curTemplate)
        + '&scope=' + encodeURIComponent(curScope)
        + '&thinking=' + (optThinking && optThinking.checked ? '1' : '0')
        + '&tools=' + (optTools && optTools.checked ? '1' : '0')
        + '&redact=' + (optRedact && optRedact.checked ? '1' : '0')
        + '&format=' + encodeURIComponent(format);
      if (curScope === 'one' && meta.curTurn) {
        u += '&turn=' + encodeURIComponent(String(meta.curTurn));
      }
      if (download) u += '&download=1';
      return u;
    }

    async function refreshExportPreview() {
      const seq = ++fetchSeq;
      lastRenderedMd = '';
      previewReady = false;
      if (mdCopyAction) mdCopyAction.disabled = true;
      if (mdDownloadAction) mdDownloadAction.href = buildExportUrl('md', true);
      if (secretBadge) secretBadge.classList.remove('show');
      if (mdPreviewEl) {
        if (!mdPreviewEl.textContent) {
          mdPreviewEl.innerHTML = [62, 88, 74, 40, 92, 55].map((w) => '<span class="skel" style="width:' + w + '%"></span>').join('');
        } else {
          mdPreviewEl.classList.add('busy');
        }
      }
      try {
        const r = await fetch(buildExportUrl('json', false), { cache: 'no-store' });
        if (seq !== fetchSeq) return;
        if (!r.ok) throw new Error(String(r.status));
        const d = await r.json();
        if (seq !== fetchSeq) return;
        lastRenderedMd = typeof d.markdown === 'string' ? d.markdown : '';
        previewReady = true;
        if (mdCopyAction) mdCopyAction.disabled = false;
        if (mdPreviewEl) {
          const preview = lastRenderedMd.length > 6000
            ? lastRenderedMd.slice(0, 6000) + '\n\n' + t('preview_truncated')
            : lastRenderedMd;
          mdPreviewEl.textContent = preview;
          mdPreviewEl.classList.remove('busy');
        }
        if (mdStatsEl) {
          mdStatsEl.textContent = t('preview_stats', { lines: d.lines, chars: d.chars, tokens: d.approx_tokens });
        }
        if (secretBadge) {
          if (d.secrets_found > 0) {
            secretBadge.textContent = d.redacted
              ? t('redacted_count', { count: d.secrets_found })
              : t('secrets_detected', { count: d.secrets_found });
            secretBadge.classList.add('show');
          } else {
            secretBadge.classList.remove('show');
          }
        }
      } catch (_) {
        if (seq !== fetchSeq) return;
        lastRenderedMd = '';
        previewReady = false;
        if (mdCopyAction) mdCopyAction.disabled = true;
        if (mdPreviewEl) { mdPreviewEl.textContent = ''; mdPreviewEl.classList.remove('busy'); }
        if (mdStatsEl) mdStatsEl.textContent = t('preview_failed');
      }
    }

    openMdBtn.addEventListener('click', () => {
      restoreExportOptions();
      syncTemplateControls(false);
      mdSheet.classList.add('open');
      refreshExportPreview();
    });
    const closeMd = () => mdSheet.classList.remove('open');
    mdSheet.addEventListener('click', (e) => { if (e.target === mdSheet) closeMd(); });

    mdSheet.querySelectorAll('[data-tmpl]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextTemplate = btn.getAttribute('data-tmpl') || 'standard';
        const changed = nextTemplate !== curTemplate;
        curTemplate = nextTemplate;
        writePref('rex_md_preview_template', curTemplate);
        syncTemplateControls(changed);
        refreshExportPreview();
      });
    });
    mdSheet.querySelectorAll('[data-scope]').forEach((btn) => {
      btn.addEventListener('click', () => {
        curScope = btn.getAttribute('data-scope') || 'all';
        writePref('rex_md_preview_export_scope', curScope);
        syncTemplateControls(false);
        refreshExportPreview();
      });
    });
    [optThinking, optTools, optRedact].forEach((cb) => {
      if (cb) cb.addEventListener('change', () => {
        saveExportOptions();
        refreshExportPreview();
      });
    });

    if (mdCopyAction) {
      mdCopyAction.disabled = true;
      mdCopyAction.addEventListener('click', async () => {
        if (mdCopyAction.disabled || !previewReady) return;
        await copyText(lastRenderedMd);
        const name = mdSheet.querySelector('[data-tmpl="' + curTemplate + '"]').textContent;
        showToast(t('copied_template', { name }));
        closeMd();
      });
    }
  }

  // Serial live poll for updates on session view (never overlaps slow parses)
  if (meta && meta.stateUrl) {
    const banner = document.getElementById('update-banner');
    let pollTimer = null;
    let pollInFlight = false;
    let latest = null;
    // Only announce changes the current mode would actually show after a reload
    function syncBanner() {
      if (!banner || !latest) return;
      const key = document.body.classList.contains('show-process') ? 'fullSig' : 'textSig';
      banner.classList.toggle('show', latest[key] !== meta[key]);
    }
    onProcessToggle = syncBanner;
    function schedulePoll(delay) {
      clearTimeout(pollTimer);
      pollTimer = setTimeout(pollOnce, delay);
    }
    async function pollOnce() {
      if (document.hidden || pollInFlight) return;
      pollInFlight = true;
      try {
        const r = await fetch(meta.stateUrl, { cache: 'no-store' });
        if (r.ok) {
          latest = await r.json();
          syncBanner();
        }
      } catch (_) {
      } finally {
        pollInFlight = false;
        if (!document.hidden) schedulePoll(2500);
      }
    }
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && !pollInFlight) schedulePoll(250);
    });
    schedulePoll(2500);
  }

  // Sessions drawer: the list is lifted from the /sessions page on each open
  const drawer = document.getElementById('sessions-drawer');
  const drawerBtn = document.getElementById('btn-sessions');
  if (drawer && drawerBtn) {
    const list = document.getElementById('drawer-list');
    const filter = document.getElementById('drawer-filter');
    const closeDrawer = () => drawer.classList.remove('open');
    const applyFilter = () => filterRows(list, '.sess-item', filter.value);
    let pending = null;
    // First load shows a skeleton; later refreshes swap in place only when something changed
    function loadSessions() {
      if (pending) return pending;
      if (!list.querySelector('.sess-list')) {
        list.innerHTML = '<div class="skel-list">' + '<div class="skel-row"><span class="skel"></span><span class="skel"></span></div>'.repeat(8) + '</div>';
      }
      pending = (async () => {
        try {
          const r = await fetch(drawerBtn.href, { cache: 'no-store' });
          if (!r.ok) throw new Error(String(r.status));
          const doc = new DOMParser().parseFromString(await r.text(), 'text/html');
          const fresh = doc.querySelector('.sess-list');
          if (!fresh) throw new Error('empty');
          fresh.querySelectorAll('.sess-item').forEach((el) => {
            const target = new URL(el.getAttribute('href'), location.href).searchParams.get('target');
            if (meta && target === meta.target) el.classList.add('current');
          });
          const old = list.querySelector('.sess-list');
          if (!old || old.innerHTML !== fresh.innerHTML) {
            const scroller = list.parentElement;
            const top = scroller.scrollTop;
            list.replaceChildren(fresh);
            applyFilter();
            scroller.scrollTop = top;
          }
        } catch (_) {
          if (!list.querySelector('.sess-list')) {
            const p = document.createElement('p');
            p.className = 'empty';
            p.textContent = t('sessions_load_failed');
            list.replaceChildren(p);
          }
        } finally {
          pending = null;
        }
      })();
      return pending;
    }
    setTimeout(loadSessions, 500);
    drawerBtn.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey) return;
      e.preventDefault();
      drawer.classList.add('open');
      loadSessions();
    });
    filter.addEventListener('input', applyFilter);
    drawer.addEventListener('click', (e) => { if (e.target === drawer) closeDrawer(); });
  }

  // Service status sheet; stopping needs a second tap
  const serviceSheet = document.getElementById('service-sheet');
  const serviceBtn = document.getElementById('btn-service');
  let closeService;
  if (serviceSheet && serviceBtn) {
    const token = encodeURIComponent(new URLSearchParams(location.search).get('token') || '');
    const info = document.getElementById('service-info');
    const stopBtn = document.getElementById('btn-stop-server');
    let armTimer = null;
    let armed = false;
    let stopped = false;
    const disarm = () => {
      clearTimeout(armTimer);
      armed = false;
      if (!stopped) stopBtn.textContent = t('stop_server');
    };
    const showRows = (rows) => {
      info.replaceChildren(...rows.map(([name, value]) => {
        const row = document.createElement('div');
        const dt = document.createElement('dt');
        const dd = document.createElement('dd');
        dt.textContent = name;
        if (value === null) dd.innerHTML = '<span class="skel"></span>';
        else dd.textContent = value;
        row.append(dt, dd);
        return row;
      }));
    };
    closeService = () => { serviceSheet.classList.remove('open'); disarm(); };
    serviceBtn.addEventListener('click', async () => {
      const openDrawer = document.getElementById('sessions-drawer');
      if (openDrawer) openDrawer.classList.remove('open');
      serviceSheet.classList.add('open');
      if (stopped) return;
      if (!info.children.length) {
        showRows(['svc_status', 'svc_port', 'svc_pid', 'svc_started', 'svc_idle', 'svc_version', 'svc_pandoc'].map((k) => [t(k), null]));
      }
      try {
        const r = await fetch('/api/health?passive=1&token=' + token, { cache: 'no-store' });
        if (!r.ok) throw new Error(String(r.status));
        const d = await r.json();
        const time = (s) => s ? new Date(s * 1000).toLocaleString(I18N.locale || 'en-US', { hour12: false }) : '—';
        showRows([
          [t('svc_status'), t('svc_running')],
          [t('svc_port'), String(d.port || '—')],
          [t('svc_pid'), String(d.pid || '—')],
          [t('svc_started'), time(d.started_at)],
          [t('svc_idle'), d.idle_timeout > 0 ? t('svc_idle_mins', { mins: Math.round(d.idle_timeout / 60) }) : t('svc_idle_off')],
          [t('svc_version'), String(d.script_hash || '').slice(0, 12) || '—'],
          [t('svc_pandoc'), d.pandoc || '—'],
        ]);
      } catch (_) {
        showRows([[t('svc_status'), t('svc_unreachable')]]);
      }
    });
    stopBtn.addEventListener('click', async () => {
      if (!armed) {
        armed = true;
        stopBtn.textContent = t('confirm_stop');
        armTimer = setTimeout(disarm, 4000);
        return;
      }
      disarm();
      try {
        const r = await fetch('/api/server/stop?token=' + token, { method: 'POST', headers: { 'X-Rex-Preview': '1' } });
        if (!r.ok) throw new Error(String(r.status));
        stopped = true;
        stopBtn.disabled = true;
        stopBtn.textContent = t('stopped');
        showRows([[t('svc_status'), t('stopped')]]);
      } catch (_) {
        showToast(t('stop_failed'));
      }
    });
    serviceSheet.querySelectorAll('[data-lang]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextLang = btn.getAttribute('data-lang');
        if (!nextLang) return;
        const url = new URL(location.href);
        url.searchParams.set('lang', nextLang);
        location.assign(url.toString());
      });
    });
    serviceSheet.addEventListener('click', (e) => { if (e.target === serviceSheet) closeService(); });
  }

  // Sheet gestures, following Vaul: drag from anywhere once content is at its top, the scrim
  // tracks the finger, over-drag is damped, and release keeps the finger's velocity
  function attachGestures(backdrop, panel, axis, dismiss) {
    const scrim = document.createElement('div');
    scrim.className = 'scrim';
    backdrop.prepend(scrim);
    // The page behind must not scroll along with touches or wheel on the dimmed area
    ['touchmove', 'wheel'].forEach((type) => backdrop.addEventListener(type, (e) => {
      if (e.target === backdrop) e.preventDefault();
    }, { passive: false }));

    let drag = null;
    let timer = null;
    const size = () => (axis === 'x' ? panel.offsetWidth : panel.offsetHeight);
    // Distance travelled towards the closed position
    const travelled = () => {
      const value = getComputedStyle(panel).transform;
      if (value === 'none') return 0;
      const m = new DOMMatrixReadOnly(value);
      return axis === 'x' ? -m.m41 : m.m42;
    };
    const place = (d) => {
      const shown = d >= 0 ? d : -Math.max(0, 8 * (Math.log(1 - d) - 2));
      panel.style.transform = axis === 'x' ? 'translate3d(' + -shown + 'px,0,0)' : 'translate3d(0,' + shown + 'px,0)';
      scrim.style.opacity = String(1 - Math.min(1, Math.max(0, d / drag.size)));
    };
    const scrollers = (from) => {
      const found = [];
      for (let el = from; el && el !== panel; el = el.parentElement) {
        if (el.scrollHeight > el.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(el).overflowY)) found.push(el);
      }
      return found;
    };

    panel.addEventListener('touchstart', (e) => {
      if (e.touches.length !== 1 || !backdrop.classList.contains('open')) return;
      const touch = e.touches[0];
      clearTimeout(timer);
      drag = { x: touch.clientX, y: touch.clientY, target: e.target, size: size(), base: travelled(), mode: null, samples: [] };
      // Catch a panel that is still settling instead of letting it jump
      if (Math.abs(drag.base) > 1) {
        panel.style.transition = scrim.style.transition = 'none';
        place(drag.base);
        drag.mode = 'drag';
      }
    }, { passive: true });

    panel.addEventListener('touchmove', (e) => {
      if (!drag) return;
      const dx = e.touches[0].clientX - drag.x;
      const dy = e.touches[0].clientY - drag.y;
      const along = axis === 'x' ? -dx : dy;
      if (!drag.mode) {
        if (!dx && !dy) return;
        const cross = axis === 'x' ? dy : dx;
        const atTop = axis === 'x' || scrollers(drag.target).every((el) => el.scrollTop <= 0);
        drag.mode = Math.abs(along) >= Math.abs(cross) && along > 0 && atTop ? 'drag' : 'scroll';
        if (drag.mode === 'drag') panel.style.transition = scrim.style.transition = 'none';
      }
      if (drag.mode === 'scroll') {
        if (!scrollers(drag.target).length && drag.target.tagName !== 'INPUT' && e.cancelable) e.preventDefault();
        return;
      }
      if (e.cancelable) e.preventDefault();
      const d = drag.base + along;
      place(d);
      drag.samples.push({ d, t: e.timeStamp });
      while (drag.samples.length > 2 && e.timeStamp - drag.samples[0].t > 80) drag.samples.shift();
    }, { passive: false });

    const release = (e) => {
      if (!drag || drag.mode !== 'drag') { drag = null; return; }
      const first = drag.samples[0];
      const last = drag.samples[drag.samples.length - 1];
      const moving = last && e.timeStamp - last.t < 80 && last.t > first.t;
      const velocity = moving ? (last.d - first.d) / (last.t - first.t) : 0;
      const d = last ? last.d : drag.base;
      const close = !!last && ((velocity > 0.4 && d > 24) || (velocity > -0.4 && d > drag.size * 0.25));
      const remaining = close ? drag.size - d : Math.abs(d);
      // The curve starts at slope 2.25, so this duration continues at the finger's speed
      const ms = Math.abs(velocity) > 0.05 ? Math.min(500, Math.max(220, 2.25 * remaining / Math.abs(velocity))) : 500;
      panel.style.transition = scrim.style.transition = '';
      panel.style.transitionDuration = scrim.style.transitionDuration = ms + 'ms';
      panel.style.transform = scrim.style.opacity = '';
      if (close) dismiss();
      timer = setTimeout(() => { panel.style.transitionDuration = scrim.style.transitionDuration = ''; }, ms);
      drag = null;
    };
    panel.addEventListener('touchend', release);
    panel.addEventListener('touchcancel', release);
  }
  document.querySelectorAll('.sheet-backdrop').forEach((backdrop) => {
    const panel = backdrop.querySelector('.sheet, .drawer');
    if (!panel) return;
    const dismiss = backdrop.id === 'service-sheet' && closeService
      ? closeService
      : () => backdrop.classList.remove('open');
    attachGestures(backdrop, panel, panel.classList.contains('drawer') ? 'x' : 'y', dismiss);
  });

  // Escape closes the topmost layer; open panels take focus and hand it back
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.isComposing) return;
    const layer = Array.from(document.querySelectorAll('.sheet-backdrop.open')).pop();
    if (layer) {
      if (layer.id === 'service-sheet' && closeService) closeService();
      else layer.classList.remove('open');
      return;
    }
    const cancel = document.querySelector('.search-bar.show #search-close');
    if (cancel) cancel.click();
  });
  const behind = document.querySelectorAll('.pill-dock, main.container');
  let underlay = null;
  function syncUnderlay() {
    const top = Array.from(document.querySelectorAll('.sheet-backdrop.open')).pop();
    if (!top) {
      if (underlay) underlay.remove();
      underlay = null;
      return;
    }
    if (!underlay) {
      underlay = document.createElement('div');
      document.body.appendChild(underlay);
    }
    underlay.className = 'underlay ' + (top.classList.contains('drawer-backdrop') ? 'drawer-under' : 'sheet-under');
    underlay.style.top = window.scrollY + window.innerHeight + 'px';
  }
  // The keyboard can move or resize the viewport while a panel is open
  window.addEventListener('scroll', syncUnderlay, { passive: true });
  window.addEventListener('resize', syncUnderlay);
  let returnFocus = null;
  let lastOutside = null;
  document.addEventListener('focusin', (e) => {
    if (!e.target.closest('.sheet-backdrop')) lastOutside = e.target;
  });
  document.querySelectorAll('.sheet-backdrop').forEach((backdrop) => {
    const panel = backdrop.querySelector('.sheet, .drawer');
    let wasOpen = false;
    new MutationObserver(() => {
      const open = backdrop.classList.contains('open');
      if (open === wasOpen) return;
      wasOpen = open;
      const anyOpen = !!document.querySelector('.sheet-backdrop.open');
      behind.forEach((el) => { el.inert = anyOpen; });
      syncUnderlay();
      if (open) {
        if (!returnFocus) returnFocus = lastOutside;
        if (!panel.contains(document.activeElement)) {
          panel.tabIndex = -1;
          panel.focus({ preventScroll: true });
        }
      } else if (!anyOpen && returnFocus) {
        returnFocus.focus({ preventScroll: true });
        returnFocus = null;
      }
    }).observe(backdrop, { attributes: true, attributeFilter: ['class'] });
  });

  // Scroll edges, as on iOS: content fades only on the side that has more to reveal
  document.querySelectorAll('.sheet-body').forEach((body) => {
    const sync = () => {
      const below = body.scrollHeight - body.clientHeight - body.scrollTop;
      body.style.setProperty('--fade-t', Math.max(0, Math.min(22, body.scrollTop)) + 'px');
      body.style.setProperty('--fade-b', Math.max(0, Math.min(28, below)) + 'px');
    };
    body.addEventListener('scroll', sync, { passive: true });
    new ResizeObserver(sync).observe(body);
    new MutationObserver(sync).observe(body, { childList: true, subtree: true });
  });

  // Slow navigations (large sessions) show a skeleton rather than a frozen page
  let skelTimer = null;
  const clearPageSkeleton = () => {
    clearTimeout(skelTimer);
    document.querySelectorAll('.page-skel').forEach((el) => el.remove());
  };
  window.addEventListener('pageshow', clearPageSkeleton);
  document.addEventListener('click', (e) => {
    if (e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.shiftKey) return;
    const link = e.target.closest('a[href]');
    if (!link || link.hasAttribute('download') || link.target) return;
    const url = new URL(link.href, location.href);
    if (url.origin !== location.origin || (url.pathname !== '/view' && url.pathname !== '/sessions')) return;
    if (url.pathname === location.pathname && url.search === location.search && url.hash) return;
    document.querySelectorAll('.sheet-backdrop.open').forEach((el) => el.classList.remove('open'));
    clearPageSkeleton();
    skelTimer = setTimeout(() => {
      const skel = document.createElement('div');
      skel.className = 'page-skel';
      skel.setAttribute('aria-label', t('loading'));
      skel.innerHTML = [30, 72, 40, 100, 94, 98, 60, 100, 88, 45].map((w) => '<span class="skel" style="width:' + w + '%"></span>').join('');
      document.body.appendChild(skel);
    }, 180);
  });

  // Sessions filter
  const filterInput = document.getElementById('sess-filter');
  if (filterInput) {
    filterInput.addEventListener('input', () => filterRows(document, '.sess-item', filterInput.value));
  }

  enhanceTables();
  enhanceCodeBlocks();
})();
"""


def _content_sigs(turns: List[Dict[str, Any]]) -> Dict[str, str]:
    """Fingerprints of what each view mode shows: textSig without process, fullSig with it."""
    text = [[t.get("prompt"), t.get("replies")] for t in turns]
    process = [[t.get("thinking"), t.get("tools")] for t in turns]
    text_sig = _sha16(json.dumps(text, ensure_ascii=False, default=str))
    full_sig = _sha16(text_sig + json.dumps(process, ensure_ascii=False, default=str))
    return {"textSig": text_sig, "fullSig": full_sig}


def _render_diff_html(diff_text: str) -> str:
    rows: List[str] = []
    for line in diff_text.splitlines():
        esc = html.escape(line) if line else " "
        if line.startswith(("+++ ", "--- ", "*** ")):
            cls = "diff-line diff-hdr"
        elif line.startswith("@@"):
            cls = "diff-line diff-hunk"
        elif line.startswith("+"):
            cls = "diff-line diff-add"
        elif line.startswith("-"):
            cls = "diff-line diff-del"
        else:
            cls = "diff-line"
        rows.append(f'<span class="{cls}">{esc}</span>')
    return '<div class="diff-view">' + "".join(rows) + "</div>"


def _render_tool_html(tl: Dict[str, Any], lang: str = "en") -> str:
    cat = str(tl.get("category") or "tool")
    name = str(tl.get("name") or "tool")
    summary = str(tl.get("summary") or "").strip()
    status = str(tl.get("status") or "ok")
    out_lines = int(tl.get("output_lines") or 0)
    is_err = status == "error"

    cls = f"step tool-{re.sub(r'[^a-z]', '', cat) or 'tool'}"
    if is_err:
        cls += " step-error"

    if is_err:
        stat_text = _tr(lang, "status_failed_lines", lines=out_lines) if out_lines else _tr(lang, "status_failed")
    elif status == "pending":
        stat_text = _tr(lang, "status_pending")
    else:
        stat_text = _tr(lang, "status_lines", lines=out_lines) if out_lines else _tr(lang, "status_done")
    stat_cls = "step-stat err" if is_err else "step-stat"

    cat_key = f"cat_{re.sub(r'[^a-z]', '', cat) or 'tool'}"
    cat_label = _tr(lang, cat_key) if cat_key in _I18N["en"] else cat
    arg_html = f'<span class="step-arg">{html.escape(summary)}</span>' if summary else '<span class="step-arg"></span>'
    head = (
        f'<summary>'
        f'<span class="step-cat">{html.escape(cat_label)}</span>'
        f'<span class="step-name">{html.escape(name)}</span>'
        f'{arg_html}'
        f'<span class="{stat_cls}">{html.escape(stat_text)}</span>'
        f'</summary>'
    )

    sections: List[str] = []
    diff = str(tl.get("diff") or "").strip()
    inp = str(tl.get("input") or "").strip()
    out = str(tl.get("output") or "").strip()
    if diff:
        sections.append(f'<div class="step-section-label">{html.escape(_tr(lang, "step_diff"))}</div>' + _render_diff_html(diff))
    elif inp:
        sections.append(f'<div class="step-section-label">{html.escape(_tr(lang, "step_input"))}</div><pre>' + html.escape(inp) + "</pre>")
    if out:
        sections.append(f'<div class="step-section-label">{html.escape(_tr(lang, "step_output"))}</div><pre>' + html.escape(out) + "</pre>")
    if not sections and tl.get("body"):
        sections.append("<pre>" + html.escape(str(tl["body"])) + "</pre>")
    return f'<details class="{cls}">{head}{"".join(sections)}</details>'


def _render_turn_html(turn: Dict[str, Any], idx: int, total: int, show_divider: bool, lang: str = "en") -> Tuple[str, str]:
    parts: List[str] = []
    raw_md_parts: List[str] = []
    turn_label = _tr(lang, "turn_label", idx=idx)
    if show_divider and not turn.get("prompt"):
        stamp = f" · {turn['timestamp']}" if turn.get("timestamp") else ""
        parts.append(f'<div class="turn-divider">{html.escape(turn_label + stamp)}</div>')

    if turn.get("prompt"):
        stamp_note = f" · {turn['timestamp']}" if turn.get("timestamp") else ""
        turn_note = f"{turn_label}{stamp_note}"
        parts.append(
            '<div class="prompt-box">'
            f'<div class="prompt-label">{html.escape(turn_note)}</div>'
            '<div class="prompt-inner">'
            + html.escape(turn["prompt"])
            + "</div></div>"
        )
        raw_md_parts.append("> " + "\n> ".join(turn["prompt"].splitlines()))

    # Thinking & paired tools (hidden unless toggled via topbar process button)
    proc_items: List[str] = []
    for th in turn.get("thinking") or []:
        proc_items.append(
            '<details class="step step-thinking"><summary>'
            f'<span class="step-cat">{html.escape(_tr(lang, "cat_think"))}</span>'
            f'<span class="step-name">{html.escape(_tr(lang, "thinking_label"))}</span>'
            '<span class="step-arg"></span>'
            "</summary><pre>"
            + html.escape(th)
            + "</pre></details>"
        )
    for tl in turn.get("tools") or []:
        proc_items.append(_render_tool_html(tl, lang=lang))
    if proc_items:
        parts.append('<div class="process-block">' + "".join(proc_items) + "</div>")

    reply_md = "\n\n".join(turn.get("replies") or [])
    if reply_md:
        parts.append('<div class="md">' + _render_markdown(reply_md) + "</div>")
        raw_md_parts.append(reply_md)
    else:
        parts.append(f'<div class="md"><p class="empty"><em>{html.escape(_tr(lang, "empty_reply"))}</em></p></div>')

    return f'<section class="turn" id="turn-{idx}">' + "".join(parts) + "</section>", "\n\n".join(raw_md_parts)


def _render_session_header_html(meta: Dict[str, Any], total: int, view_mode: str, link_fn: Any, lang: str = "en") -> str:
    title = str(meta.get("title") or meta.get("agent") or "Session")
    agent = str(meta.get("agent") or "agent")

    # Quiet monospace breadcrumb: ● agy / workspace · branch · model
    crumb_bits: List[str] = []
    if meta.get("cwd"):
        cwd = str(meta["cwd"])
        short_cwd = cwd.rstrip("/").split("/")[-1] or cwd
        crumb_bits.append(f'<span title="{html.escape(cwd)}">{html.escape(agent)} / {html.escape(short_cwd)}</span>')
    else:
        crumb_bits.append(f"<span>{html.escape(agent)}</span>")
    if meta.get("git_branch"):
        crumb_bits.append(f'<span>{html.escape(str(meta["git_branch"]))}</span>')
    if meta.get("model"):
        crumb_bits.append(f'<span>{html.escape(str(meta["model"]))}</span>')
    crumb_html = '<div class="doc-crumb"><span class="doc-dot"></span>' + ' <span class="doc-sep">·</span> '.join(crumb_bits) + "</div>"

    # Left metadata stats
    left_bits: List[str] = []
    tool_n = int(meta.get("tool_call_count") or 0)
    err_n = int(meta.get("error_count") or 0)
    if tool_n:
        left_bits.append(f'<span>{html.escape(_tr(lang, "tools_count", count=tool_n))}</span>')
    if err_n:
        left_bits.append(f'<span class="doc-err">{html.escape(_tr(lang, "errors_count", count=err_n))}</span>')

    files = meta.get("files_touched") or []
    files_panel_html = ""
    if files:
        left_bits.append(
            f'<button type="button" class="ghost-link" id="btn-files-toggle" aria-expanded="false">'
            f'{html.escape(_tr(lang, "files_count", count=len(files)))}{_icon("down")}</button>'
        )
        items_li = "".join(f"<li>{html.escape(fp)}</li>" for fp in files[:30])
        files_panel_html = f'<div class="doc-files-panel" id="doc-files-panel"><ul>{items_li}</ul></div>'

    # View switcher (segmented control) and secondary actions
    one_cls, all_cls = ("", "active") if view_mode == "all" else ("active", "")
    actions: List[str] = [
        f'<div class="segmented" role="group" aria-label="{html.escape(_tr(lang, "display_scope"))}">'
        f'<a class="{one_cls}" data-view="one" href="{link_fn("one")}">{html.escape(_tr(lang, "view_single"))}</a>'
        f'<a class="{all_cls}" data-view="all" href="{link_fn("all")}">{html.escape(_tr(lang, "view_all"))}</a>'
        "</div>"
    ]
    if view_mode == "all":
        actions.append(f'<button type="button" class="chip" id="btn-search">{_icon("search")}{html.escape(_tr(lang, "search_label"))}</button>')

    stats_html = ' <span class="doc-sep">·</span> '.join(left_bits)

    return (
        '<header class="doc-header">'
        f"{crumb_html}"
        f'<h1 class="doc-title">{html.escape(title)}</h1>'
        f'<div class="doc-meta-row">{stats_html}</div>'
        f"{files_panel_html}"
        f'<div class="doc-actions">{"".join(actions)}</div>'
        "</header>"
    )


def _render_toc_modal_html(turns: List[Dict[str, Any]], cur_idx: int, view_mode: str, link_fn: Any, lang: str = "en") -> str:
    if len(turns) <= 1:
        return ""
    rows: List[str] = []
    for i, t in enumerate(turns, 1):
        prompt = (t.get("prompt") or _tr(lang, "no_input")).splitlines()[0].strip()
        excerpt = prompt[:76] + ("…" if len(prompt) > 76 else "")
        stamp = str(t.get("timestamp") or "")
        t_cnt = len(t.get("tools") or [])
        meta_bits = [b for b in (stamp, _tr(lang, "tools_count", count=t_cnt) if t_cnt else "") if b]
        href = f"#turn-{i}" if view_mode == "all" else link_fn("one", i)
        cls = "toc-item current" if (view_mode != "all" and i == cur_idx) else "toc-item"
        search_val = f"turn {i} {prompt} {stamp}"
        rows.append(
            f'<a class="{cls}" href="{href}" data-search="{html.escape(search_val)}">'
            f'<span class="toc-num">#{i}</span>'
            f'<span class="toc-text">{html.escape(excerpt)}</span>'
            f'<span class="toc-meta">{html.escape(" · ".join(meta_bits))}</span>'
            "</a>"
        )
    return (
        '<div class="sheet-backdrop" id="toc-modal">'
        f'<div class="sheet" role="dialog" aria-modal="true" aria-label="{html.escape(_tr(lang, "toc_title"))}">'
        '<div class="sheet-head">'
        f'<span class="sheet-title">{html.escape(_tr(lang, "toc_heading", count=len(turns)))}</span>'
        "</div>"
        f'<div class="sheet-search"><input class="search-input" id="toc-filter" type="search" placeholder="{html.escape(_tr(lang, "toc_placeholder"))}"></div>'
        '<div class="sheet-body">'
        f'<div class="toc-list">{"".join(rows)}</div>'
        "</div>"
        "</div>"
        "</div>"
    )


def _render_md_sheet_html(total: int, resume_cmd: str = "", lang: str = "en") -> str:
    if total == 0:
        return ""
    resume_html = ""
    if resume_cmd:
        resume_html = (
            f'<button type="button" class="action-row" id="btn-copy-resume" '
            f'data-cmd="{html.escape(resume_cmd)}" title="{html.escape(resume_cmd)}">'
            f'<span>{html.escape(_tr(lang, "copy_resume"))}</span>{_icon("clipboard")}</button>'
        )
    return (
        '<div class="sheet-backdrop" id="md-sheet">'
        f'<div class="sheet" role="dialog" aria-modal="true" aria-label="{html.escape(_tr(lang, "share"))}">'
        '<div class="sheet-head">'
        f'<span class="sheet-title">{html.escape(_tr(lang, "share"))}</span>'
        "</div>"
        '<div class="sheet-body">'
        f'<div class="segmented" role="group" aria-label="{html.escape(_tr(lang, "template_group"))}">'
        f'<button type="button" class="active" data-tmpl="standard">{html.escape(_tr(lang, "tmpl_standard"))}</button>'
        f'<button type="button" data-tmpl="clean">{html.escape(_tr(lang, "tmpl_clean"))}</button>'
        f'<button type="button" data-tmpl="obsidian">{html.escape(_tr(lang, "tmpl_obsidian"))}</button>'
        f'<button type="button" data-tmpl="handoff">{html.escape(_tr(lang, "tmpl_handoff"))}</button>'
        "</div>"
        '<p class="tmpl-desc" id="tmpl-desc"></p>'
        f'<div class="segmented" role="group" aria-label="{html.escape(_tr(lang, "scope_group"))}">'
        f'<button type="button" data-scope="one">{html.escape(_tr(lang, "scope_one"))}</button>'
        f'<button type="button" data-scope="all">{html.escape(_tr(lang, "scope_all"))}</button>'
        "</div>"
        '<div class="opt-row">'
        '<span id="opt-row-proc">'
        f'<label>{html.escape(_tr(lang, "opt_thinking"))}<input type="checkbox" id="opt-thinking" checked></label>'
        f'<label>{html.escape(_tr(lang, "opt_tools"))}<input type="checkbox" id="opt-tools" checked></label>'
        "</span>"
        f'<label>{html.escape(_tr(lang, "opt_redact"))}<input type="checkbox" id="opt-redact"></label>'
        "</div>"
        '<span class="secret-badge" id="secret-badge"></span>'
        f'<div class="preview-stats"><span>{html.escape(_tr(lang, "preview_label"))}</span><span id="md-stats"></span></div>'
        '<pre class="md-preview-box" id="md-preview"></pre>'
        f"{resume_html}"
        "</div>"
        '<div class="sheet-foot">'
        f'<a class="btn-secondary" id="btn-md-download" href="#" download>{html.escape(_tr(lang, "download_md"))}</a>'
        f'<button type="button" class="btn-primary" id="btn-md-copy-now">{html.escape(_tr(lang, "copy"))}</button>'
        "</div>"
        "</div>"
        "</div>"
    )


def _render_service_sheet_html(lang: str = "en") -> str:
    en_cls = "active" if lang == "en" else ""
    zh_cls = "active" if lang == "zh-CN" else ""
    return (
        '<div class="sheet-backdrop" id="service-sheet">'
        f'<div class="sheet" role="dialog" aria-modal="true" aria-label="{html.escape(_tr(lang, "service_status"))}">'
        f'<div class="sheet-head"><span class="sheet-title">{html.escape(_tr(lang, "service_status"))}</span>'
        '</div>'
        '<div class="sheet-body">'
        '<dl class="info-list" id="service-info"></dl>'
        f'<div class="lang-row"><span>{html.escape(_tr(lang, "lang_label"))}</span>'
        f'<div class="segmented" role="group" aria-label="{html.escape(_tr(lang, "lang_label"))}">'
        f'<button type="button" class="{en_cls}" data-lang="en">English</button>'
        f'<button type="button" class="{zh_cls}" data-lang="zh-CN">中文</button>'
        '</div></div>'
        f'<button type="button" class="action-row danger" id="btn-stop-server">{html.escape(_tr(lang, "stop_server"))}</button>'
        f'<p class="tmpl-desc">{html.escape(_tr(lang, "stop_hint"))}</p>'
        "</div></div></div>"
    )


def _build_session_page(
    token: str,
    agent: str,
    target: str,
    view_mode: str,
    turn_param: Optional[int],
    *,
    view_is_auto: bool = False,
    lang: str = "en",
    nonce: str = "",
) -> str:
    turns, meta = _load_session_full(agent, target)
    title = str(meta.get("title") or "")
    mtime = float(meta.get("mtime") or 0.0)
    total = len(turns)
    tok_q = urllib.parse.quote(token)
    tgt_q = urllib.parse.quote(target)
    ag_q = urllib.parse.quote(agent)
    nonce_attr = f' nonce="{html.escape(nonce, quote=True)}"' if nonce else ""

    view_mode = "all" if view_mode == "all" else "one"

    def link(v: str, t: Optional[int] = None) -> str:
        safe_v = "all" if v == "all" else "one"
        u = f"/view?token={tok_q}&agent={ag_q}&target={tgt_q}&view={safe_v}"
        if t is not None:
            u += f"&turn={int(t)}"
        return u

    if total == 0:
        body_html = f'<p class="empty">{html.escape(_tr(lang, "no_messages"))}</p>'
        cur_idx = 0
    elif view_mode == "all":
        chunks = []
        for i, t in enumerate(turns, 1):
            h, _ = _render_turn_html(t, i, total, show_divider=True, lang=lang)
            chunks.append(h)
        body_html = "".join(chunks)
        cur_idx = total
    else:
        cur_idx = total if turn_param is None else max(1, min(total, turn_param))
        body_html, _ = _render_turn_html(turns[cur_idx - 1], cur_idx, total, show_divider=False, lang=lang)

    prev_cls = "" if cur_idx > 1 else " disabled"
    next_cls = "" if cur_idx < total else " disabled"
    turn_nav_html = ""
    if total > 0:
        count_text = _tr(lang, "turn_count_all", count=total) if view_mode == "all" else f"{cur_idx} / {total}"
        count_el = (
            f'<button type="button" class="pill-count" id="btn-pill-toc" title="{html.escape(_tr(lang, "toc_title"))}">{html.escape(count_text)}{_icon("down")}</button>'
            if total > 1 else f'<span class="pill-count">{html.escape(count_text)}</span>'
        )
        prev_el = next_el = ""
        if view_mode != "all":
            prev_el = f'<a class="pill-btn{prev_cls}" href="{link("one", max(1, cur_idx - 1))}" aria-label="{html.escape(_tr(lang, "prev_turn"))}">{_icon("left")}</a>'
            next_el = f'<a class="pill-btn{next_cls}" href="{link("one", min(total, cur_idx + 1))}" aria-label="{html.escape(_tr(lang, "next_turn"))}">{_icon("right")}</a>'
        turn_nav_html = f'<div class="tb-group tb-center">{prev_el}{count_el}{next_el}</div>'

    state_url = f"/api/state?token={tok_q}&agent={ag_q}&target={tgt_q}"
    export_base_url = f"/api/export.md?token={tok_q}&agent={ag_q}&target={tgt_q}"
    sessions_href = f"/sessions?token={tok_q}"
    meta_json = json.dumps({
        "mtime": mtime,
        "turnCount": total,
        "stateUrl": state_url,
        "exportBaseUrl": export_base_url,
        "viewMode": view_mode,
        "curTurn": cur_idx,
        **_content_sigs(turns),
        "target": target,
    }).replace("</", "<\\/")

    early_script = "try { if (localStorage.getItem('rex_md_preview_process') === '1') document.body.classList.add('show-process'); } catch (_) {}"
    if view_is_auto:
        early_script += (
            " try { if (localStorage.getItem('rex_md_preview_view') === 'all') {"
            " const u = new URL(location.href); u.searchParams.set('view', 'all'); location.replace(u.toString());"
            " } } catch (_) {}"
        )

    header_card_html = _render_session_header_html(meta, total, view_mode, link, lang=lang) if total > 0 else ""
    search_bar_html = ""
    if view_mode == "all" and total > 0:
        search_bar_html = (
            '<div class="search-bar" id="search-bar">'
            '<div class="tb-group search-field">'
            f'<input id="inpage-search" type="search" placeholder="{html.escape(_tr(lang, "search_inpage_placeholder"))}" autocomplete="off">'
            '<span class="search-count" id="search-count"></span></div>'
            '<div class="tb-group">'
            f'<button type="button" class="pill-btn" id="search-prev" aria-label="{html.escape(_tr(lang, "search_prev"))}">{_icon("up")}</button>'
            f'<button type="button" class="pill-btn" id="search-next" aria-label="{html.escape(_tr(lang, "search_next"))}">{_icon("down")}</button></div>'
            f'<button type="button" class="tb-group search-cancel" id="search-close">{html.escape(_tr(lang, "cancel"))}</button>'
            "</div>"
        )
    toc_modal_html = _render_toc_modal_html(turns, cur_idx, view_mode, link, lang=lang)
    md_sheet_html = _render_md_sheet_html(total, str(meta.get("resume_command") or "").strip(), lang=lang)

    return f"""<!doctype html>
<html lang="{html.escape(_tr(lang, "html_lang"))}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>{html.escape(agent)} · {html.escape(title)}</title>
<style>{PAGE_CSS}</style>
</head>
<body>
<script{nonce_attr}>{early_script}</script>
<nav class="pill-dock" aria-label="{html.escape(_tr(lang, "session_toolbar"))}">
  <div class="pill-island">
    <div class="tb-group tb-lead"><a class="pill-btn" id="btn-sessions" href="{sessions_href}" title="{html.escape(_tr(lang, "all_sessions"))}" aria-label="{html.escape(_tr(lang, "all_sessions"))}">{_icon("list")}</a></div>
    {turn_nav_html}
    <div class="tb-group tb-trail">
      <button type="button" class="pill-btn" id="btn-process" title="{html.escape(_tr(lang, "toggle_process"))}" aria-label="{html.escape(_tr(lang, "toggle_process"))}" aria-pressed="false">{_icon("process")}</button>
      <button type="button" class="pill-btn" id="btn-copy-md" title="{html.escape(_tr(lang, "share"))}" aria-label="{html.escape(_tr(lang, "share"))}">{_icon("share")}</button>
    </div>
  </div>
</nav>
<main class="container">
  <div class="update-banner" id="update-banner">
    <span>{html.escape(_tr(lang, "new_content"))}</span>
    <a class="btn" href="{html.escape(link(view_mode), quote=True)}">{html.escape(_tr(lang, "refresh_view"))}</a>
  </div>
  {header_card_html}
  {search_bar_html}
  {body_html}
</main>
<div class="sheet-backdrop drawer-backdrop" id="sessions-drawer">
  <aside class="drawer" role="dialog" aria-modal="true" aria-label="{html.escape(_tr(lang, "sessions_list_label"))}">
    <div class="sheet-head"><div class="tb-group"><button type="button" class="pill-btn" id="btn-service" title="{html.escape(_tr(lang, "service_status"))}" aria-label="{html.escape(_tr(lang, "service_status"))}">{_icon("info")}</button></div><span class="sheet-title">{html.escape(_tr(lang, "sessions_title"))}</span></div>
    <div class="sheet-search"><input class="search-input" id="drawer-filter" type="search" placeholder="{html.escape(_tr(lang, "sessions_filter_placeholder"))}" autocomplete="off"></div>
    <div class="sheet-body">
      <div id="drawer-list"></div>
    </div>
  </aside>
</div>
{toc_modal_html}
{md_sheet_html}
{_render_service_sheet_html(lang=lang)}
<div id="toast" role="status" aria-live="polite"></div>
<script{nonce_attr}>window.__REX_PREVIEW__ = {meta_json}; window.__REX_I18N__ = {_js_i18n_json(lang)};</script>
<script{nonce_attr}>{PAGE_JS}</script>
</body>
</html>"""


def _build_sessions_page(token: str, *, lang: str = "en", nonce: str = "") -> str:
    items = _discover_recent_sessions(limit=50)
    tok_q = urllib.parse.quote(token)
    nonce_attr = f' nonce="{html.escape(nonce, quote=True)}"' if nonce else ""
    rows = []
    for it in items:
        href = (
            f"/view?token={tok_q}&agent={urllib.parse.quote(it['agent'])}"
            f"&target={urllib.parse.quote(it['target'])}&view=auto"
        )
        search = f"{it['agent']} {it['title']} {it.get('cwd', '')} {it['sid']}"
        rows.append(
            f'<a class="sess-item" href="{href}" data-search="{html.escape(search)}">'
            f'<div class="sess-meta"><span class="badge">{html.escape(it["agent"])}</span>'
            f'<span>{html.escape(it["time_label"])}</span>'
            f'<span>{html.escape(it["sid"][-8:])}</span></div>'
            f'<div class="sess-title">{html.escape(it["title"])}</div>'
            f'{_icon("right")}'
            "</a>"
        )
    list_html = "".join(rows) if rows else f'<p class="empty">{html.escape(_tr(lang, "no_recent_sessions"))}</p>'
    return f"""<!doctype html>
<html lang="{html.escape(_tr(lang, "html_lang"))}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>Rex Markdown Preview · {html.escape(_tr(lang, "sessions_title"))}</title>
<style>{PAGE_CSS}</style>
</head>
<body>
<nav class="pill-dock" aria-label="{html.escape(_tr(lang, "sessions_toolbar"))}">
  <div class="pill-island">
    <div class="tb-group tb-center"><span class="pill-label">{html.escape(_tr(lang, "sessions_pill", count=len(items)))}</span></div>
    <div class="tb-group tb-trail"><button type="button" class="pill-btn" id="btn-service" title="{html.escape(_tr(lang, "service_status"))}" aria-label="{html.escape(_tr(lang, "service_status"))}">{_icon("info")}</button><a class="pill-btn" href="/sessions?token={tok_q}" title="{html.escape(_tr(lang, "refresh"))}" aria-label="{html.escape(_tr(lang, "refresh"))}">{_icon("refresh")}</a></div>
  </div>
</nav>
<main class="container">
  <h1 class="page-title">{html.escape(_tr(lang, "sessions_title"))}</h1>
  <input class="search-input" id="sess-filter" type="search" placeholder="{html.escape(_tr(lang, "sessions_search_placeholder"))}" autocomplete="off">
  <div class="sess-list">{list_html}</div>
</main>
{_render_service_sheet_html(lang=lang)}
<div id="toast" role="status" aria-live="polite"></div>
<script{nonce_attr}>window.__REX_I18N__ = {_js_i18n_json(lang)};</script>
<script{nonce_attr}>{PAGE_JS}</script>
</body>
</html>"""


def _make_handler(expected_token: str, runtime: Optional[Dict[str, Any]] = None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            if runtime and runtime.get("foreground"):
                sys.stderr.write(f"[rex-md-preview] {self.address_string()} - {fmt % args}\n")
                sys.stderr.flush()

        def _send(
            self,
            code: int,
            body: bytes,
            ctype: str,
            extra_headers: Optional[Dict[str, str]] = None,
            csp_nonce: Optional[str] = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if csp_nonce:
                csp = (
                    "default-src 'none'; "
                    f"script-src 'nonce-{csp_nonce}'; "
                    "style-src 'unsafe-inline'; "
                    "img-src 'self' data:; "
                    "connect-src 'self'; "
                    "font-src 'self' data:; "
                    "base-uri 'none'; "
                    "form-action 'none'; "
                    "frame-ancestors 'none'"
                )
                self.send_header("Content-Security-Policy", csp)
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            try:
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                return

        def _resolve_lang(self, qs: Dict[str, List[str]]) -> Tuple[str, Optional[str]]:
            explicit = _normalize_lang((qs.get("lang") or [""])[0])
            if explicit:
                return explicit, f"{_LANG_COOKIE}={explicit}; Path=/; Max-Age=31536000; SameSite=Lax"
            cookie_hdr = self.headers.get("Cookie") or ""
            if cookie_hdr:
                jar = SimpleCookie()
                try:
                    jar.load(cookie_hdr)
                    morsel = jar.get(_LANG_COOKIE)
                    if morsel:
                        saved = _normalize_lang(morsel.value)
                        if saved:
                            return saved, None
                except Exception:
                    pass
            fallback = (runtime.get("lang") if runtime else None) or _default_lang()
            return fallback, None

        def _touch_activity(self) -> None:
            if not runtime:
                return
            with runtime["lock"]:
                runtime["last_active_mono"] = time.monotonic()
                runtime["last_active_wall"] = time.time()

        def _token_matches(self, candidate: str) -> bool:
            return secrets.compare_digest(
                candidate.encode("utf-8", "surrogateescape"),
                expected_token.encode("utf-8"),
            )

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            tok = (urllib.parse.parse_qs(parsed.query).get("token") or [""])[0]
            # The custom header cannot be sent cross-origin without a preflight, which is never granted.
            if not self._token_matches(tok) or self.headers.get("X-Rex-Preview") != "1":
                self._send(HTTPStatus.FORBIDDEN, b"Forbidden", "text/plain; charset=utf-8")
                return
            stop_event = runtime.get("stop_event") if runtime else None
            if parsed.path != "/api/server/stop" or stop_event is None:
                self._send(HTTPStatus.NOT_FOUND, b"Not found", "text/plain; charset=utf-8")
                return
            self._send(HTTPStatus.OK, b'{"ok":true}', "application/json; charset=utf-8")
            self.wfile.flush()
            runtime["shutdown_reason"] = "web_stop"
            stop_event.set()

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            tok = (qs.get("token") or [""])[0]
            if not self._token_matches(tok):
                self._send(HTTPStatus.FORBIDDEN, b"Forbidden: invalid token", "text/plain; charset=utf-8")
                return

            if parsed.path == "/api/health":
                passive = (qs.get("passive") or [""])[0].lower() in ("1", "true", "yes")
                if not passive:
                    self._touch_activity()
                if runtime:
                    with runtime["lock"]:
                        payload_obj = {
                            "ok": True,
                            "pid": runtime["pid"],
                            "port": runtime["port"],
                            "script_hash": runtime["script_hash"],
                            "pandoc": runtime["pandoc"],
                            "started_at": runtime["started_at"],
                            "last_active": runtime["last_active_wall"],
                            "idle_timeout": runtime["idle_timeout"],
                            "lang": runtime.get("lang") or _default_lang(),
                        }
                    payload = json.dumps(payload_obj).encode("utf-8")
                else:
                    payload = b'{"ok":true}'
                self._send(HTTPStatus.OK, payload, "application/json; charset=utf-8")
                return

            self._touch_activity()
            lang, lang_cookie = self._resolve_lang(qs)
            page_headers = {"Set-Cookie": lang_cookie} if lang_cookie else None

            if parsed.path == "/api/state":
                agent = (qs.get("agent") or [""])[0]
                target = (qs.get("target") or [""])[0]
                if not _is_allowed_target(agent, target):
                    self._send(HTTPStatus.FORBIDDEN, b"Forbidden: target outside allowed roots", "text/plain; charset=utf-8")
                    return
                turns, _, mtime = _load_session(agent, target)
                payload = json.dumps({"mtime": mtime, "turnCount": len(turns), **_content_sigs(turns)}).encode("utf-8")
                self._send(HTTPStatus.OK, payload, "application/json; charset=utf-8")
                return

            if parsed.path == "/api/export.md":
                agent = (qs.get("agent") or [""])[0]
                target = (qs.get("target") or [""])[0]
                if not _is_allowed_target(agent, target):
                    self._send(HTTPStatus.FORBIDDEN, b"Forbidden: target outside allowed roots", "text/plain; charset=utf-8")
                    return
                turns, meta = _load_session_full(agent, target)
                tmpl = (qs.get("template") or ["standard"])[0].strip().lower()
                if tmpl not in md_template.TEMPLATE_IDS:
                    tmpl = "standard"
                scope = (qs.get("scope") or ["all"])[0].strip().lower()
                if scope not in ("all", "one"):
                    scope = "all"
                turn_num = None
                turn_raw = (qs.get("turn") or [None])[0]
                if turn_raw is not None:
                    try:
                        turn_num = int(turn_raw)
                    except ValueError:
                        turn_num = None

                def _opt_bool(param: str) -> Optional[bool]:
                    vals = qs.get(param)
                    if not vals:
                        return None
                    return vals[0].lower() in ("1", "true", "yes")

                inc_th = _opt_bool("thinking")
                inc_tools = _opt_bool("tools")
                redact = bool(_opt_bool("redact"))
                fmt = (qs.get("format") or ["md"])[0].strip().lower()
                download = bool(_opt_bool("download"))

                raw_md, _ = md_template.render_session_markdown(
                    turns,
                    meta,
                    template=tmpl,
                    scope=scope,
                    turn_index=turn_num,
                    include_thinking=inc_th,
                    include_tools=inc_tools,
                    redact=False,
                )
                if redact:
                    final_md, secrets_found = md_template.redact_secrets(raw_md)
                else:
                    final_md = raw_md
                    secrets_found = md_template.count_potential_secrets(raw_md)
                filename = md_template.export_filename(meta, tmpl)

                if fmt == "json":
                    payload = json.dumps(
                        {
                            "markdown": final_md,
                            "filename": filename,
                            "template": tmpl,
                            "scope": scope,
                            "chars": len(final_md),
                            "lines": len(final_md.splitlines()),
                            "approx_tokens": max(1, (len(final_md) + 3) // 4) if final_md.strip() else 0,
                            "secrets_found": secrets_found,
                            "redacted": redact,
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self._send(HTTPStatus.OK, payload, "application/json; charset=utf-8")
                    return

                extra: Dict[str, str] = {}
                if download:
                    ascii_name = re.sub(r"[^A-Za-z0-9._-]+", "-", filename).strip("-") or "session.md"
                    if not ascii_name.endswith(".md"):
                        ascii_name += ".md"
                    extra["Content-Disposition"] = (
                        f'attachment; filename="{ascii_name}"; '
                        f"filename*=UTF-8''{urllib.parse.quote(filename)}"
                    )
                self._send(HTTPStatus.OK, final_md.encode("utf-8"), "text/markdown; charset=utf-8", extra_headers=extra)
                return

            if parsed.path in ("/", "/sessions"):
                nonce = secrets.token_urlsafe(16)
                page = _build_sessions_page(expected_token, lang=lang, nonce=nonce).encode("utf-8")
                self._send(HTTPStatus.OK, page, "text/html; charset=utf-8", extra_headers=page_headers, csp_nonce=nonce)
                return

            if parsed.path == "/view":
                agent = (qs.get("agent") or [""])[0]
                target = (qs.get("target") or [""])[0]
                if not _is_allowed_target(agent, target):
                    self._send(HTTPStatus.FORBIDDEN, b"Forbidden: target outside allowed roots", "text/plain; charset=utf-8")
                    return
                raw_view = (qs.get("view") or ["auto"])[0].strip().lower()
                if raw_view == "all":
                    view_mode = "all"
                    view_is_auto = False
                elif raw_view == "one":
                    view_mode = "one"
                    view_is_auto = False
                else:
                    view_mode = "one"
                    view_is_auto = raw_view in ("", "auto")
                turn_raw = (qs.get("turn") or [None])[0]
                turn_num = None
                if turn_raw is not None:
                    try:
                        turn_num = int(turn_raw)
                    except ValueError:
                        turn_num = None
                nonce = secrets.token_urlsafe(16)
                page = _build_session_page(
                    expected_token,
                    agent,
                    target,
                    view_mode,
                    turn_num,
                    view_is_auto=view_is_auto,
                    lang=lang,
                    nonce=nonce,
                ).encode("utf-8")
                self._send(HTTPStatus.OK, page, "text/html; charset=utf-8", extra_headers=page_headers, csp_nonce=nonce)
                return

            self._send(HTTPStatus.NOT_FOUND, b"Not found", "text/plain; charset=utf-8")

    return Handler


def _parse_idle_timeout(cli_val: Optional[float]) -> float:
    if cli_val is not None:
        return max(0.0, float(cli_val))
    env_val = os.environ.get("REX_MD_PREVIEW_IDLE_TIMEOUT", "").strip()
    if env_val:
        try:
            return max(0.0, float(env_val))
        except ValueError:
            pass
    return DEFAULT_IDLE_TIMEOUT


def _daemonize_with_ready_pipe(log_file: Optional[Path]) -> Tuple[bool, Optional[int]]:
    """Double-fork into a detached daemon (reparented to PID 1).

    Returns (is_daemon, ready_write_fd) in the daemon child, or raises/exits in the parent.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    r_fd, w_fd = os.pipe()
    pid1 = os.fork()
    if pid1 > 0:
        os.close(w_fd)
        try:
            os.waitpid(pid1, 0)
        except ChildProcessError:
            pass
        chunks: List[bytes] = []
        deadline = time.monotonic() + 8.0
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                ready, _, _ = select.select([r_fd], [], [], remaining)
                if not ready:
                    break
                data = os.read(r_fd, 4096)
                if not data:
                    break
                chunks.append(data)
        finally:
            os.close(r_fd)
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            sys.stderr.write("rex-md-preview daemon exited without readiness signal\n")
            raise SystemExit(1)
        try:
            msg = json.loads(raw)
        except Exception:
            sys.stderr.write(f"rex-md-preview daemon invalid readiness payload: {raw}\n")
            raise SystemExit(1)
        if not msg.get("ok"):
            sys.stderr.write(f"rex-md-preview daemon failed: {msg.get('error') or raw}\n")
            raise SystemExit(1)
        sys.stdout.write(raw + "\n")
        sys.stdout.flush()
        return False, None

    # First child: create new session and fork grandchild so daemon is reparented to PID 1.
    os.close(r_fd)
    os.setsid()
    pid2 = os.fork()
    if pid2 > 0:
        os.close(w_fd)
        os._exit(0)

    # Grandchild (actual daemon): detach stdio cleanly.
    devnull_fd = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull_fd, 0)
    if devnull_fd > 2:
        os.close(devnull_fd)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        out_fd = os.open(str(log_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    else:
        out_fd = os.open(os.devnull, os.O_WRONLY)
    os.dup2(out_fd, 1)
    os.dup2(out_fd, 2)
    if out_fd > 2:
        os.close(out_fd)
    return True, w_fd


def _notify_ready(w_fd: Optional[int], payload: Dict[str, Any]) -> None:
    if w_fd is None:
        return
    try:
        os.write(w_fd, (json.dumps(payload) + "\n").encode("utf-8"))
    except OSError:
        pass
    finally:
        try:
            os.close(w_fd)
        except OSError:
            pass


def _acquire_instance_lock(state_dir: Path) -> int:
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = state_dir / "instance.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise RuntimeError(
            f"another rex-md-preview server already owns {state_dir}; "
            "use --foreground for an isolated debug run or stop the existing server first"
        )
    return fd


def _release_instance_lock(fd: Optional[int]) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="rex-md-preview local HTTP Markdown server")
    parser.add_argument("--foreground", action="store_true", help="Run an isolated foreground server (never overwrites shared daemon state unless --state-dir is also passed)")
    parser.add_argument("--daemon", action="store_true", help="Double-fork into a detached background daemon with readiness pipe")
    parser.add_argument("--log-file", type=str, default=None, help="Log file path when running with --daemon")
    parser.add_argument("--idle-timeout", type=float, default=None, help="Seconds of inactivity before auto-exit (0 disables)")
    parser.add_argument("--port", type=int, default=None, help="Bind a specific port on 127.0.0.1")
    parser.add_argument("--lang", type=str, default=None, help="Default UI language (en or zh-CN)")
    parser.add_argument("--preserve-token-file", type=str, default=None, help="One-shot 0600 file carrying the previous token across a verified live restart")
    parser.add_argument("--state-dir", type=str, default=None, help="Override state directory")
    args = parser.parse_args(argv)

    # Standalone --foreground (without explicit --state-dir) runs completely isolated
    # so debug runs never read, hijack, or overwrite the managed daemon's server.json.
    manage_state = bool(args.daemon or not args.foreground or args.state_dir)
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else _state_dir()
    state_file = state_dir / "server.json"
    if manage_state:
        state_dir.mkdir(parents=True, exist_ok=True)

    ready_w_fd: Optional[int] = None
    if args.daemon:
        log_path = Path(args.log_file).expanduser() if args.log_file else (state_dir / "server.log")
        is_daemon, ready_w_fd = _daemonize_with_ready_pipe(log_path)
        if not is_daemon:
            return 0

    instance_lock_fd: Optional[int] = None
    try:
        if manage_state:
            instance_lock_fd = _acquire_instance_lock(state_dir)

        idle_timeout = _parse_idle_timeout(args.idle_timeout)
        default_lang = _normalize_lang(args.lang) or _default_lang()
        port = args.port if (args.port is not None and args.port >= 0) else 0
        token = secrets.token_urlsafe(24)
        if manage_state and args.preserve_token_file:
            pt_path = Path(args.preserve_token_file)
            try:
                if pt_path.is_file():
                    cand_tok = pt_path.read_text(encoding="utf-8").strip()
                    if len(cand_tok) >= 16:
                        token = cand_tok
            except Exception:
                pass
            finally:
                try:
                    pt_path.unlink()
                except OSError:
                    pass
        if manage_state and state_file.is_file():
            try:
                old = json.loads(state_file.read_text(encoding="utf-8"))
                if args.port is None and isinstance(old.get("port"), int) and old["port"] > 1024:
                    port = old["port"]
            except Exception:
                pass

        script_hash = _bundle_sha256(Path(__file__).resolve())
        now_wall = time.time()
        now_mono = time.monotonic()
        my_pid = os.getpid()
        runtime: Dict[str, Any] = {
            "pid": my_pid,
            "port": 0,
            "script_hash": script_hash,
            "pandoc": PANDOC_BIN,
            "started_at": now_wall,
            "last_active_wall": now_wall,
            "last_active_mono": now_mono,
            "idle_timeout": idle_timeout,
            "lang": default_lang,
            "foreground": bool(args.foreground),
            "shutdown_reason": None,
            "lock": threading.Lock(),
        }

        handler = _make_handler(token, runtime=runtime)
        try:
            httpd = ReusableThreadingHTTPServer(("127.0.0.1", port), handler)
        except OSError:
            if args.port is not None and args.port > 0:
                raise
            httpd = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler)
        actual_port = httpd.server_address[1]
        runtime["port"] = actual_port

        stop_event = threading.Event()
        runtime["stop_event"] = stop_event
        serving_done = threading.Event()
        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, signal.SIG_IGN)

        def _handle_stop_signal(signum: int, _frame: Any) -> None:
            runtime["shutdown_reason"] = f"signal:{signum}"
            stop_event.set()

        signal.signal(signal.SIGTERM, _handle_stop_signal)
        signal.signal(signal.SIGINT, _handle_stop_signal)

        def _watchdog() -> None:
            poll_interval = 0.05 if (0.0 < idle_timeout < 2.0) else 0.5
            while True:
                if stop_event.wait(timeout=poll_interval):
                    if not serving_done.is_set():
                        httpd.shutdown()
                    return
                if idle_timeout > 0.0:
                    with runtime["lock"]:
                        elapsed = time.monotonic() - runtime["last_active_mono"]
                    if elapsed >= idle_timeout:
                        runtime["shutdown_reason"] = "idle"
                        stop_event.set()
                        if not serving_done.is_set():
                            httpd.shutdown()
                        return

        watchdog_thread = threading.Thread(target=_watchdog, name="lifecycle-watchdog", daemon=True)
        watchdog_thread.start()

        if manage_state:
            state = {
                "port": actual_port,
                "token": token,
                "pid": my_pid,
                "script_hash": script_hash,
                "pandoc": PANDOC_BIN,
                "started_at": now_wall,
                "idle_timeout": idle_timeout,
                "lang": default_lang,
            }
            _write_state_atomic(state_file, state)
        _notify_ready(ready_w_fd, {"ok": True, "port": actual_port, "pid": my_pid, "script_hash": script_hash})
        ready_w_fd = None
    except Exception as exc:
        _release_instance_lock(instance_lock_fd)
        _notify_ready(ready_w_fd, {"ok": False, "error": str(exc)})
        if not args.daemon:
            sys.stderr.write(f"rex-md-preview: {exc}\n")
            return 1
        raise

    url_line = f"http://127.0.0.1:{actual_port}/sessions?token={token}\n"
    sys.stdout.write(url_line)
    sys.stdout.flush()
    if args.foreground:
        mode_note = f"state_dir={state_dir}" if manage_state else "isolated"
        sys.stderr.write(
            f"[rex-md-preview] listening on 127.0.0.1:{actual_port} "
            f"(pid={my_pid}, {mode_note}, idle_timeout={idle_timeout}s, hash={script_hash[:12]})\n"
        )
        sys.stderr.flush()

    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        runtime["shutdown_reason"] = "keyboard_interrupt"
    finally:
        serving_done.set()
        stop_event.set()
        watchdog_thread.join(timeout=1.5)
        httpd.server_close()
        if manage_state:
            _mark_state_stopped(state_file, my_pid)
        _release_instance_lock(instance_lock_fd)
        if args.foreground:
            reason = runtime.get("shutdown_reason") or "exit"
            sys.stderr.write(f"[rex-md-preview] stopped (pid={my_pid}, reason={reason})\n")
            sys.stderr.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
