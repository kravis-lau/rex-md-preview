#!/usr/bin/env python3
"""Resolve a Rex block's coding-agent session and return its local preview URL."""

import argparse
import contextlib
import fcntl
import glob
import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

HOME = Path.home()
SCRIPT_DIR = Path(__file__).resolve().parent
SERVER_SCRIPT = SCRIPT_DIR / "server.py"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
OPENCODE_ID_RE = re.compile(r"^ses_[A-Za-z0-9_-]+$")
SUPPORTED_AGENTS = {"agy", "claude", "codex", "opencode", "pi"}


def _state_dir() -> Path:
    override = os.environ.get("REX_MD_PREVIEW_STATE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return HOME / ".local" / "state" / "rex-md-preview"


def _server_state_file() -> Path:
    return _state_dir() / "server.json"


def _server_lock_file() -> Path:
    return _state_dir() / "server.lock"


def _server_log_file() -> Path:
    return _state_dir() / "server.log"


DEFAULT_IDLE_TIMEOUT = 3600.0
DEFAULT_LANG = "en"


def _script_hash(path: Path) -> str:
    """Hash server.py together with sibling md_template.py and escape_raw_html.lua."""
    h = hashlib.sha256()
    for p in (path, path.parent / "md_template.py", path.parent / "escape_raw_html.lua"):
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


@contextlib.contextmanager
def _server_lock() -> Iterator[None]:
    sdir = _state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    lock_path = _server_lock_file()
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

VALUE_FLAGS = {
    "--env", "--system-prompt", "--system-prompt-file", "--system-prompt-override",
    "--model", "-m", "-c", "--config", "--add-dir", "--cwd", "--rules", "--sandbox",
    "--permission-mode", "--reasoning-effort", "--effort", "--agent", "--project",
    "--log-file", "--settings", "--profile", "-p", "--ask-for-approval", "-a",
    "--remote", "--remote-auth-token-env", "--local-provider", "--enable", "--disable",
    "--tools", "--allowedTools", "--allowed-tools", "--disallowedTools",
    "--disallowed-tools", "--allow", "--deny", "--leader-socket", "--debug-file",
    "--process-model", "--verbosity", "--worktree-ref", "--ref", "--cd", "-C",
    "--image", "-i", "--output-last-message", "--server", "--prompt", "--log-level",
    "--completions", "--worktree", "-w", "--fork", "--session-id", "--resume", "-r",
    "--conversation", "--session", "-s",
}

RESUME_FLAGS = {
    "agy": {"--conversation", "--resume", "-r"},
    "claude": {"--resume", "-r"},
    "opencode": {"--session", "-s"},
    "pi": {"--session"},
}


def _env_with_brew() -> Dict[str, str]:
    env = dict(os.environ)
    extra = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin"]
    parts = [p for p in env.get("PATH", "").split(":") if p]
    for d in reversed(extra):
        if d not in parts:
            parts.insert(0, d)
    env["PATH"] = ":".join(parts)
    return env


def _normalize_agent(raw: Optional[str]) -> Optional[str]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    base = os.path.basename(raw.strip()).lstrip("-").lower()
    if base == "agy" or base.startswith("agy-") or base == "antigravity" or base.startswith("antigravity-"):
        return "agy"
    if base == "claude" or base.startswith("claude-"):
        return "claude"
    if base == "codex" or base.startswith("codex-"):
        return "codex"
    if base == "opencode" or base.startswith("opencode-"):
        return "opencode"
    if base == "pi":
        return "pi"
    return None


def _extract_session_from_argv(argv: Any, agent: str) -> Optional[str]:
    if not isinstance(argv, list) or len(argv) < 2 or agent not in SUPPORTED_AGENTS:
        return None
    if agent == "codex":
        saw_resume = False
        i = 1
        while i < len(argv):
            tok = argv[i]
            if not isinstance(tok, str):
                i += 1
                continue
            if not saw_resume:
                if tok == "resume":
                    saw_resume = True
                    i += 1
                elif tok.startswith("-"):
                    i += 2 if ("=" not in tok and tok in VALUE_FLAGS) else 1
                else:
                    i += 1
            else:
                if tok.startswith("-"):
                    i += 2 if ("=" not in tok and tok in VALUE_FLAGS) else 1
                elif tok and not tok.startswith("-"):
                    return tok
                else:
                    return None
        return None

    flags = RESUME_FLAGS.get(agent)
    if not flags:
        return None
    i = 1
    while i < len(argv):
        tok = argv[i]
        if not isinstance(tok, str):
            i += 1
            continue
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in flags and val and not val.startswith("-"):
                return val
            i += 1
        elif tok in flags:
            if i + 1 < len(argv) and isinstance(argv[i + 1], str) and argv[i + 1] and not argv[i + 1].startswith("-"):
                return argv[i + 1]
            return None
        elif tok in VALUE_FLAGS:
            i += 2
        else:
            i += 1
    return None


def _from_resume_records(
    records: Any,
    fg_pid: Optional[int] = None,
    fg_agent: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if not isinstance(records, list) or not records:
        return None, None, None
    dicts = [rec for rec in records if isinstance(rec, dict)]
    if not dicts:
        return None, None, None

    chosen = None
    if isinstance(fg_pid, int) and not isinstance(fg_pid, bool):
        for rec in dicts:
            owner = rec.get("owner")
            if isinstance(owner, dict) and owner.get("pid") == fg_pid:
                chosen = rec
                break
    if chosen is None and fg_agent:
        for rec in dicts:
            if rec.get("chosen") is True and _normalize_agent(rec.get("program")) == fg_agent:
                chosen = rec
                break
    if chosen is None and fg_agent:
        for rec in dicts:
            if _normalize_agent(rec.get("program")) == fg_agent:
                chosen = rec
                break
    if chosen is None:
        for rec in dicts:
            if rec.get("chosen") is True:
                chosen = rec
                break
    if chosen is None:
        chosen = dicts[0]

    agent = _normalize_agent(chosen.get("program"))
    if fg_agent and agent and agent != fg_agent:
        owner = chosen.get("owner")
        owner_pid = owner.get("pid") if isinstance(owner, dict) else None
        if not (isinstance(fg_pid, int) and not isinstance(fg_pid, bool) and owner_pid == fg_pid):
            return None, None, None
    cwd = chosen.get("cwd") if isinstance(chosen.get("cwd"), str) and chosen.get("cwd") else None
    sid = None
    if agent:
        sid = _extract_session_from_argv(chosen.get("command"), agent)
        if not sid:
            sid = _extract_session_from_argv(chosen.get("reported_command"), agent)
    return agent, sid, cwd


def _lsof_paths(pid: int) -> List[str]:
    lsof_bin = shutil.which("lsof") or "/usr/sbin/lsof"
    try:
        out = subprocess.check_output(
            [lsof_bin, "-p", str(pid), "-Fn"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
    except Exception:
        return []
    return [line[1:] for line in out.splitlines() if line.startswith("n") and len(line) > 1]


def _realpath_norm(p: Optional[str]) -> Optional[str]:
    if not p:
        return None
    try:
        return os.path.realpath(os.path.expanduser(p)).rstrip("/") or "/"
    except OSError:
        return p.rstrip("/") or "/"


def _agy_transcript_for(cid: str) -> Optional[str]:
    base = HOME / ".gemini" / "antigravity-cli" / "brain" / cid / ".system_generated" / "logs"
    for name in ("transcript_full.jsonl", "transcript.jsonl"):
        p = base / name
        if p.is_file():
            return str(p)
    return None


def _resolve_agy_from_pid(pid: int) -> Tuple[Optional[str], Optional[str]]:
    open_paths = _lsof_paths(pid)
    presence_ids = []
    brain_dirs: Dict[str, str] = {}
    logs = []
    for p in open_paths:
        m_pres = re.search(r"/antigravity-cli/presence/(" + UUID_RE.pattern + r")\.lock$", p, re.I)
        if m_pres:
            presence_ids.append(m_pres.group(1))
        m_brain = re.search(r"/antigravity-cli/brain/(" + UUID_RE.pattern + r")$", p, re.I)
        if m_brain:
            brain_dirs[m_brain.group(1).lower()] = p
        if re.search(r"/antigravity-cli/log/cli-[\d_]+\.log$", p):
            logs.append(p)

    if len(presence_ids) == 1:
        cid = presence_ids[0]
        return cid, _agy_transcript_for(cid)

    chosen_cid = None
    for log_path in logs:
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    m = re.search(r"[Cc]onversation (" + UUID_RE.pattern + r")", line)
                    if m and m.group(1).lower() in brain_dirs:
                        chosen_cid = m.group(1)
        except OSError:
            pass
    if chosen_cid:
        return chosen_cid, _agy_transcript_for(chosen_cid)

    candidates = []
    for cid_low in brain_dirs:
        tp = _agy_transcript_for(cid_low)
        if tp:
            candidates.append((os.path.getmtime(tp), cid_low, tp))
    if candidates:
        candidates.sort(reverse=True)
        _, cid, tp = candidates[0]
        return cid, tp
    return None, None


def _resolve_claude_from_pid(pid: int) -> Tuple[Optional[str], Optional[str]]:
    root = Path(os.environ.get("CLAUDE_CONFIG_DIR") or str(HOME / ".claude")).expanduser()
    sess_file = root / "sessions" / f"{pid}.json"
    sid = None
    if sess_file.is_file():
        try:
            data = json.loads(sess_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("sessionId"), str):
                sid = data["sessionId"]
        except Exception:
            pass
    if sid:
        hits = glob.glob(str(root / "projects" / "*" / f"{sid}.jsonl"))
        return sid, (hits[0] if hits else None)
    for p in _lsof_paths(pid):
        m = re.search(r"/projects/[^/]+/(" + UUID_RE.pattern + r")\.jsonl$", p, re.I)
        if m and os.path.isfile(p):
            return m.group(1), p
    return None, None


def _resolve_codex_from_pid(pid: int, title: Optional[str], cwd: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    for p in _lsof_paths(pid):
        if "/sessions/" in p and os.path.basename(p).startswith("rollout-") and p.endswith(".jsonl") and os.path.isfile(p):
            m = UUID_RE.search(os.path.basename(p))
            return (m.group(0) if m else None), p
    if isinstance(title, str):
        m = UUID_RE.search(title)
        if m:
            return m.group(0), _transcript_path_for("codex", m.group(0))
    norm_cwd = _realpath_norm(cwd)
    if norm_cwd:
        root = Path(os.environ.get("CODEX_HOME") or str(HOME / ".codex")).expanduser()
        files = glob.glob(str(root / "sessions" / "*" / "*" / "*" / "rollout-*.jsonl"))
        files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        for fp in files[:30]:
            try:
                with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                    first = f.readline()
                meta = json.loads(first)
                pcwd = (meta.get("payload") or {}).get("cwd")
                if _realpath_norm(pcwd) == norm_cwd:
                    m = UUID_RE.search(os.path.basename(fp))
                    return (m.group(0) if m else None), fp
            except Exception:
                continue
    return None, None


def _resolve_opencode_from_cwd(cwd: Optional[str]) -> Optional[str]:
    norm_cwd = _realpath_norm(cwd)
    if not norm_cwd:
        return None
    xdg = Path(os.environ.get("XDG_DATA_HOME") or str(HOME / ".local" / "share")).expanduser()
    db_path = xdg / "opencode" / "opencode.db"
    if not db_path.is_file():
        return None
    uri = f"file:{urllib.parse.quote(str(db_path))}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.5)
        try:
            for table in ("session_v2", "session"):
                try:
                    cur = conn.execute(
                        f"SELECT id, directory, time_updated FROM {table} ORDER BY time_updated DESC LIMIT 50"
                    )
                    for row_id, row_dir, _ in cur.fetchall():
                        if isinstance(row_id, str) and OPENCODE_ID_RE.match(row_id) and _realpath_norm(row_dir) == norm_cwd:
                            return row_id
                except sqlite3.Error:
                    continue
        finally:
            conn.close()
    except Exception:
        return None
    return None


def _resolve_pi_from_cwd(cwd: Optional[str]) -> Optional[str]:
    if not cwd:
        return None
    root = Path(os.environ.get("PI_CODING_AGENT_DIR") or str(HOME / ".pi" / "agent")).expanduser()
    slug = "--" + cwd.lstrip("/").replace("/", "-") + "--"
    files = glob.glob(str(root / "sessions" / slug / "*.jsonl"))
    if not files:
        return None
    files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
    return files[0]


def _transcript_path_for(agent: str, sid: Optional[str]) -> Optional[str]:
    if not sid:
        return None
    if agent == "agy":
        return _agy_transcript_for(sid)
    if agent == "claude":
        root = Path(os.environ.get("CLAUDE_CONFIG_DIR") or str(HOME / ".claude")).expanduser()
        hits = glob.glob(str(root / "projects" / "*" / f"{sid}.jsonl"))
        return hits[0] if hits else None
    if agent == "codex":
        root = Path(os.environ.get("CODEX_HOME") or str(HOME / ".codex")).expanduser()
        hits = glob.glob(str(root / "sessions" / "*" / "*" / "*" / f"rollout-*{sid}*.jsonl"))
        if hits:
            hits.sort(key=lambda x: os.path.getmtime(x), reverse=True)
            return hits[0]
        return None
    if agent == "pi":
        expanded = os.path.expanduser(sid)
        if os.path.isfile(expanded):
            return expanded
        root = Path(os.environ.get("PI_CODING_AGENT_DIR") or str(HOME / ".pi" / "agent")).expanduser()
        hits = glob.glob(str(root / "sessions" / "*" / f"*{sid}*.jsonl"))
        return hits[0] if hits else None
    if agent == "opencode":
        return sid if OPENCODE_ID_RE.match(sid) else None
    return None


def _resolve_block_target(payload: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    proc = payload.get("process") if isinstance(payload.get("process"), dict) else {}
    pid = proc.get("pid") if isinstance(proc.get("pid"), int) else None
    fg_agent = _normalize_agent(proc.get("name")) or _normalize_agent(proc.get("argv0")) or _normalize_agent(proc.get("path"))
    agent, sid, resume_cwd = _from_resume_records(payload.get("resume_records"), fg_pid=pid, fg_agent=fg_agent)
    if not agent:
        agent = fg_agent
    cwd = resume_cwd or proc.get("cwd") or payload.get("pwd")
    title = payload.get("title")
    target = _transcript_path_for(agent, sid) if (agent and sid) else None

    if agent and not target and pid:
        if agent == "agy":
            p_sid, p_path = _resolve_agy_from_pid(pid)
        elif agent == "claude":
            p_sid, p_path = _resolve_claude_from_pid(pid)
        elif agent == "codex":
            p_sid, p_path = _resolve_codex_from_pid(pid, title, cwd)
        else:
            p_sid, p_path = None, None
        if p_path:
            # Pair the PID-confirmed session ID with its transcript path instead of retaining a stale ID.
            sid = p_sid or sid
            target = p_path

    if agent == "opencode" and not target:
        sid = sid or _resolve_opencode_from_cwd(cwd)
        target = sid if (sid and OPENCODE_ID_RE.match(sid)) else None
    elif agent == "pi" and not target:
        target = _resolve_pi_from_cwd(cwd)

    return agent, sid, target


def _http_health(port: int, token: str, passive: bool = True, timeout: float = 1.0) -> Optional[Dict[str, Any]]:
    suffix = "&passive=1" if passive else ""
    url = f"http://127.0.0.1:{port}/api/health?token={urllib.parse.quote(token)}{suffix}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and data.get("ok") is True:
                return data
            return None
    except Exception:
        return None


def _read_server_state() -> Tuple[Optional[int], Optional[str], Dict[str, Any]]:
    sf = _server_state_file()
    if not sf.is_file():
        return None, None, {}
    try:
        d = json.loads(sf.read_text(encoding="utf-8"))
        if isinstance(d, dict):
            port = d.get("port") if isinstance(d.get("port"), int) else None
            token = d.get("token") if isinstance(d.get("token"), str) else None
            return port, token, d
    except Exception:
        pass
    return None, None, {}


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        reaped, _ = os.waitpid(pid, os.WNOHANG)
        if reaped == pid:
            return False
    except ChildProcessError:
        pass
    except OSError:
        pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _pid_is_our_server(pid: int) -> bool:
    if not _pid_alive(pid):
        return False
    ps_bin = shutil.which("ps") or "/bin/ps"
    try:
        res = subprocess.run(
            [ps_bin, "-p", str(pid), "-o", "command="],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=1.5,
        )
        cmd = (res.stdout or "").strip()
        if not cmd:
            return False
        script_real = str(SERVER_SCRIPT.resolve())
        return script_real in cmd or str(SERVER_SCRIPT) in cmd
    except Exception:
        return False


def _terminate_pid(pid: int, timeout: float = 3.0) -> Tuple[bool, bool]:
    """Return (was_running, terminated).

    terminated=False means the process is still alive after SIGTERM/SIGKILL.
    """
    if not _pid_alive(pid):
        return False, True
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False, True
    except OSError:
        return True, not _pid_alive(pid)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _pid_alive(pid):
            return True, True
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True, True
    except OSError:
        return True, not _pid_alive(pid)
    kill_deadline = time.time() + 0.5
    while time.time() < kill_deadline:
        if not _pid_alive(pid):
            return True, True
        time.sleep(0.05)
    return True, not _pid_alive(pid)


def _verified_health(port: Optional[int], token: Optional[str], state: Dict[str, Any], *, passive: bool = True) -> Optional[Dict[str, Any]]:
    """Only probe /api/health when state.pid belongs to our server process, and reject spoofed PIDs."""
    state_pid = state.get("pid")
    if not (port and token and isinstance(state_pid, int) and not isinstance(state_pid, bool) and state_pid > 1):
        return None
    if not _pid_is_our_server(state_pid):
        return None
    health = _http_health(port, token, passive=passive)
    if not isinstance(health, dict):
        return None
    health_pid = health.get("pid")
    if health_pid != state_pid or not _pid_is_our_server(health_pid):
        return None
    return health


def _stop_running_unlocked(state: Dict[str, Any], health: Optional[Dict[str, Any]]) -> Tuple[bool, bool, Optional[int]]:
    """Return (was_running, stopped, pid)."""
    pid: Optional[int] = None
    cand_health = health.get("pid") if isinstance(health, dict) else None
    cand_state = state.get("pid")
    if isinstance(cand_health, int) and not isinstance(cand_health, bool) and cand_health > 1 and _pid_is_our_server(cand_health):
        pid = cand_health
    elif isinstance(cand_state, int) and not isinstance(cand_state, bool) and cand_state > 1 and _pid_is_our_server(cand_state):
        pid = cand_state
    if pid is None:
        return False, True, None
    was_running, terminated = _terminate_pid(pid)
    return was_running, terminated, pid


def _resolve_idle_timeout(idle_timeout: Optional[float]) -> Optional[float]:
    if idle_timeout is not None:
        return max(0.0, float(idle_timeout))
    env_val = os.environ.get("REX_MD_PREVIEW_IDLE_TIMEOUT", "").strip()
    if env_val:
        try:
            return max(0.0, float(env_val))
        except ValueError:
            pass
    return None


def _resolve_pandoc_path(pandoc_path: Optional[str]) -> str:
    """Resolve the effective pandoc executable path, failing fast on invalid explicit overrides."""
    cand = (pandoc_path or "").strip() or os.environ.get("PANDOC_PATH", "").strip()
    if cand:
        expanded = os.path.expanduser(cand)
        if not (os.path.isfile(expanded) and os.access(expanded, os.X_OK)):
            raise RuntimeError(f"configured pandoc is not executable: {expanded}")
        return os.path.realpath(expanded)
    for default_cand in ("/opt/homebrew/bin/pandoc", "/usr/local/bin/pandoc"):
        if os.path.isfile(default_cand) and os.access(default_cand, os.X_OK):
            return os.path.realpath(default_cand)
    found = shutil.which("pandoc")
    if found:
        return os.path.realpath(found)
    raise RuntimeError("pandoc not found")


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


def _ensure_server(
    pandoc_path: Optional[str] = None,
    idle_timeout: Optional[float] = None,
    lang: Optional[str] = None,
    force_restart: bool = False,
) -> Tuple[int, str, Dict[str, Any]]:
    want_hash = _script_hash(SERVER_SCRIPT)
    raw_idle = _resolve_idle_timeout(idle_timeout)
    want_idle = DEFAULT_IDLE_TIMEOUT if raw_idle is None else raw_idle
    has_pandoc_override = bool((pandoc_path or "").strip() or os.environ.get("PANDOC_PATH", "").strip())
    want_pandoc = _resolve_pandoc_path(pandoc_path)
    raw_lang = _normalize_lang(lang) if lang is not None else _normalize_lang(os.environ.get("REX_MD_PREVIEW_LANG"))
    want_lang = DEFAULT_LANG if raw_lang is None else raw_lang

    with _server_lock():
        port, token, state = _read_server_state()
        health = _verified_health(port, token, state, passive=False)
        if health is not None and not force_restart:
            hash_ok = health.get("script_hash") == want_hash
            cur_idle = health.get("idle_timeout")
            idle_ok = isinstance(cur_idle, (int, float)) and abs(float(cur_idle) - want_idle) < 1e-6
            cur_pandoc = health.get("pandoc")
            pandoc_ok = isinstance(cur_pandoc, str) and os.path.realpath(cur_pandoc) == want_pandoc
            lang_ok = (health.get("lang") or DEFAULT_LANG) == want_lang
            if hash_ok and idle_ok and pandoc_ok and lang_ok:
                return port, token, health

        # Preserve token only when replacing a live, verified server instance so open tabs survive upgrades.
        preserve_token_file: Optional[Path] = None
        old_pid: Optional[int] = None
        if health is not None or state.get("pid"):
            _, stopped, old_pid = _stop_running_unlocked(state, health)
            if not stopped:
                raise RuntimeError(f"failed to stop existing rex-md-preview server (pid={old_pid})")

        env = _env_with_brew()
        env["REX_MD_PREVIEW_STATE_DIR"] = str(_state_dir())
        if SERVER_SCRIPT.parent.resolve() != SCRIPT_DIR.resolve():
            prev_pp = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{SCRIPT_DIR}:{prev_pp}" if prev_pp else str(SCRIPT_DIR)
        if has_pandoc_override:
            env["PANDOC_PATH"] = want_pandoc
        else:
            env.pop("PANDOC_PATH", None)
        env["REX_MD_PREVIEW_LANG"] = want_lang

        sdir = _state_dir()
        sdir.mkdir(parents=True, exist_ok=True)
        log_path = _server_log_file()
        cmd = [
            sys.executable or "/usr/bin/python3",
            str(SERVER_SCRIPT),
            "--daemon",
            "--state-dir",
            str(sdir),
            "--log-file",
            str(log_path),
            "--idle-timeout",
            str(want_idle),
            "--lang",
            want_lang,
        ]
        if health is not None and token:
            preserve_token_file = sdir / f".restart-token.{os.getpid()}"
            fd = os.open(str(preserve_token_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as tf:
                tf.write(token)
            cmd.extend(["--preserve-token-file", str(preserve_token_file)])

        try:
            launch = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                close_fds=True,
                timeout=10.0,
            )
        finally:
            if preserve_token_file is not None:
                try:
                    preserve_token_file.unlink()
                except OSError:
                    pass
        if launch.returncode != 0:
            err_msg = (launch.stderr or launch.stdout or "").strip()
            raise RuntimeError(f"failed to start rex-md-preview server: {err_msg} (see {log_path})")

        deadline = time.time() + 3.0
        while time.time() < deadline:
            p, t, st = _read_server_state()
            if p and t:
                h = _verified_health(p, t, st, passive=False)
                if h and h.get("script_hash") == want_hash and (old_pid is None or h.get("pid") != old_pid):
                    return p, t, h
            time.sleep(0.03)
        raise RuntimeError(f"rex-md-preview server failed health check after startup (see {log_path})")


def _server_status() -> Dict[str, Any]:
    want_hash = _script_hash(SERVER_SCRIPT)
    port, token, state = _read_server_state()
    health = _verified_health(port, token, state, passive=True)
    running = health is not None
    running_hash = health.get("script_hash") if running else state.get("script_hash")
    return {
        "running": running,
        "pid": health.get("pid") if running else None,
        "port": health.get("port") if running else port,
        "script_hash": running_hash,
        "current_script_hash": want_hash,
        "stale": bool(running and running_hash != want_hash),
        "pandoc": health.get("pandoc") if running else state.get("pandoc"),
        "started_at": health.get("started_at") if running else state.get("started_at"),
        "last_active": health.get("last_active") if running else None,
        "idle_timeout": health.get("idle_timeout") if running else state.get("idle_timeout"),
        "lang": health.get("lang") if running else state.get("lang"),
        "state_file": str(_server_state_file()),
        "log_file": str(_server_log_file()),
    }


def _stop_server() -> Dict[str, Any]:
    with _server_lock():
        port, token, state = _read_server_state()
        health = _verified_health(port, token, state, passive=True)
        was_running, stopped, pid = _stop_running_unlocked(state, health)
        res: Dict[str, Any] = {
            "stopped": stopped,
            "was_running": was_running,
            "pid": pid,
        }
        if not stopped:
            res["error"] = f"process {pid} is still running after termination attempts"
        return res


def _open_url(url: str) -> None:
    open_bin = shutil.which("open") or "/usr/bin/open"
    subprocess.Popen(
        [open_bin, url],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def _resolve_rex_bin(configured: Optional[str] = None, server_pid: Optional[int] = None) -> str:
    if configured:
        cand = os.path.expanduser(configured.strip())
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        raise RuntimeError(f"configured rex CLI is not executable: {cand}")

    found = shutil.which("rex")
    if found:
        return found

    candidates = [
        str(
            HOME
            / "Library"
            / "Application Support"
            / "com.superlogical.rex"
            / "RexServer"
            / "Versions"
            / "Current"
            / "Rex Server.app"
            / "Contents"
            / "MacOS"
            / "rex"
        ),
        "/opt/homebrew/bin/rex",
        "/usr/local/bin/rex",
        str(HOME / ".local" / "bin" / "rex"),
    ]
    for cand in candidates:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand

    if isinstance(server_pid, int) and not isinstance(server_pid, bool) and server_pid > 1:
        ps_bin = shutil.which("ps") or "/bin/ps"
        try:
            res = subprocess.run(
                [ps_bin, "-ww", "-p", str(server_pid), "-o", "comm="],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=1.5,
            )
            comm = (res.stdout or "").strip()
            if (
                os.path.isabs(comm)
                and os.path.basename(comm) == "rex"
                and os.path.isfile(comm)
                and os.access(comm, os.X_OK)
            ):
                return comm
        except Exception:
            pass

    raise RuntimeError(
        'rex CLI not found; put rex on PATH or set rex = "/path/to/rex" in rex-md-preview.setup()'
    )


def _redact_token(text: str, token: Optional[str] = None) -> str:
    if not text:
        return text
    out = text
    if token:
        out = out.replace(token, "<redacted>")
        quoted = urllib.parse.quote(token)
        if quoted != token:
            out = out.replace(quoted, "<redacted>")
    return re.sub(r"([?&]token=)[^&\s\"'<>]+", r"\1<redacted>", out)


def _parse_ssh_endpoint(endpoint: str) -> Tuple[str, Optional[int]]:
    parts = urllib.parse.urlsplit(endpoint.strip())
    if parts.scheme != "ssh" or not parts.hostname:
        raise RuntimeError(f"unsupported remote host endpoint (expected ssh://): {endpoint}")
    host = parts.hostname
    user = parts.username
    for part in (host, user):
        if part is not None and (
            not part
            or part.startswith("-")
            or any(ch.isspace() or ord(ch) < 32 for ch in part)
        ):
            raise RuntimeError(f"unsafe ssh endpoint: {endpoint}")
    try:
        port = parts.port
    except ValueError as exc:
        raise RuntimeError(f"invalid ssh port in endpoint: {endpoint}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise RuntimeError(f"invalid ssh port in endpoint: {endpoint}")
    target = f"{user}@{host}" if user else host
    return target, port


def _local_rex_json(exe: str, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    cmd = [exe, "--autostart=false", "api", "call", method]
    if params is not None:
        cmd.append(json.dumps(params))
    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            close_fds=True,
            timeout=5.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"rex api call {method} timed out") from exc
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or f"exit {res.returncode}").strip()
        raise RuntimeError(f"rex api call {method} failed: {detail}")
    data = json.loads((res.stdout or "").strip() or "{}")
    if not isinstance(data, dict):
        raise RuntimeError(f"rex api call {method} returned non-object JSON")
    return data


def _resolve_remote_ssh_target(remote_server: str, exe: str) -> Tuple[str, Optional[int]]:
    listed = _local_rex_json(exe, "hosts.list")
    hosts = listed.get("hosts") or []
    matched = None
    for h in hosts:
        if isinstance(h, dict) and (h.get("label") == remote_server or h.get("id") == remote_server):
            matched = h
            break
    if matched is None:
        low = remote_server.lower()
        for h in hosts:
            if isinstance(h, dict) and str(h.get("label") or "").lower() == low:
                matched = h
                break
    if matched is None:
        raise RuntimeError(f"remote host {remote_server!r} not found in local Rex hosts.list")
    for ep in matched.get("endpoints") or []:
        if isinstance(ep, str) and ep.strip().startswith("ssh://"):
            return _parse_ssh_endpoint(ep)
    raise RuntimeError(f"remote host {remote_server!r} has no ssh:// endpoint")


def _delegate_remote_preview(payload: Dict[str, Any], remote_server: str, dry_run: bool) -> Dict[str, Any]:
    rex_bin = payload.get("rex_bin") if isinstance(payload.get("rex_bin"), str) else None
    exe = _resolve_rex_bin(configured=rex_bin)
    ssh_target, ssh_port = _resolve_remote_ssh_target(remote_server, exe)

    local_client_id = payload.get("local_client_id")
    client_label: Optional[str] = None
    client_kind: Optional[str] = None
    client_platform: Optional[str] = None
    if isinstance(local_client_id, str) and local_client_id.strip():
        inspected = _local_rex_json(exe, "client.inspect", {"client_id": local_client_id.strip()})
        info = ((inspected.get("client") or {}).get("info") or {}) if isinstance(inspected.get("client"), dict) else {}
        client_kind = info.get("kind") if isinstance(info.get("kind"), str) else None
        client_platform = info.get("platform") if isinstance(info.get("platform"), str) else None
        raw_label = info.get("label")
        client_label = raw_label.strip() if isinstance(raw_label, str) and raw_label.strip() else None

    strip_keys = {
        "remote_server",
        "local_client_id",
        "rex_bin",
        "rex_server",
        "rex_server_pid",
        "pandoc",
        "open_client_id",
    }
    remote_payload = {k: v for k, v in payload.items() if k not in strip_keys}
    remote_payload["return_url"] = True
    if not dry_run:
        if client_kind == "app" and client_platform != "ios":
            if not client_label:
                raise RuntimeError(
                    "set a Label in Rex Settings > General > Client Info on this computer to preview remote sessions"
                )
            remote_payload["open_client_id"] = client_label
        else:
            raise RuntimeError(
                f"remote preview via SSH delegation supports desktop Rex app clients only "
                f"(got kind={client_kind or 'unknown'}, platform={client_platform or 'unknown'})"
            )

    ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
    ssh_cmd = [ssh_bin, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
    if ssh_port is not None:
        ssh_cmd.extend(["-p", str(ssh_port)])
    ssh_cmd.extend([
        "--",
        ssh_target,
        'py="$(command -v python3 2>/dev/null || echo /usr/bin/python3)"; '
        'exec "$py" "${XDG_CONFIG_HOME:-$HOME/.config}/rex/plugins/rex-md-preview/bin/open_preview.py" -',
    ])
    try:
        res = subprocess.run(
            ssh_cmd,
            input=json.dumps(remote_payload),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            close_fds=True,
            timeout=20.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"remote preview on {remote_server} timed out") from exc
    if res.returncode != 0:
        detail = _redact_token((res.stderr or res.stdout or f"exit {res.returncode}").strip())
        if "No such file or directory" in detail and "open_preview.py" in detail:
            detail += f" (install rex-md-preview on remote host {remote_server!r})"
        raise RuntimeError(f"remote preview on {remote_server} failed: {detail}")
    try:
        decoded = json.loads((res.stdout or "").strip())
    except Exception as exc:
        raise RuntimeError(f"remote preview on {remote_server} returned invalid JSON") from exc
    if not isinstance(decoded, dict):
        raise RuntimeError(f"remote preview on {remote_server} returned non-object JSON")
    decoded["remote_server"] = remote_server
    return decoded


def _open_url_via_rex(
    url: str,
    client_id: str,
    rex_server: Optional[str] = None,
    rex_bin: Optional[str] = None,
    server_pid: Optional[int] = None,
    token: Optional[str] = None,
) -> str:
    exe = _resolve_rex_bin(configured=rex_bin, server_pid=server_pid)
    env = dict(os.environ)
    if isinstance(rex_server, str) and rex_server.strip():
        env["REX_SERVER"] = rex_server.strip()
    try:
        res = subprocess.run(
            [exe, "open", "--autostart=false", "-C", client_id, url],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            close_fds=True,
            timeout=10.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"rex open timed out for client {client_id}") from exc
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or f"exit {res.returncode}").strip()
        detail = _redact_token(detail, token)
        raise RuntimeError(f"rex open failed for client {client_id}: {detail}")
    return exe


def _parse_cli_flags(rest: List[str]) -> Tuple[Optional[str], Optional[float], Optional[str]]:
    pandoc_path: Optional[str] = None
    idle_timeout: Optional[float] = None
    lang: Optional[str] = None
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--idle-timeout" and i + 1 < len(rest):
            idle_timeout = float(rest[i + 1])
            i += 2
        elif tok.startswith("--idle-timeout="):
            idle_timeout = float(tok.split("=", 1)[1])
            i += 1
        elif tok == "--pandoc" and i + 1 < len(rest):
            pandoc_path = rest[i + 1]
            i += 2
        elif tok.startswith("--pandoc="):
            pandoc_path = tok.split("=", 1)[1]
            i += 1
        elif tok == "--lang" and i + 1 < len(rest):
            lang = rest[i + 1]
            i += 2
        elif tok.startswith("--lang="):
            lang = tok.split("=", 1)[1]
            i += 1
        else:
            i += 1
    return pandoc_path, idle_timeout, lang


def _export_cli(rest: List[str]) -> int:
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    import md_template  # noqa: E402
    import server  # noqa: E402

    def _positive_int(raw: str) -> int:
        try:
            val = int(raw)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid turn number: {raw!r}") from exc
        if val < 1:
            raise argparse.ArgumentTypeError(f"turn number must be >= 1, got {val}")
        return val

    parser = argparse.ArgumentParser(prog="open_preview.py export", add_help=True)
    parser.add_argument("--agent", help="Agent name (agy|codex|claude|opencode|pi)")
    parser.add_argument("--target", help="Transcript path or OpenCode session ID")
    parser.add_argument("--block-json", help="Rex block JSON payload for target resolution")
    parser.add_argument(
        "--template", "-t",
        type=lambda s: s.strip().lower(),
        choices=md_template.TEMPLATE_IDS,
        default="standard",
    )
    parser.add_argument(
        "--scope",
        type=lambda s: s.strip().lower(),
        choices=("all", "one"),
        default=None,
    )
    parser.add_argument("--turn", type=_positive_int, default=None)
    th_group = parser.add_mutually_exclusive_group()
    th_group.add_argument("--thinking", dest="include_thinking", action="store_true", default=None)
    th_group.add_argument("--no-thinking", dest="include_thinking", action="store_false")
    tl_group = parser.add_mutually_exclusive_group()
    tl_group.add_argument("--tools", dest="include_tools", action="store_true", default=None)
    tl_group.add_argument("--no-tools", dest="include_tools", action="store_false")
    parser.add_argument("--redact", action="store_true", default=False)
    parser.add_argument("-o", "--output", dest="out_path", default=None)

    try:
        ns = parser.parse_args(rest)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if ns.scope == "all" and ns.turn is not None:
        sys.stderr.write("error: --turn cannot be combined with --scope all\n")
        return 2
    scope = "one" if (ns.scope == "one" or ns.turn is not None) else "all"

    agent: Optional[str] = None
    if ns.agent is not None:
        norm = _normalize_agent(ns.agent)
        if not norm:
            sys.stderr.write(
                f"unknown agent {ns.agent!r}; expected one of: {', '.join(sorted(SUPPORTED_AGENTS))}\n"
            )
            return 2
        agent = norm
    target: Optional[str] = ns.target

    if ns.block_json:
        try:
            block_payload = json.loads(ns.block_json)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"invalid --block-json: {exc}\n")
            return 2
        b_agent, _, b_target = _resolve_block_target(block_payload)
        agent = agent or b_agent
        target = target or b_target

    if not agent or not target:
        parser.print_usage(sys.stderr)
        return 2

    if agent != "opencode":
        target = os.path.expanduser(target)
    if not server._is_allowed_target(agent, target):
        sys.stderr.write(f"target rejected by transcript root whitelist: {target}\n")
        return 1
    if agent != "opencode" and not os.path.isfile(target):
        sys.stderr.write(f"target transcript file does not exist: {target}\n")
        return 1

    turns, meta = server._load_session_full(agent, target)
    md, _ = md_template.render_session_markdown(
        turns,
        meta,
        template=ns.template,
        scope=scope,
        turn_index=ns.turn,
        include_thinking=ns.include_thinking,
        include_tools=ns.include_tools,
        redact=ns.redact,
    )
    out_path = ns.out_path
    if out_path and out_path != "-":
        dir_hint = out_path.endswith("/") or out_path.endswith(os.sep) or (
            bool(os.altsep) and out_path.endswith(os.altsep)
        )
        dest = Path(out_path).expanduser()
        if dir_hint or dest.is_dir():
            dest = dest / md_template.export_filename(
                meta, ns.template, turns=turns, scope=scope, turn_index=ns.turn
            )
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(md, encoding="utf-8")
        sys.stdout.write(str(dest) + "\n")
    else:
        sys.stdout.write(md)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "export":
        return _export_cli(args[1:])
    if args and args[0] in ("status", "stop", "restart"):
        cmd = args[0]
        if cmd == "status":
            print(json.dumps(_server_status(), ensure_ascii=False))
            return 0
        if cmd == "stop":
            res = _stop_server()
            print(json.dumps(res, ensure_ascii=False))
            return 0 if res.get("stopped") else 1
        pandoc_path, idle_timeout, lang = _parse_cli_flags(args[1:])
        port, token, health = _ensure_server(
            pandoc_path=pandoc_path,
            idle_timeout=idle_timeout,
            lang=lang,
            force_restart=True,
        )
        sessions_url = f"http://127.0.0.1:{port}/sessions?token={urllib.parse.quote(token)}"
        print(json.dumps({
            "restarted": True,
            "pid": health.get("pid"),
            "port": port,
            "idle_timeout": health.get("idle_timeout"),
            "url": sessions_url,
        }, ensure_ascii=False))
        return 0

    raw = sys.stdin.read() if (args and args[0] == "-") else (args[0] if args else "{}")
    payload = json.loads(raw) if raw.strip() else {}
    mode = payload.get("mode", "pane")
    dry_run = bool(payload.get("dry_run"))
    return_url = bool(payload.get("return_url"))

    if mode == "status":
        print(json.dumps(_server_status(), ensure_ascii=False))
        return 0
    if mode == "stop":
        res = _stop_server()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("stopped") else 1

    pandoc_path = payload.get("pandoc") if isinstance(payload.get("pandoc"), str) else None
    raw_idle = payload.get("idle_timeout")
    idle_timeout = float(raw_idle) if isinstance(raw_idle, (int, float)) else None
    lang = payload.get("lang") if isinstance(payload.get("lang"), str) else None

    if mode == "restart":
        port, token, health = _ensure_server(
            pandoc_path=pandoc_path,
            idle_timeout=idle_timeout,
            lang=lang,
            force_restart=True,
        )
        sessions_url = f"http://127.0.0.1:{port}/sessions?token={urllib.parse.quote(token)}"
        print(json.dumps({
            "restarted": True,
            "pid": health.get("pid"),
            "port": port,
            "idle_timeout": health.get("idle_timeout"),
            "url": sessions_url,
        }, ensure_ascii=False))
        return 0

    remote_server = payload.get("remote_server")
    if isinstance(remote_server, str) and remote_server.strip():
        res = _delegate_remote_preview(payload, remote_server.strip(), dry_run=dry_run)
        print(json.dumps(res, ensure_ascii=False))
        return 0

    port, token, _ = _ensure_server(pandoc_path=pandoc_path, idle_timeout=idle_timeout, lang=lang)
    tok_q = urllib.parse.quote(token)
    sessions_url = f"http://127.0.0.1:{port}/sessions?token={tok_q}"

    if mode == "index":
        res = {"mode": "index", "url": sessions_url}
    else:
        agent, sid, target = _resolve_block_target(payload)
        if agent and target:
            view_url = (
                f"http://127.0.0.1:{port}/view?token={tok_q}"
                f"&agent={urllib.parse.quote(agent)}"
                f"&target={urllib.parse.quote(target)}&view=auto"
            )
            res = {"mode": "view", "agent": agent, "sid": sid, "target": target, "url": view_url}
        else:
            res = {"mode": "index_fallback", "agent": agent, "sid": sid, "url": sessions_url}

    open_client_id = payload.get("open_client_id")
    if not dry_run and isinstance(open_client_id, str) and open_client_id.strip():
        rex_server = payload.get("rex_server") if isinstance(payload.get("rex_server"), str) else None
        rex_bin = payload.get("rex_bin") if isinstance(payload.get("rex_bin"), str) else None
        raw_pid = payload.get("rex_server_pid")
        server_pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) else None
        _open_url_via_rex(
            res["url"],
            open_client_id.strip(),
            rex_server=rex_server,
            rex_bin=rex_bin,
            server_pid=server_pid,
            token=token,
        )
        res["opened_via"] = "rex_open"

    if dry_run or return_url:
        print(json.dumps(res, ensure_ascii=False))
    elif not res.get("opened_via"):
        _open_url(res["url"])
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        sys.stderr.write(f"{exc}\n")
        raise SystemExit(1)
