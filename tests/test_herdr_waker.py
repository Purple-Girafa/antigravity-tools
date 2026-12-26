#!/usr/bin/env python3
"""Unit tests for HerdrWaker timeout and draft-protection behavior."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "plugin" / "homelab" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from herdr_waker import HerdrWaker  # noqa: E402
from inbox_store import InboxStore  # noqa: E402

EMPTY_SCREEN = f"output\n{'─' * 40}\n>\n{'─' * 40}\nesc to cancel   auto\n"
EMPTY_READ_JSON = json.dumps({"complete": True, "how": "screen", "text": EMPTY_SCREEN})


class HerdrWakerDraftSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.inbox = InboxStore(Path(self.tmp.name) / "state", handle="antigravity")

    def tearDown(self):
        self.tmp.cleanup()

    def test_timed_out_send_stops_retrying_same_batch_idle(self):
        send_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            if cmd[1] == "get":
                doc = {"address": "t108", "state": "live", "status": {"state": "idle"}}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            if cmd[1] == "read":
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=EMPTY_READ_JSON, stderr=""
                )
            send_calls.append(list(cmd))
            raise subprocess.TimeoutExpired(cmd, timeout=10)

        waker = HerdrWaker(
            self.inbox,
            terminal_id="t108",
            hc_bin="/fake/hc",
            runner=fake_run,
            debounce_s=0.0,
        )
        self.inbox.append("hello", {"kind": "session", "msg_id": "m1"})

        # Simulate repeated 2-second loop ticks while the user is typing a draft.
        self.assertFalse(waker.try_wake_once())
        self.assertFalse(waker.try_wake_once())
        self.assertFalse(waker.try_wake_once())
        # Must stop after the first timeout so the draft is never concatenated and sent.
        self.assertEqual(len(send_calls), 1)

        # A brand-new message arriving later starts a new batch (still at most once).
        self.inbox.append("second", {"kind": "session", "msg_id": "m2"})
        self.assertFalse(waker.try_wake_once())
        self.assertFalse(waker.try_wake_once())
        self.assertEqual(len(send_calls), 2)

    def test_timed_out_send_on_done_does_not_fallback_or_retry(self):
        send_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            if cmd[1] == "get":
                doc = {"address": "t108", "state": "live", "status": {"state": "done"}}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            if cmd[1] == "read":
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=EMPTY_READ_JSON, stderr=""
                )
            send_calls.append(list(cmd))
            raise subprocess.TimeoutExpired(cmd, timeout=10)

        waker = HerdrWaker(
            self.inbox,
            terminal_id="t108",
            hc_bin="/fake/hc",
            runner=fake_run,
            debounce_s=0.0,
        )
        self.inbox.append("hello done", {"kind": "session", "msg_id": "m-d1"})

        self.assertFalse(waker.try_wake_once())
        self.assertFalse(waker.try_wake_once())
        # Must NOT fall back to plain `hc send` after timeout and must NOT retry.
        self.assertEqual(len(send_calls), 1)
        self.assertIn("--if", send_calls[0])

    def test_done_only_falls_back_on_status_mismatch(self):
        send_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            if cmd[1] == "get":
                doc = {"address": "t108", "state": "live", "status": {"state": "done"}}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            if cmd[1] == "read":
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=EMPTY_READ_JSON, stderr=""
                )
            send_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="blocked")

        waker = HerdrWaker(
            self.inbox,
            terminal_id="t108",
            hc_bin="/fake/hc",
            runner=fake_run,
            debounce_s=0.0,
        )
        self.inbox.append("hello blocked", {"kind": "session", "msg_id": "m-b1"})

        self.assertFalse(waker.try_wake_once())
        # Must NOT fall back to plain `hc send` when failure was not status_mismatch.
        self.assertEqual(len(send_calls), 1)

    def test_fresh_draft_blocks_wake(self):
        rule = "─" * 40
        draft_screen = f"output\n{rule}\n> typing right now\n{rule}\nauto · Gemini\n"
        send_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            if cmd[1] == "get":
                doc = {"address": "t108", "state": "live", "status": {"state": "idle"}}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            if cmd[1] == "read":
                doc = {"complete": True, "how": "screen", "text": draft_screen}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            send_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        waker = HerdrWaker(
            self.inbox,
            terminal_id="t108",
            hc_bin="/fake/hc",
            runner=fake_run,
            debounce_s=0.0,
        )
        self.inbox.append("hello", {"kind": "session", "msg_id": "m-fd"})
        self.assertFalse(waker.try_wake_once())
        self.assertEqual(send_calls, [])

    def test_old_draft_blocks_wake_even_when_send_would_succeed(self):
        rule = "─" * 40
        # Draft left 2 minutes ago: `hc send` would succeed immediately if called!
        old_draft_screen = (
            f"output\n{rule}\n> please deploy stack \nsecond draft line\n{rule}\nauto\n"
        )
        send_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            if cmd[1] == "get":
                doc = {"address": "t108", "state": "live", "status": {"state": "done"}}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            if cmd[1] == "read":
                doc = {"complete": True, "how": "screen", "text": old_draft_screen}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            send_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        waker = HerdrWaker(
            self.inbox,
            terminal_id="t108",
            hc_bin="/fake/hc",
            runner=fake_run,
            debounce_s=0.0,
        )
        self.inbox.append("hello", {"kind": "session", "msg_id": "m-od"})
        self.assertFalse(waker.try_wake_once())
        self.assertEqual(send_calls, [])

    def test_empty_input_line_allows_wake(self):
        rule = "─" * 40
        empty_screen = f"output\n{rule}\n>\n{rule}\nesc to cancel   auto · Gemini\n"
        send_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            if cmd[1] == "get":
                doc = {"address": "t108", "state": "live", "status": {"state": "idle"}}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            if cmd[1] == "read":
                doc = {"complete": True, "how": "screen", "text": empty_screen}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            send_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        waker = HerdrWaker(
            self.inbox,
            terminal_id="t108",
            hc_bin="/fake/hc",
            runner=fake_run,
            debounce_s=0.0,
        )
        self.inbox.append("hello", {"kind": "session", "msg_id": "m-emp"})
        self.assertTrue(waker.try_wake_once())
        self.assertEqual(len(send_calls), 1)

    def test_unreadable_screen_blocks_wake_fail_closed(self):
        bad_read_responses = [
            subprocess.CompletedProcess(["hc", "read"], 1, stdout="", stderr="err"),
            subprocess.CompletedProcess(
                ["hc", "read"], 0, stdout="not-json", stderr=""
            ),
            subprocess.CompletedProcess(
                ["hc", "read"],
                0,
                stdout=json.dumps({"complete": False, "text": ""}),
                stderr="",
            ),
            subprocess.CompletedProcess(
                ["hc", "read"],
                0,
                stdout=json.dumps(
                    {"complete": True, "text": "random screen without rules"}
                ),
                stderr="",
            ),
        ]
        for idx, bad_resp in enumerate(bad_read_responses):
            send_calls: list[list[str]] = []

            def fake_run(cmd, _resp=bad_resp, _calls=send_calls, **_kwargs):
                if cmd[1] == "get":
                    doc = {
                        "address": "t108",
                        "state": "live",
                        "status": {"state": "idle"},
                    }
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(doc), stderr=""
                    )
                if cmd[1] == "read":
                    return _resp
                _calls.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            inbox = InboxStore(Path(self.tmp.name) / f"u{idx}", handle="antigravity")
            inbox.append("hello", {"kind": "session", "msg_id": f"m-u{idx}"})
            waker = HerdrWaker(
                inbox,
                terminal_id="t108",
                hc_bin="/fake/hc",
                runner=fake_run,
                debounce_s=0.0,
            )
            self.assertFalse(waker.try_wake_once(), f"case {idx} must fail closed")
            self.assertEqual(send_calls, [], f"case {idx} must not send")

    def test_fallback_send_rechecks_input_line_and_aborts_if_draft_appeared(self):
        rule = "─" * 40
        empty_screen = f"output\n{rule}\n>\n{rule}\nauto\n"
        draft_screen = f"output\n{rule}\n> user started typing\n{rule}\nauto\n"
        read_count = [0]
        send_calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            if cmd[1] == "get":
                doc = {"address": "t108", "state": "live", "status": {"state": "done"}}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            if cmd[1] == "read":
                read_count[0] += 1
                screen = empty_screen if read_count[0] == 1 else draft_screen
                doc = {"complete": True, "how": "screen", "text": screen}
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=json.dumps(doc), stderr=""
                )
            send_calls.append(list(cmd))
            if "--if" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr="status_mismatch"
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        waker = HerdrWaker(
            self.inbox,
            terminal_id="t108",
            hc_bin="/fake/hc",
            runner=fake_run,
            debounce_s=0.0,
        )
        self.inbox.append("hello", {"kind": "session", "msg_id": "m-fb"})
        self.assertFalse(waker.try_wake_once())
        self.assertEqual(read_count[0], 2)
        # Only `--if idle` ran; plain fallback `hc send` was aborted after 2nd read saw draft!
        self.assertEqual(len(send_calls), 1)
        self.assertIn("--if", send_calls[0])


if __name__ == "__main__":
    unittest.main()
