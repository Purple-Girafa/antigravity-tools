#!/usr/bin/env python3
"""Unit tests for memory_sync_hook.py (hermetic, no git/bash dependency)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "plugin" / "homelab" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import memory_sync_hook as msh  # noqa: E402


class MemorySyncHookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        (self.repo / "scripts").mkdir()
        (self.repo / "scripts" / "sync-pull.sh").write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )
        (self.repo / "scripts" / "sync-push.sh").write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_session_start_surfaces_pull_warning(self):
        seen: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            seen.append(list(cmd))
            return subprocess.CompletedProcess(
                cmd, 0, stdout="WARNING: off main\n", stderr=""
            )

        res = msh.handle_hook(
            {"hookEventName": "SessionStart"}, repo=self.repo, runner=fake_run
        )
        self.assertIn("injectSteps", res)
        self.assertIn(
            "WARNING: off main", res["injectSteps"][0]["systemMessage"]["systemMessage"]
        )
        self.assertEqual(seen[0][0], "bash")
        self.assertTrue(seen[0][1].endswith("sync-pull.sh"))

    def test_stop_noop_when_memory_clean(self):
        seen: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            seen.append(list(cmd))
            if cmd[0] == "git":
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise AssertionError("sync-push.sh must not run when memory/ is clean")

        res = msh.handle_hook(
            {"hookEventName": "Stop"}, repo=self.repo, runner=fake_run
        )
        self.assertEqual(res, {})
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][0], "git")

    def test_stop_surfaces_exit_2_secret_block_once(self):
        def fake_run(cmd, **_kwargs):
            if cmd[0] == "git":
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=" M memory/note.md\n", stderr=""
                )
            return subprocess.CompletedProcess(
                cmd, 2, stdout="", stderr="PUSH BLOCKED: secret detected\n"
            )

        res = msh.handle_hook(
            {"hookEventName": "Stop", "continuationActive": False},
            repo=self.repo,
            runner=fake_run,
        )
        self.assertEqual(res.get("decision"), "continue")
        self.assertIn("exit 2", res.get("reason", ""))

        # Guard against stop-hook loop when continuationActive is already true.
        res2 = msh.handle_hook(
            {"hookEventName": "Stop", "continuationActive": True},
            repo=self.repo,
            runner=fake_run,
        )
        self.assertEqual(res2, {})

    def test_stop_surfaces_exit_1_failure(self):
        def fake_run(cmd, **_kwargs):
            if cmd[0] == "git":
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=" M memory/note.md\n", stderr=""
                )
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="claude-memory: PUSH BLOCKED\n"
            )

        res = msh.handle_hook(
            {"hookEventName": "Stop", "continuationActive": False},
            repo=self.repo,
            runner=fake_run,
        )
        self.assertEqual(res.get("decision"), "continue")
        self.assertIn("exit 1", res.get("reason", ""))

    def test_stop_redacts_secret_lines_keeps_only_file_and_rule(self):
        secret_val = "synthetic-credential-value-987654321"
        scanner_err = (
            "claude-memory: PUSH BLOCKED - secrets detected in memory files\n"
            "SECRET DETECTED in /tmp/repo/memory/home/leak.md:\n"
            f"12: token = {secret_val}\n"
            "  Pattern: token-pattern-rule\n"
        )

        def fake_run(cmd, **_kwargs):
            if cmd[0] == "git":
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=" M memory/home/leak.md\n", stderr=""
                )
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr=scanner_err)

        res = msh.handle_hook(
            {"hookEventName": "Stop", "continuationActive": False},
            repo=self.repo,
            runner=fake_run,
        )
        reason = res.get("reason", "")
        self.assertEqual(res.get("decision"), "continue")
        self.assertIn("leak.md", reason)
        self.assertIn("token-pattern-rule", reason)
        self.assertNotIn(secret_val, reason)

    def test_timeout_kills_entire_process_group(self):
        import os
        import time

        pid_file = self.repo / "child.pid"
        script = self.repo / "scripts" / "sync-pull.sh"
        script.write_text(
            f"#!/bin/sh\nsleep 30 &\necho $! > '{pid_file}'\nwait\n",
            encoding="utf-8",
        )
        os.chmod(script, 0o700)

        msh.run_in_process_group(["sh", str(script)], timeout=0.3)
        deadline = time.monotonic() + 2.0
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"child pid {child_pid} survived timeout")

    def test_session_start_slow_pull_finishes_in_background_not_killed(self):
        import os
        import time

        marker = self.repo / "pull-state.txt"
        script = self.repo / "scripts" / "sync-pull.sh"
        script.write_text(
            f"#!/bin/sh\necho started > '{marker}'\nsleep 0.4\necho finished > '{marker}'\n",
            encoding="utf-8",
        )
        os.chmod(script, 0o700)

        t0 = time.monotonic()
        res = msh.handle_hook(
            {"hookEventName": "SessionStart"},
            repo=self.repo,
            pull_timeout=0.15,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(res, {})
        self.assertLess(elapsed, 0.35)

        deadline = time.monotonic() + 2.0
        content = ""
        while time.monotonic() < deadline:
            if marker.exists():
                content = marker.read_text(encoding="utf-8").strip()
                if content == "finished":
                    break
            time.sleep(0.05)
        self.assertEqual(content, "finished")

    def test_repo_dir_prefers_antigravity_env_over_claude_env(self):
        env = {
            "ANTIGRAVITY_MEMORY_DIR": "/tmp/ag-mem",
            "CLAUDE_MEMORY_DIR": "/tmp/cc-mem",
        }
        self.assertEqual(msh.repo_dir(env=env), Path("/tmp/ag-mem"))
        self.assertEqual(
            msh.repo_dir(env={"CLAUDE_MEMORY_DIR": "/tmp/cc-mem"}),
            Path("/tmp/cc-mem"),
        )

    def test_standalone_git_env_sets_git_config_global_when_present(self):
        cfg = self.repo / "gitconfig"
        cfg.write_text("[user]\n\tname = Test\n", encoding="utf-8")
        out_env = msh.standalone_git_env(base_env={}, config_path=cfg)
        self.assertEqual(out_env.get("GIT_CONFIG_GLOBAL"), str(cfg))

        # Preserve explicit caller override if already set.
        out_env2 = msh.standalone_git_env(
            base_env={"GIT_CONFIG_GLOBAL": "/custom/gitconfig"}, config_path=cfg
        )
        self.assertEqual(out_env2.get("GIT_CONFIG_GLOBAL"), "/custom/gitconfig")


if __name__ == "__main__":
    unittest.main()
