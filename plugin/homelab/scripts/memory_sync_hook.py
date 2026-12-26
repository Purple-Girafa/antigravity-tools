#!/usr/bin/env python3
"""Antigravity lifecycle hook wrapping claude-memory sync-pull.sh and sync-push.sh.

- SessionStart: runs sync-pull.sh (5-min cooldown, branch-guarded) in its own
  process group so timeouts cleanly terminate child processes.
- Stop: checks if memory/ has local changes; if so, runs sync-push.sh in its
  own process group. Surfaces ANY non-zero exit (both exit 2 and exit 1) when
  continuationActive is false, passing ONLY sanitized file paths and rule names
  (never raw matched secret lines).
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping

SECRET_FILE_RE = re.compile(r"SECRET DETECTED in ([^:\r\n]+):?")
PATTERN_RE = re.compile(r"^\s*Pattern:\s*(.+)$")
PUSH_BLOCKED_RE = re.compile(r"^claude-memory:\s*PUSH BLOCKED\b(.*)$")
FATAL_RE = re.compile(r"^secret-scan:\s*FATAL\b(.*)$")
DEFAULT_STANDALONE_GITCONFIG = "~/.config/antigravity-homelab/gitconfig"


def repo_dir(env: Mapping[str, str] | None = None) -> Path:
    e = env if env is not None else os.environ
    for key in ("ANTIGRAVITY_MEMORY_DIR", "CLAUDE_MEMORY_DIR"):
        val = e.get(key)
        if val:
            return Path(os.path.expanduser(val))
    return Path.home() / "CodeLocal" / "GitOps" / "claude-memory"


def standalone_git_env(
    base_env: Mapping[str, str] | None = None,
    config_path: Path | None = None,
) -> dict[str, str]:
    """Return process env with standalone GIT_CONFIG_GLOBAL when present and unset."""
    out = dict(base_env if base_env is not None else os.environ)
    if out.get("GIT_CONFIG_GLOBAL"):
        return out
    cfg = (
        config_path
        if config_path is not None
        else Path(os.path.expanduser(DEFAULT_STANDALONE_GITCONFIG))
    )
    if cfg.is_file():
        out["GIT_CONFIG_GLOBAL"] = str(cfg)
    return out


def run_in_process_group(
    cmd: list[str],
    *,
    timeout: float,
    stdin=subprocess.DEVNULL,
    capture_output: bool = True,
    text: bool = True,
    check: bool = False,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run cmd in its own process group; on timeout terminate/kill the entire group."""
    _ = (capture_output, check)
    proc = subprocess.Popen(
        cmd,
        stdin=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        env=dict(env) if env is not None else standalone_git_env(),
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout=out, stderr=err)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.communicate(timeout=1.0)
            except Exception:
                pass
        return subprocess.CompletedProcess(cmd, 124, stdout="", stderr="timeout")


def run_pull_never_kill(
    cmd: list[str],
    *,
    timeout: float,
    stdin=subprocess.DEVNULL,
    capture_output: bool = True,
    text: bool = True,
    check: bool = False,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """Run sync-pull.sh detached; if slower than `timeout`, let it finish in the background.

    Killing a pull mid-flight can leave another agent's edits stashed or a rebase
    half done. Using an unlinked TemporaryFile for stdout ensures the detached
    child never receives SIGPIPE when the hook exits and leaves no temp file behind.
    """
    _ = (capture_output, text, check)
    out_f = tempfile.TemporaryFile(mode="w+b")
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=stdin,
            stdout=out_f,
            stderr=subprocess.DEVNULL,
            env=dict(env) if env is not None else standalone_git_env(),
            start_new_session=True,
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            # Leave detached child running cleanly so stash/rebase/stash-pop finishes.
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        out_f.seek(0)
        stdout_text = out_f.read().decode("utf-8", errors="replace")
        return subprocess.CompletedProcess(
            cmd, proc.returncode, stdout=stdout_text, stderr=""
        )
    finally:
        out_f.close()


def sanitize_scanner_output(raw: str) -> str:
    """Extract only file paths and rule/pattern names; never leak matched secret lines."""
    findings: list[str] = []
    current_file: str | None = None
    has_generic_block = False

    for line in (raw or "").splitlines():
        m_file = SECRET_FILE_RE.search(line)
        if m_file:
            current_file = m_file.group(1).strip()
            findings.append(f"file={current_file}")
            continue
        m_pat = PATTERN_RE.match(line)
        if m_pat:
            pat = m_pat.group(1).strip()
            if current_file:
                findings[-1] = f"file={current_file} rule={pat}"
                current_file = None
            else:
                findings.append(f"rule={pat}")
            continue
        if PUSH_BLOCKED_RE.match(line) or FATAL_RE.match(line):
            has_generic_block = True

    if findings:
        return "; ".join(findings)
    if has_generic_block:
        return "secret scan or push guard blocked commit (run bash scripts/sync-push.sh locally to inspect)"
    return (
        "sync-push exited non-zero (run bash scripts/sync-push.sh locally to inspect)"
    )


def handle_hook(
    payload: dict[str, Any],
    repo: Path | None = None,
    runner=None,
    *,
    pull_timeout: float = 12.0,
) -> dict[str, Any]:
    rdir = repo if repo is not None else repo_dir()
    scripts = rdir / "scripts"
    if not scripts.is_dir():
        return {}

    event = str(payload.get("hookEventName") or "")

    if event == "SessionStart":
        pull = scripts / "sync-pull.sh"
        if not pull.is_file():
            return {}
        pull_runner = runner if runner is not None else run_pull_never_kill
        try:
            proc = pull_runner(
                ["bash", str(pull)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=pull_timeout,
                check=False,
            )
            warn = (proc.stdout or "").strip()
            if warn:
                return {"injectSteps": [{"systemMessage": {"systemMessage": warn}}]}
        except Exception:
            pass
        return {}

    if event == "Stop":
        push = scripts / "sync-push.sh"
        if not push.is_file():
            return {}
        stop_runner = runner if runner is not None else run_in_process_group
        try:
            st = stop_runner(
                ["git", "-C", str(rdir), "status", "--porcelain", "--", "memory/"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if st.returncode != 0 or not st.stdout.strip():
                return {}
        except Exception:
            return {}

        try:
            proc = stop_runner(
                ["bash", str(push)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            if proc.returncode != 0 and not payload.get("continuationActive"):
                summary = sanitize_scanner_output(
                    f"{proc.stderr or ''}\n{proc.stdout or ''}"
                )
                return {
                    "decision": "continue",
                    "reason": f"Memory sync-push blocked/failed (exit {proc.returncode}): {summary}",
                }
        except Exception:
            pass
        return {}

    return {}


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}

    try:
        result = handle_hook(payload)
    except Exception:
        result = {}

    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
