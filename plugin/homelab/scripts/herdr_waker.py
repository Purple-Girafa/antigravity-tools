"""Herdr idle/done terminal wake-up helper for inbound NATS messages."""

from __future__ import annotations

import collections
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from inbox_store import InboxStore

WAKE_FIXED_TEXT = "You have NATS messages"
WAKE_BATCH_DEBOUNCE_S = 0.4
WAKE_RECHECK_S = 2.0
WAKE_READY_STATES = frozenset({"idle", "done"})
DEFAULT_MAX_WAKES_PER_HOUR = 12
WAKE_WINDOW_S = 3600.0
RULE_LINE_RE = re.compile(r"^[\u2500\u2501-]{20,}$")


def is_input_line_empty(screen_text: str) -> bool:
    """Return True ONLY when the bottom input box between two horizontal rules
    clearly shows an empty `>` prompt line and no extra draft lines.

    Fails closed (returns False) on any unreadable, missing, or non-empty input box
    so a half-typed draft (even one older than Herdr's 60 s draft_wait) is never sent.
    """
    if not isinstance(screen_text, str) or not screen_text:
        return False
    lines = screen_text.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    if len(lines) < 3:
        return False

    bottom_rule: int | None = None
    search_start = max(0, len(lines) - 6)
    for idx in range(len(lines) - 1, search_start - 1, -1):
        if RULE_LINE_RE.match(lines[idx].strip()):
            bottom_rule = idx
            break
    if bottom_rule is None:
        return False

    top_rule: int | None = None
    for idx in range(bottom_rule - 1, -1, -1):
        if RULE_LINE_RE.match(lines[idx].strip()):
            top_rule = idx
            break
    if top_rule is None:
        return False

    box = lines[top_rule + 1 : bottom_rule]
    if not box:
        return False

    first = box[0].lstrip()
    if not first.startswith(">"):
        return False
    if first[1:].strip() != "":
        return False
    return all(line.strip() == "" for line in box[1:])


def _log(msg: str) -> None:
    print(f"[agy-nats-bridge] {msg}", file=sys.stderr, flush=True)


def find_hc_binary() -> str | None:
    found = shutil.which("hc")
    if found:
        return found
    for candidate in (
        Path.home() / ".local/bin/hc",
        Path("/opt/homebrew/bin/hc"),
        Path("/usr/local/bin/hc"),
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _default_hourly_cap() -> int:
    raw = os.environ.get("AGY_HERDR_MAX_WAKES_PER_HOUR", "").strip()
    if raw:
        try:
            v = int(raw)
            if v >= 1:
                return v
        except ValueError:
            pass
    return DEFAULT_MAX_WAKES_PER_HOUR


class HerdrWaker:
    """Wakes an idle or done Herdr terminal at most once per unread DM batch.

    - Sends ONLY the fixed sentence `WAKE_FIXED_TEXT` (never message text).
    - NEVER wakes while the terminal state is working, blocked, or error.
    - NEVER wakes on broadcasts (only direct DMs or session messages).
    - Enforces a sliding hourly wake cap (`max_wakes_per_hour`).
    - Falls back silently to the inbox file if `hc` or `HC_TERMINAL_ID` is absent.
    """

    def __init__(
        self,
        inbox: InboxStore,
        terminal_id: str | None = None,
        *,
        hc_bin: str | None = None,
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        debounce_s: float = WAKE_BATCH_DEBOUNCE_S,
        recheck_s: float = WAKE_RECHECK_S,
        max_wakes_per_hour: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._lock = threading.Lock()
        self.inbox = inbox
        self.terminal_id = (
            terminal_id
            if terminal_id is not None
            else (
                os.environ.get("AGY_HERDR_TERMINAL")
                or os.environ.get("HC_TERMINAL_ID")
                or ""
            ).strip()
        ) or None
        self.hc_bin = hc_bin if hc_bin is not None else find_hc_binary()
        self._runner = runner
        self._debounce_s = debounce_s
        self._recheck_s = recheck_s
        self._max_wakes_per_hour = (
            max_wakes_per_hour
            if max_wakes_per_hour is not None
            else _default_hourly_cap()
        )
        self._clock = clock

        self._event = threading.Event()
        self._stop = False
        self._woken_seq = 0
        self._wake_times: collections.deque[float] = collections.deque()
        self._thread: threading.Thread | None = None

    def set_inbox(self, inbox: InboxStore) -> None:
        with self._lock:
            self.inbox = inbox
            self._woken_seq = 0

    @property
    def enabled(self) -> bool:
        return bool(self.terminal_id and self.hc_bin)

    def start(self) -> None:
        if not self.enabled or self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def notify_inbound(self) -> None:
        if self.enabled:
            self._event.set()

    def stop(self) -> None:
        self._stop = True
        self._event.set()

    def _within_hourly_cap(self, now: float) -> bool:
        cutoff = now - WAKE_WINDOW_S
        while self._wake_times and self._wake_times[0] <= cutoff:
            self._wake_times.popleft()
        return len(self._wake_times) < self._max_wakes_per_hour

    def _record_wake(self, now: float, latest_seq: int) -> None:
        self._wake_times.append(now)
        self._woken_seq = latest_seq

    def _terminal_wake_state(self) -> str | None:
        """Return 'idle' or 'done' when the Herdr terminal is ready to wake, else None."""
        if not self.enabled:
            return None
        try:
            proc = self._runner(
                [self.hc_bin, "get", "--json", self.terminal_id],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode != 0:
                return None
            doc = json.loads(proc.stdout)
            if not isinstance(doc, dict) or doc.get("state") != "live":
                return None
            status = doc.get("status")
            if isinstance(status, dict):
                st = status.get("state")
                if st in WAKE_READY_STATES:
                    return st
            return None
        except Exception:
            return None

    def _input_is_empty(self) -> bool:
        """Read the Herdr terminal screen and verify the input line is clearly empty."""
        if not self.enabled:
            return False
        try:
            proc = self._runner(
                [self.hc_bin, "read", "--json", self.terminal_id],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode != 0:
                return False
            doc = json.loads(proc.stdout)
            if not isinstance(doc, dict) or doc.get("complete") is not True:
                return False
            text = doc.get("text")
            return isinstance(text, str) and is_input_line_empty(text)
        except Exception:
            return False

    def try_wake_once(self) -> bool:
        """Attempt one wake if wakeable unread messages exist, under hourly cap, terminal idle/done, and input box empty."""
        if not self.enabled:
            return False
        with self._lock:
            inbox = self.inbox
            woken_seq = self._woken_seq
            now = self._clock()
            if not self._within_hourly_cap(now):
                return False
        latest = inbox.latest_wakeable_seq()
        if latest == 0 or latest <= woken_seq:
            return False
        wake_state = self._terminal_wake_state()
        if wake_state is None:
            return False
        if not self._input_is_empty():
            return False
        # Re-check after `hc get` + `hc read` in case a hook just drained the inbox.
        latest = inbox.latest_wakeable_seq()
        if latest == 0 or latest <= woken_seq:
            return False
        try:
            proc = self._runner(
                [
                    self.hc_bin,
                    "send",
                    "--if",
                    "idle",
                    self.terminal_id,
                    WAKE_FIXED_TEXT,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except subprocess.TimeoutExpired:
            # A timed-out `hc send` usually means a person is typing a draft; stop
            # retrying this batch so the wake text is never appended to their draft.
            with self._lock:
                self._woken_seq = max(self._woken_seq, latest)
            _log(
                f"wake send timed out on {self.terminal_id}; suppressing retries for "
                f"batch up to seq={latest} (hooks will deliver on next turn)"
            )
            return False
        except Exception:
            return False

        if proc.returncode == 0:
            with self._lock:
                self._record_wake(self._clock(), latest)
            _log(
                f"woke {wake_state} Herdr terminal {self.terminal_id} for batch up to seq={latest}"
            )
            return True

        # `hc send --if` only accepts `idle` or `working`; when a finished unseen
        # window reports `done`, `--if idle` returns `status_mismatch`. Re-verify
        # `done`, empty input line, and unread state immediately before sending
        # without `--if` (never `--force`).
        err_text = f"{proc.stderr or ''}\n{proc.stdout or ''}".lower()
        if wake_state == "done" and "status_mismatch" in err_text:
            if self._terminal_wake_state() != "done":
                return False
            if not self._input_is_empty():
                return False
            latest = inbox.latest_wakeable_seq()
            if latest == 0 or latest <= woken_seq:
                return False
            try:
                proc2 = self._runner(
                    [self.hc_bin, "send", self.terminal_id, WAKE_FIXED_TEXT],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                with self._lock:
                    self._woken_seq = max(self._woken_seq, latest)
                _log(
                    f"wake fallback send timed out on {self.terminal_id}; suppressing retries "
                    f"for batch up to seq={latest} (hooks will deliver on next turn)"
                )
                return False
            except Exception:
                return False
            if proc2.returncode == 0:
                with self._lock:
                    self._record_wake(self._clock(), latest)
                _log(
                    f"woke done Herdr terminal {self.terminal_id} for batch up to seq={latest}"
                )
                return True
        return False

    def _loop(self) -> None:
        while not self._stop:
            triggered = self._event.wait(timeout=self._recheck_s)
            if self._stop:
                break
            if triggered:
                self._event.clear()
                if self._debounce_s > 0:
                    time.sleep(self._debounce_s)
                    self._event.clear()
            self.try_wake_once()
