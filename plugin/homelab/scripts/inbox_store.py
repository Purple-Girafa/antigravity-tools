#!/usr/bin/env python3
"""Owner-only (0600) per-handle locked ephemeral JSONL inbox store for NATS messages.

Security and reliability properties:
- Per-handle isolation: each granted session handle owns its own inbox files
  (`nats-inbox-<handle>.jsonl`, `.meta.json`, `.lock`), preventing two sessions
  from stealing each other's messages or triggering cross-session wakes.
- Two-phase delivery: `lease_undelivered()` holds a short lease while keeping
  message bodies on disk until output is actually flushed; `ack_delivered()`
  scrubs the delivered bodies immediately afterward so decrypted e2e payloads
  never linger on disk, while a crash/timeout before flush never loses messages.
- Overflow visibility: if unread count exceeds MAX_UNDELIVERED_ITEMS, dropped
  messages are counted in `.meta.json`, logged to stderr, and surfaced on the
  next delivery.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_CONTENT_BYTES = 65536
MAX_UNDELIVERED_ITEMS = 200
MAX_META_VAL_LEN = 512
DEFAULT_LEASE_TTL_S = 30.0
SAFE_HANDLE_RE = re.compile(r"[^A-Za-z0-9_-]+")


def sanitize_handle(handle: str | None) -> str:
    raw = (handle or "").strip()
    cleaned = SAFE_HANDLE_RE.sub("_", raw).strip("_")
    return cleaned[:64] or "antigravity"


def default_inbox_dir() -> Path:
    env = os.environ.get("AGY_NATS_INBOX_DIR")
    if env:
        return Path(os.path.expanduser(env))
    return Path.home() / ".gemini" / "state"


def _ensure_secure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _rfc3339_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_meta(meta: Any) -> dict[str, str]:
    if not isinstance(meta, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in meta.items():
        if not isinstance(k, str):
            continue
        if isinstance(v, (str, int, float, bool)):
            s = str(v)
            if len(s) > MAX_META_VAL_LEN:
                s = s[:MAX_META_VAL_LEN] + "..."
            out[k] = s
    return out


def is_wake_eligible(meta: dict[str, str]) -> bool:
    """Return True only for direct DMs or session messages (never broadcasts)."""
    kind = (meta.get("kind") or "").lower()
    subject = meta.get("subject") or ""
    if kind == "broadcast" or ".broadcast." in subject:
        return False
    if kind in ("session", "dm"):
        return True
    if ".dm." in subject:
        return True
    return False


def record_terminal_handle(state_dir: Path, terminal_id: str, handle: str) -> None:
    """Record which granted handle belongs to a Herdr terminal (no message data)."""
    safe_term = sanitize_handle(terminal_id)
    safe_handle = sanitize_handle(handle)
    _ensure_secure_dir(state_dir)
    target = state_dir / f"handle-by-terminal-{safe_term}.txt"
    tmp = state_dir / f"handle-by-terminal-{safe_term}.{os.getpid()}.tmp"
    fd = os.open(str(tmp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(f"{safe_handle}\n")
            f.flush()
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def resolve_handle_for_hook(state_dir: Path | None = None) -> str:
    """Resolve the session handle for lifecycle hooks."""
    explicit = (os.environ.get("AGY_NATS_HANDLE") or "").strip()
    if explicit:
        return sanitize_handle(explicit)
    sdir = state_dir if state_dir is not None else default_inbox_dir()
    term_id = (
        os.environ.get("AGY_HERDR_TERMINAL") or os.environ.get("HC_TERMINAL_ID") or ""
    ).strip()
    if term_id:
        ptr = sdir / f"handle-by-terminal-{sanitize_handle(term_id)}.txt"
        try:
            val = ptr.read_text(encoding="utf-8").strip()
            if val:
                return sanitize_handle(val)
        except OSError:
            pass
    return sanitize_handle(os.environ.get("NATS_SESSION_NAME") or "antigravity")


class InboxStore:
    def __init__(self, state_dir: Path | None = None, handle: str | None = None):
        self.dir = state_dir if state_dir is not None else default_inbox_dir()
        self.handle = sanitize_handle(
            handle
            if handle is not None
            else os.environ.get("NATS_SESSION_NAME") or "antigravity"
        )
        prefix = f"nats-inbox-{self.handle}"
        self.inbox_path = self.dir / f"{prefix}.jsonl"
        self.meta_path = self.dir / f"{prefix}.meta.json"
        self.lock_path = self.dir / f"{prefix}.lock"

    def _with_lock(self, fn):
        _ensure_secure_dir(self.dir)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, "r+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                return fn()
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def _read_meta_unlocked(self, items: list[dict[str, Any]]) -> dict[str, int]:
        seq = 0
        dropped = 0
        if self.meta_path.exists():
            try:
                doc = json.loads(self.meta_path.read_text(encoding="utf-8"))
                if isinstance(doc, dict):
                    seq = int(doc.get("seq", 0))
                    dropped = int(doc.get("dropped_overflow", 0))
            except (OSError, ValueError, TypeError):
                pass
        for item in items:
            s = item.get("seq")
            if isinstance(s, int) and s > seq:
                seq = s
        return {"seq": seq, "dropped_overflow": max(0, dropped)}

    def _write_meta_unlocked(self, meta: dict[str, int]) -> None:
        tmp = self.dir / f"nats-inbox-{self.handle}.meta.{os.getpid()}.tmp"
        fd = os.open(str(tmp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(meta, separators=(",", ":")) + "\n")
                f.flush()
            os.replace(tmp, self.meta_path)
            os.chmod(self.meta_path, 0o600)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _read_all_unlocked(self) -> list[dict[str, Any]]:
        if not self.inbox_path.exists():
            return []
        items: list[dict[str, Any]] = []
        try:
            with self.inbox_path.open("r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict) and not obj.get("delivered"):
                            items.append(obj)
                    except json.JSONDecodeError:
                        continue
        except OSError:
            return []
        return items

    def _write_all_unlocked(self, items: list[dict[str, Any]]) -> None:
        tmp = self.dir / f"nats-inbox-{self.handle}.{os.getpid()}.tmp"
        fd = os.open(str(tmp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for item in items:
                    f.write(json.dumps(item, separators=(",", ":")) + "\n")
                f.flush()
            os.replace(tmp, self.inbox_path)
            os.chmod(self.inbox_path, 0o600)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def scrub_delivered(self) -> int:
        """Remove any legacy delivered entries from disk immediately."""
        if not self.inbox_path.exists():
            return 0

        def _op() -> int:
            raw_count = 0
            try:
                with self.inbox_path.open("r", encoding="utf-8") as f:
                    raw_count = sum(1 for line in f if line.strip())
            except OSError:
                return 0
            undel = self._read_all_unlocked()
            removed = max(0, raw_count - len(undel))
            if removed > 0:
                self._write_all_unlocked(undel)
            return removed

        return self._with_lock(_op)

    def append(
        self, content: str, meta: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if not isinstance(content, str):
            content = json.dumps(content)
        raw_bytes = content.encode("utf-8", errors="replace")
        truncated = False
        if len(raw_bytes) > MAX_CONTENT_BYTES:
            content = (
                raw_bytes[:MAX_CONTENT_BYTES].decode("utf-8", errors="ignore")
                + "\n...[truncated]"
            )
            truncated = True
        clean_meta = _sanitize_meta(meta)
        wakeable = is_wake_eligible(clean_meta)

        def _op() -> dict[str, Any]:
            items = self._read_all_unlocked()
            st_meta = self._read_meta_unlocked(items)
            next_seq = st_meta["seq"] + 1
            rec = {
                "seq": next_seq,
                "received_at": _rfc3339_now(),
                "truncated": truncated,
                "wake_eligible": wakeable,
                "meta": clean_meta,
                "content": content,
            }
            items.append(rec)
            if len(items) > MAX_UNDELIVERED_ITEMS:
                overflow = len(items) - MAX_UNDELIVERED_ITEMS
                items = items[overflow:]
                st_meta["dropped_overflow"] += overflow
                print(
                    f"[agy-nats-bridge] inbox overflow ({self.handle}): "
                    f"dropped {overflow} oldest unread message(s)",
                    file=sys.stderr,
                    flush=True,
                )
            st_meta["seq"] = next_seq
            self._write_meta_unlocked(st_meta)
            self._write_all_unlocked(items)
            return rec

        return self._with_lock(_op)

    def lease_undelivered(
        self,
        consumer_id: str,
        limit: int = 10,
        lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
    ) -> tuple[list[dict[str, Any]], int]:
        """Phase 1 of delivery: lease up to `limit` unleased messages without erasing bodies yet."""
        if not self.inbox_path.exists():
            return [], 0

        def _op() -> tuple[list[dict[str, Any]], int]:
            items = self._read_all_unlocked()
            st_meta = self._read_meta_unlocked(items)
            now = time.time()
            leased: list[dict[str, Any]] = []
            changed = False
            for item in items:
                if len(leased) >= limit:
                    break
                lease_until = item.get("leased_until")
                if isinstance(lease_until, (int, float)) and lease_until > now:
                    continue
                item["leased_until"] = now + lease_ttl_s
                item["leased_by"] = consumer_id
                leased.append(dict(item))
                changed = True
            if changed:
                self._write_all_unlocked(items)
            return leased, st_meta["dropped_overflow"]

        return self._with_lock(_op)

    def ack_delivered(self, seqs: list[int], *, clear_dropped: int = 0) -> None:
        """Phase 2 of delivery: remove delivered bodies from disk immediately after output flush."""
        seq_set = set(seqs)
        if not seq_set and clear_dropped <= 0:
            return

        def _op() -> None:
            items = self._read_all_unlocked()
            remaining = [i for i in items if i.get("seq") not in seq_set]
            self._write_all_unlocked(remaining)
            if clear_dropped > 0:
                st_meta = self._read_meta_unlocked(remaining)
                st_meta["dropped_overflow"] = max(
                    0, st_meta["dropped_overflow"] - clear_dropped
                )
                self._write_meta_unlocked(st_meta)

        self._with_lock(_op)

    def release_lease(self, seqs: list[int]) -> None:
        """Release leases immediately if output failed before delivery completed."""
        seq_set = set(seqs)
        if not seq_set or not self.inbox_path.exists():
            return

        def _op() -> None:
            items = self._read_all_unlocked()
            changed = False
            for item in items:
                if item.get("seq") in seq_set:
                    item.pop("leased_until", None)
                    item.pop("leased_by", None)
                    changed = True
            if changed:
                self._write_all_unlocked(items)

        self._with_lock(_op)

    def claim_undelivered(
        self, consumer_id: str, limit: int = 10
    ) -> list[dict[str, Any]]:
        """Lease and immediately ack (convenience for callers without separate flush phase)."""
        leased, dropped = self.lease_undelivered(consumer_id, limit=limit)
        if leased or dropped:
            self.ack_delivered([int(m["seq"]) for m in leased], clear_dropped=dropped)
        return leased

    def read_messages(
        self,
        *,
        include_delivered: bool = False,
        mark_delivered: bool = True,
        consumer_id: str = "mcp",
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Read pending undelivered messages. When mark_delivered=True, removes them from disk."""
        _ = include_delivered
        if not mark_delivered:
            if not self.inbox_path.exists():
                return []

            def _peek() -> list[dict[str, Any]]:
                return [dict(i) for i in self._read_all_unlocked()[:limit]]

            return self._with_lock(_peek)
        return self.claim_undelivered(consumer_id, limit=limit)

    def dropped_overflow_count(self) -> int:
        if not self.meta_path.exists():
            return 0
        try:
            doc = json.loads(self.meta_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return max(0, int(doc.get("dropped_overflow", 0)))
        except (OSError, ValueError, TypeError):
            pass
        return 0

    def count_undelivered(self) -> int:
        if not self.inbox_path.exists():
            return 0
        try:
            if self.inbox_path.stat().st_size == 0:
                return 0
        except OSError:
            return 0
        return len(self._read_all_unlocked())

    def latest_unread_seq(self) -> int:
        if not self.inbox_path.exists():
            return 0
        items = self._read_all_unlocked()
        return max((int(i.get("seq", 0)) for i in items), default=0)

    def latest_wakeable_seq(self) -> int:
        if not self.inbox_path.exists():
            return 0
        items = self._read_all_unlocked()
        return max(
            (
                int(i.get("seq", 0))
                for i in items
                if i.get("wake_eligible", is_wake_eligible(i.get("meta") or {}))
            ),
            default=0,
        )

    def wait_for_undelivered(
        self, timeout_s: float = 30.0, poll_s: float = 0.25
    ) -> int:
        deadline = time.monotonic() + max(0.0, timeout_s)
        while True:
            n = self.count_undelivered()
            if n > 0 or time.monotonic() >= deadline:
                return n
            time.sleep(min(poll_s, max(0.05, deadline - time.monotonic())))
