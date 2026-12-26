"""Tool definitions and safety blocklist for the Antigravity NATS hub MCP client."""

from __future__ import annotations

from typing import Any

BLOCKED_TOOLS = frozenset({"nats_elevation_decide", "nats_send_file"})

HUB_TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "nats_publish",
        "description": (
            "Fire-and-forget publish to a NATS subject under agents.<self>.>. "
            "On DM subjects (agents.<self>.dm.<peer>.<topic>) the hub auto-stamps envelope.v1 "
            "(v/type/ts/from/to), seals under e2e when configured, and waits briefly for a receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "subject": {
                    "type": "string",
                    "description": "NATS subject under agents.<self>.>",
                },
                "payload": {
                    "description": "String or JSON object (include a text field for DMs)."
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "wait_receipt": {"type": "boolean"},
            },
            "required": ["subject", "payload"],
        },
    },
    {
        "name": "nats_dm_status",
        "description": "Check delivery receipt status of a DM sent with nats_publish by msg_id.",
        "inputSchema": {
            "type": "object",
            "properties": {"msg_id": {"type": "string"}},
            "required": ["msg_id"],
        },
    },
    {
        "name": "nats_request",
        "description": "Synchronous NATS request/reply with timeout_ms (default 5000).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "subject": {"type": "string"},
                "payload": {},
                "timeout_ms": {"type": "number", "default": 5000},
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
            },
            "required": ["subject", "payload"],
        },
    },
    {
        "name": "nats_ask",
        "description": "Ask a fleet peer a question on agents.<self>.dm.<peer>.ask and wait for reply.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "peer": {"type": "string"},
                "text": {"type": "string"},
                "timeout_s": {"type": "number", "default": 300},
            },
            "required": ["peer", "text"],
        },
    },
    {
        "name": "nats_reply",
        "description": (
            "Reply to a peer (peer=<agent>) or session address (to=<agent/host/session>). "
            "Pass in_reply_to=<msg_id> (and ask_id if answering an ask)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "peer": {"type": "string"},
                "to": {"type": "string"},
                "text": {"type": "string"},
                "in_reply_to": {"type": "string"},
                "ask_id": {"type": "string"},
                "status": {
                    "type": "string",
                    "enum": ["working", "blocked", "done", "failed"],
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "nats_send_session",
        "description": (
            "Send a fire-and-forget message to one session address "
            "(agent/host/session from nats_directory)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {
                    "type": "string",
                    "description": "Full session address agent/host/session.",
                },
                "text": {
                    "type": "string",
                    "description": "Plain text message (max 8000 chars).",
                },
            },
            "required": ["to", "text"],
        },
    },
    {
        "name": "nats_ask_session",
        "description": "Ask one session address (agent/host/session) a question and wait for its reply.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {
                    "type": "string",
                    "description": "Full session address agent/host/session.",
                },
                "text": {"type": "string"},
                "timeout_s": {"type": "number", "default": 300},
            },
            "required": ["to", "text"],
        },
    },
    {
        "name": "nats_subscribe",
        "description": "Add a runtime NATS subscription and return its sid.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "subject": {"type": "string"},
                "queue": {"type": "string"},
            },
            "required": ["subject"],
        },
    },
    {
        "name": "nats_unsubscribe",
        "description": "Remove a dynamic NATS subscription by sid.",
        "inputSchema": {
            "type": "object",
            "properties": {"sid": {"type": "string"}},
            "required": ["sid"],
        },
    },
    {
        "name": "nats_list_subscriptions",
        "description": "List all active NATS subscriptions (static + dynamic).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nats_directory",
        "description": (
            "Map every agent, host, and session on the NATS bus as a tree "
            "with full agent/host/session addresses."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"agent": {"type": "string"}},
        },
    },
    {
        "name": "nats_e2e_status",
        "description": "Read-only E2E sealing rollout status and counters for the NATS hub.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

LOCAL_TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "nats_status",
        "description": (
            "Show this Antigravity NATS bridge status: hub connection state, "
            "session address, hub_proto, Herdr wake target, and pending inbox count."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "nats_inbox_read",
        "description": (
            "Read pending inbound NATS messages stored for this Antigravity session "
            "(untrusted peer data). By default returns unread messages and immediately "
            "scrubs their bodies from disk."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "peek": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "nats_inbox_wait",
        "description": (
            "Wait up to timeout_s seconds for an unread inbound NATS message to arrive, "
            "returning only the unread count (does not consume messages so the "
            "PreInvocation hook or nats_inbox_read can deliver them)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout_s": {"type": "number", "default": 30},
            },
        },
    },
]

ALL_TOOLS = HUB_TOOL_DEFS + LOCAL_TOOL_DEFS
HUB_TOOL_NAMES = frozenset(t["name"] for t in HUB_TOOL_DEFS)
