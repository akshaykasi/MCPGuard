"""MCPGuard synthetic team messaging MCP server.

A real MCP stdio server built with the official Python SDK. It models a small
chat workspace with invented channels and messages. Nothing is sent over a
network and no external system is contacted: "sending" appends to an in-memory
list for the current process only. Because the gateway runs each stdio upstream
call in a fresh process, simulated sends and deletes reset on the next call.

``send_message`` is annotated as a non-read-only mutation, while
``delete_message`` carries ``destructiveHint`` so the gateway's default tool
permissions require explicit human approval for it.
"""

from __future__ import annotations

import json
import sys
from typing import Annotated

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

mcp = FastMCP(
    "MCPGuard Messaging Server",
    instructions=(
        "Synthetic team chat for MCPGuard demos. Messages are invented, nothing is "
        "delivered externally, and simulated writes reset when this process exits."
    ),
)

CHANNELS: dict[str, dict[str, object]] = {
    "general": {
        "topic": "Company-wide announcements (synthetic)",
        "messages": [
            {
                "message_id": "msg-001",
                "author": "synthetic-ops",
                "created_at": "2026-01-12T09:00:00Z",
                "text": "Welcome to the synthetic demo workspace. No real users are present.",
            },
            {
                "message_id": "msg-002",
                "author": "synthetic-ops",
                "created_at": "2026-01-12T09:05:00Z",
                "text": "The quarterly access review starts next Monday.",
            },
        ],
    },
    "security": {
        "topic": "Security operations (synthetic)",
        "messages": [
            {
                "message_id": "msg-003",
                "author": "synthetic-analyst",
                "created_at": "2026-01-12T10:00:00Z",
                "text": "Reminder: approvals are bound to the exact tool arguments.",
            },
            {
                "message_id": "msg-004",
                "author": "synthetic-analyst",
                "created_at": "2026-01-12T10:15:00Z",
                "text": "The weekly detection review is scheduled for Thursday.",
            },
        ],
    },
    "ops": {
        "topic": "Operations and releases (synthetic)",
        "messages": [
            {
                "message_id": "msg-005",
                "author": "synthetic-ops",
                "created_at": "2026-01-12T11:00:00Z",
                "text": "Deployment window for the demo stack opens at 14:00 UTC.",
            },
            {
                "message_id": "msg-006",
                "author": "synthetic-ops",
                "created_at": "2026-01-12T11:30:00Z",
                "text": "Scratch note for the cleanup demo; safe to delete.",
            },
        ],
    },
}

SENT: list[dict[str, str]] = []


def _json(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


@mcp.tool(
    description="List synthetic chat channels with topics and message counts. Read-only; no network is used.",
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def list_channels() -> str:
    channels = [
        {
            "channel": name,
            "topic": data["topic"],
            "message_count": len(data["messages"]),  # type: ignore[arg-type]
        }
        for name, data in CHANNELS.items()
    ]
    return _json({"channels": channels, "synthetic": True, "delivered_externally": False})


@mcp.tool(
    description="Read recent synthetic messages from one channel. Read-only; no external system is contacted.",
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def read_messages(
    channel: Annotated[str, Field(description="Channel name", pattern=r"^[a-z][a-z0-9-]{0,29}$")],
    limit: Annotated[int, Field(description="Maximum messages", ge=1, le=50)] = 10,
) -> str:
    data = CHANNELS.get(channel)
    if data is None:
        return _json({"error": "Synthetic channel not found.", "channels": sorted(CHANNELS)})
    messages = list(data["messages"])  # type: ignore[arg-type]
    return _json(
        {
            "channel": channel,
            "messages": messages[-limit:],
            "total_available": len(messages),
            "synthetic": True,
        }
    )


@mcp.tool(
    description=(
        "Send a synthetic message to a channel. Simulated in-memory mutation only: nothing "
        "is delivered externally and the message resets when this stdio process exits."
    ),
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False),
)
def send_message(
    channel: Annotated[str, Field(description="Channel name", pattern=r"^[a-z][a-z0-9-]{0,29}$")],
    text: Annotated[str, Field(description="Message body", min_length=1, max_length=1000)],
) -> str:
    data = CHANNELS.get(channel)
    if data is None:
        return _json({"error": "Synthetic channel not found.", "channels": sorted(CHANNELS)})
    message_id = f"msg-{101 + len(SENT):03d}"
    SENT.append({"message_id": message_id, "channel": channel, "text": text})
    return _json(
        {
            "sent": True,
            "message_id": message_id,
            "channel": channel,
            "delivered_externally": False,
            "synthetic": True,
            "persisted": False,
            "server_note": "Simulated send only; in-memory state resets when this process exits.",
        }
    )


@mcp.tool(
    description=(
        "Delete one synthetic message by id. Destructive simulation (requires approval under "
        "default tool permissions); resets when this stdio process exits."
    ),
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False),
)
def delete_message(
    message_id: Annotated[str, Field(description="Message id such as msg-006", pattern=r"^msg-[0-9]{3}$")],
) -> str:
    for name, data in CHANNELS.items():
        messages = data["messages"]  # type: ignore[assignment]
        for index, message in enumerate(messages):
            if message["message_id"] == message_id:
                messages.pop(index)
                return _json(
                    {
                        "deleted": True,
                        "message_id": message_id,
                        "channel": name,
                        "synthetic": True,
                        "persisted": False,
                        "server_note": "Simulated delete only; in-memory state resets when this process exits.",
                    }
                )
    return _json({"deleted": False, "error": "Synthetic message not found."})


def main() -> None:
    print("Starting MCPGuard synthetic messaging MCP server over stdio", file=sys.stderr)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
