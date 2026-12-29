"""MCPGuard synthetic customer database MCP server.

A real MCP stdio server built with the official Python SDK. It simulates a small
customer database using invented records only. No SQL is executed, no database
driver is loaded, and nothing leaves the process. The tool names intentionally
match the seeded MCPGuard demo policies so the gateway can demonstrate:

* role-restricted access to customer profiles (``get_customer_profile``),
* response-side PII redaction for permitted analysts,
* an approval-gated export (``export_customer_data``),
* a mutating update tool that is unavailable to read-only viewers.

Because the gateway launches a fresh stdio process per upstream call, simulated
updates live in memory for that call only and reset afterwards.
"""

from __future__ import annotations

import json
import sys
from typing import Annotated

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

mcp = FastMCP(
    "MCPGuard Database Server",
    instructions=(
        "Synthetic customer database for MCPGuard demos. All records are invented, "
        "no SQL is executed, and simulated mutations reset when this process exits."
    ),
)

CUSTOMERS: dict[str, dict[str, str]] = {
    "CUST-1001": {
        "name": "Synthetic Person A",
        "email": "synthetic.person@example.test",
        "phone": "+1 555 010 2233",
        "tier": "standard",
        "region": "north",
        "notes": "Renewal scheduled for the second quarter.",
    },
    "CUST-1002": {
        "name": "Synthetic Person B",
        "email": "synthetic.analyst@example.test",
        "phone": "+1 555 010 9988",
        "tier": "enterprise",
        "region": "south",
        "notes": "Requests quarterly access reviews.",
    },
    "CUST-1003": {
        "name": "Synthetic Person C",
        "email": "synthetic.contact@example.test",
        "phone": "+1 555 010 4411",
        "tier": "standard",
        "region": "west",
        "notes": "New account created for demo data.",
    },
}

TABLES: dict[str, dict[str, object]] = {
    "customers": {
        "columns": ["customer_id", "name", "email", "phone", "tier", "region", "notes"],
        "row_count": len(CUSTOMERS),
    },
    "invoices": {
        "columns": ["invoice_id", "customer_id", "amount_usd", "status"],
        "row_count": 5,
    },
    "support_tickets": {
        "columns": ["ticket_id", "customer_id", "priority", "status"],
        "row_count": 3,
    },
}


def _json(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False)


@mcp.tool(
    description="List synthetic database tables, columns and row counts. Read-only; no SQL is executed.",
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def list_tables() -> str:
    return _json({"tables": TABLES, "synthetic": True, "sql_executed": False})


@mcp.tool(
    description=(
        "Return one synthetic customer profile, including invented contact details for "
        "data-protection tests. Restricted to analyst and administrator roles by seeded policy."
    ),
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def get_customer_profile(
    customer_id: Annotated[str, Field(description="Customer id such as CUST-1001", pattern=r"^CUST-[0-9]{4}$")],
) -> str:
    profile = CUSTOMERS.get(customer_id)
    if profile is None:
        return _json({"error": "Synthetic customer not found."})
    return _json({"customer_id": customer_id, **profile, "synthetic": True})


@mcp.tool(
    description=(
        "Update one editable field on a synthetic customer record. Simulated in-memory "
        "mutation only; the change resets when this stdio process exits."
    ),
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def update_customer_record(
    customer_id: Annotated[str, Field(description="Customer id such as CUST-1001", pattern=r"^CUST-[0-9]{4}$")],
    field: Annotated[str, Field(description="Editable field", pattern=r"^(tier|region|notes)$")],
    value: Annotated[str, Field(description="New value", min_length=1, max_length=200)],
) -> str:
    profile = CUSTOMERS.get(customer_id)
    if profile is None:
        return _json({"error": "Synthetic customer not found."})
    if field == "tier" and value not in {"standard", "enterprise"}:
        return _json({"error": "Tier must be 'standard' or 'enterprise'."})
    if field == "region" and len(value) > 40:
        return _json({"error": "Region must contain at most 40 characters."})
    profile[field] = value
    return _json(
        {
            "updated": True,
            "customer_id": customer_id,
            "field": field,
            "value": value,
            "synthetic": True,
            "persisted": False,
            "server_note": "Simulated write only; in-memory state resets when this process exits.",
        }
    )


@mcp.tool(
    description=(
        "Export synthetic customer records as JSON or CSV. A sensitive demo operation that "
        "matches the seeded approval policy; all records are invented."
    ),
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
)
def export_customer_data(
    format: Annotated[str, Field(description="Output format", pattern=r"^(json|csv)$")] = "json",
    dataset: Annotated[str, Field(description="Dataset to export", pattern=r"^(customers|summary)$")] = "customers",
) -> str:
    records = [
        {
            "customer_id": customer_id,
            "name": record["name"],
            "email": record["email"],
            "phone": record["phone"],
            "tier": record["tier"],
        }
        for customer_id, record in CUSTOMERS.items()
    ]
    if dataset == "summary":
        return _json(
            {
                "dataset": "summary",
                "record_count": len(records),
                "tiers": sorted({record["tier"] for record in records}),
                "synthetic": True,
                "sql_executed": False,
            }
        )
    if format == "csv":
        lines = ["customer_id,name,email,phone,tier"] + [
            f"{row['customer_id']},{row['name']},{row['email']},{row['phone']},{row['tier']}" for row in records
        ]
        return "\n".join(lines)
    return _json({"dataset": "customers", "records": records, "synthetic": True, "sql_executed": False})


def main() -> None:
    print("Starting MCPGuard synthetic database MCP server over stdio", file=sys.stderr)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
