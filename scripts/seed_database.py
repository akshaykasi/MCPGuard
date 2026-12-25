"""Idempotently seed MCPGuard reference data on an Alembic-migrated database.

Typical production bootstrap:

    $env:PYTHONPATH = "E:\\MCPGuard\\backend"
    .venv\\Scripts\\python.exe -m alembic -c backend\\alembic.ini upgrade head
    .venv\\Scripts\\python.exe scripts\\seed_database.py

The script creates roles, detection rules, default policies, runtime settings,
the labelled Security Lab corpus, the configured administrator and the optional
demo MCP client. It never creates request events, threats or research results.

Run it from any directory; it resolves the repository and backend paths itself.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import func, select  # noqa: E402

from app.config import settings  # noqa: E402
from app.database import SessionLocal, engine  # noqa: E402
from app.models import (  # noqa: E402
    Client,
    DetectionRule,
    GatewaySetting,
    Role,
    SecurityPolicy,
    TestCase,
    User,
)
from app.services.seed import seed_all  # noqa: E402


async def _counts() -> dict[str, int]:
    async with SessionLocal() as session:
        return {
            "roles": int((await session.execute(select(func.count(Role.id)))).scalar_one()),
            "users": int((await session.execute(select(func.count(User.id)))).scalar_one()),
            "clients": int((await session.execute(select(func.count(Client.id)))).scalar_one()),
            "detection_rules": int(
                (await session.execute(select(func.count(DetectionRule.id)))).scalar_one()
            ),
            "policies": int(
                (await session.execute(select(func.count(SecurityPolicy.id)))).scalar_one()
            ),
            "settings": int(
                (await session.execute(select(func.count(GatewaySetting.id)))).scalar_one()
            ),
            "lab_cases": int((await session.execute(select(func.count(TestCase.id)))).scalar_one()),
        }


async def run(check_only: bool) -> int:
    settings.validate_runtime_secrets()
    if not check_only:
        async with SessionLocal() as session:
            await seed_all(session)
    counts = await _counts()
    print("MCPGuard reference data:")
    for key, value in counts.items():
        print(f"  {key:16s} {value}")
    if not check_only:
        admin_email = settings.admin_email.strip().lower()
        if admin_email and settings.admin_password:
            print(f"  administrator    {admin_email} (password supplied via environment)")
        else:
            print("  administrator    not configured (set ADMIN_EMAIL and ADMIN_PASSWORD)")
        if settings.demo_client_key:
            print("  demo client      configured from DEMO_CLIENT_KEY; rotate before deployment")
    print("No request events, threats or research results were generated.")
    await engine.dispose()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Only print current reference-data counts; do not seed.",
    )
    args = parser.parse_args()
    return asyncio.run(run(args.check))


if __name__ == "__main__":
    raise SystemExit(main())
