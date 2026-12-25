#!/bin/sh
# MCPGuard backend container entrypoint.
#
# RUN_MIGRATIONS=true   apply Alembic migrations before starting (default).
# SEED_ON_START=true    idempotently seed roles/rules/settings/lab cases and the
#                       configured administrator. Disable after the first boot if
#                       you prefer to seed manually.
set -eu

if [ "${RUN_MIGRATIONS:-true}" = "true" ]; then
    echo "Applying database migrations..."
    alembic upgrade head
fi

if [ "${SEED_ON_START:-false}" = "true" ]; then
    echo "Seeding reference data..."
    python /app/scripts/seed_database.py
fi

exec "$@"
