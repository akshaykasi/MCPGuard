# syntax=docker/dockerfile:1

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend

WORKDIR /app/backend

# Dependencies are installed in a separate layer so source changes do not
# invalidate them.
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Application, migrations, the allowlisted MCP entrypoint root and maintenance
# scripts. Test suites and local databases are excluded via .dockerignore.
COPY backend/app ./app
COPY backend/alembic ./alembic
COPY backend/alembic.ini ./alembic.ini
COPY backend/docker-entrypoint.sh /usr/local/bin/mcpguard-entrypoint
COPY mcp_servers /app/mcp_servers
COPY scripts /app/scripts
# Local analytics assets: committed semantic classifier and benchmark dataset
# used by the semantic layer, Evaluation Lab and health summaries. Runtime
# models/behavior artifacts are excluded via .dockerignore and trained at runtime.
COPY models /app/models
COPY evaluation/datasets /app/evaluation/datasets

RUN groupadd --system mcpguard \
    && useradd --system --gid mcpguard --home-dir /app --shell /usr/sbin/nologin mcpguard \
    && chmod +x /usr/local/bin/mcpguard-entrypoint \
    && mkdir -p /data \
    && chown -R mcpguard:mcpguard /app /data

USER mcpguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD python -c "import urllib.request,sys; r=urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4); sys.exit(0 if r.status == 200 else 1)"

ENTRYPOINT ["mcpguard-entrypoint"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
