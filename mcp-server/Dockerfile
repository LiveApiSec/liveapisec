FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LIVEAPISEC_MCP_TRANSPORT=streamable-http \
    LIVEAPISEC_MCP_HOST=0.0.0.0 \
    LIVEAPISEC_MCP_PORT=8060 \
    LIVEAPISEC_MCP_AUDIT=true \
    LIVEAPISEC_MCP_ALLOW_WRITES=false

WORKDIR /app

COPY pyproject.toml README.md ./
COPY liveapisec_mcp ./liveapisec_mcp
RUN pip install --no-cache-dir .

EXPOSE 8060

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8060/healthz', timeout=3)"

# Streamable HTTP on /mcp (Bearer = caller's las_dev_* key forwarded to Developer API).
# `docker run`/compose sets LIVEAPISEC_API_URL to the LiveAPISec backend.
CMD ["liveapisec-mcp"]
