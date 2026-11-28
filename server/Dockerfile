# Attestyx server: API, background scoring worker and dashboard in one image.
# Models are downloaded at build time (pinned revision + SHA-256), so the container needs no network at runtime.
#   docker build -t attestyx-server server/            (or use ../docker-compose.yml)
#   build without models (rules and trails only):     --build-arg WITH_MODELS=0

FROM python:3.12-slim AS base

COPY --from=ghcr.io/astral-sh/uv:0.12.8 /uv /bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH"

RUN useradd --system --uid 10001 --home-dir /srv/attestyx --create-home attestyx
WORKDIR /srv/attestyx

# dependencies first (cached layer); no uv cache left in the image
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache

COPY --chown=attestyx app ./app
COPY --chown=attestyx scripts ./scripts
COPY --chown=attestyx demo ./demo
COPY --chown=attestyx models ./models

USER attestyx
ARG WITH_MODELS=1
RUN if [ "$WITH_MODELS" = "1" ]; then HF_HUB_DISABLE_TELEMETRY=1 HF_HOME=/tmp/hf python scripts/download_models.py; \
    else echo "building without models: rules and trails only"; fi \
 && rm -rf /tmp/hf

EXPOSE 8800
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=6 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8800/', timeout=2).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8800", "--proxy-headers", "--no-server-header"]
