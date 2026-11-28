#!/bin/bash
# Start the Attestyx server on 127.0.0.1:8800 (loopback only).
cd "$(dirname "$0")"
set -a; . ./.env; set +a
exec .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port "${ATTESTYX_PORT:-8800}" --proxy-headers --no-server-header
