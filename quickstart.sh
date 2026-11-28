#!/usr/bin/env bash
# One command to run Attestyx: creates .env with random secrets (first run only), builds and starts the server and
# database with Docker Compose, waits until the dashboard answers, and prints how to sign in.
#
#   ./quickstart.sh            start (or update) Attestyx
#   ./quickstart.sh --demo     same, then load demo sessions so the dashboard has something to show
#   ./quickstart.sh --down     stop it (data is kept in the attestyx-pg volume)
#   ./quickstart.sh --reset    stop it and delete all data
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "error: $*" >&2; exit 1; }
command -v docker >/dev/null || die "Docker is required: https://docs.docker.com/get-docker/"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required (docker compose ...)"

if [ "${1:-}" = "--down" ]; then docker compose down; exit 0; fi
if [ "${1:-}" = "--reset" ]; then docker compose down -v; rm -f .demo-loaded; echo "stopped and deleted all data"; exit 0; fi

rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "${1:-32}"; }
if [ ! -f .env ]; then
  umask 077
  sed -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(rand 32)|" \
      -e "s|^ATTESTYX_ADMIN_PASSWORD=.*|ATTESTYX_ADMIN_PASSWORD=$(rand 20)|" \
      -e "s|^ATTESTYX_SESSION_SECRET=.*|ATTESTYX_SESSION_SECRET=$(rand 64)|" \
      -e "s|^ATTESTYX_ENROLL_TOKEN=.*|ATTESTYX_ENROLL_TOKEN=$(rand 32)|" .env.example > .env
  echo "created .env with random secrets (keep it private)"
fi
grep -q "=change-me" .env && die ".env still has 'change-me' values: set them or delete .env to regenerate"

set -a; . ./.env; set +a
PORT="${ATTESTYX_PORT:-8800}"; BIND="${ATTESTYX_BIND:-127.0.0.1}"

echo "building and starting (the first build downloads the models, a few minutes)..."
docker compose up -d --build

printf "waiting for the dashboard"
for _ in $(seq 1 90); do
  if curl -fs -o /dev/null "http://127.0.0.1:${PORT}/"; then echo " ready"; break; fi
  printf "."; sleep 2
done
curl -fs -o /dev/null "http://127.0.0.1:${PORT}/" || die "server did not come up: docker compose logs server"

if [ "${1:-}" = "--demo" ]; then
  if [ -f .demo-loaded ]; then
    echo "demo data was already loaded on $(cat .demo-loaded) (delete .demo-loaded to load it again)"
  else
    echo "loading demo sessions..."
    docker compose exec -T server python scripts/load_demo.py --server http://127.0.0.1:8800 --token "$ATTESTYX_ENROLL_TOKEN"
    date -u +%Y-%m-%dT%H:%MZ > .demo-loaded
    echo "demo loaded: sessions are scored in the background within a minute"
  fi
fi

cat <<EOF

Attestyx is running.
  Dashboard        http://${BIND}:${PORT}
  Admin password   ${ATTESTYX_ADMIN_PASSWORD}
  Enrol a laptop   attestyx enroll --server <this server's URL> --token ${ATTESTYX_ENROLL_TOKEN}

Logs: docker compose logs -f server      Stop: ./quickstart.sh --down
EOF
