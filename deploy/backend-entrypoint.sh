#!/bin/sh
# Provenza backend entrypoint. One image, several roles:
#   api | worker | beat | migrate | create-admin [args] | edge-keys [args] | <any command>
# Refuses to start with missing or well-known default secrets.
set -eu

log() { echo "[provenza] $*"; }
die() { echo "[provenza] FATAL: $*" >&2; exit 64; }

check_secrets() {
  for v in SECRET_KEY ENCRYPTION_KEY POSTGRES_PASSWORD REDIS_PASSWORD; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || die "$v is not set - see deploy/.env.example (or run deploy/scripts/init-env.sh)"
    case "$val" in
      ai_password|changeme|change-me|password|your-secret-key-change-in-production|dev-secret-change-me*)
        die "$v uses a well-known default value - generate a real one" ;;
    esac
  done
  [ "${#SECRET_KEY}" -ge 32 ] || die "SECRET_KEY must be at least 32 characters"
  python - <<'PY' || die "ENCRYPTION_KEY is not a valid Fernet key (32 url-safe base64-encoded bytes)"
import os
from cryptography.fernet import Fernet
Fernet(os.environ["ENCRYPTION_KEY"].encode())
PY
  # The application's own production checks (placeholder-looking keys,
  # default passwords, ...) - one source of truth, see app/core/config.py.
  python - <<'PY' || die "configuration rejected - see the reasons above"
from app.core.config import secret_key_problems
import os, sys
problems = secret_key_problems(os.environ.get("SECRET_KEY", ""))
for p in problems:
    print("[provenza]   - " + p, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

wait_for() {  # host port name
  python - "$1" "$2" "$3" <<'PY' || die "$3 at $1:$2 is not reachable"
import socket, sys, time
host, port, name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
deadline = time.time() + 120
while True:
    try:
        socket.create_connection((host, port), timeout=3).close()
        break
    except OSError:
        if time.time() > deadline:
            sys.exit(1)
        time.sleep(2)
PY
}

# PostgreSQL opens its port before it accepts connections (first start,
# recovery after an unclean stop): wait until a connection is accepted.
wait_for_postgres() {
  wait_for "${POSTGRES_HOST:-postgres}" "${POSTGRES_PORT:-5432}" postgres
  python - <<'PY' || die "postgres at ${POSTGRES_HOST:-postgres}:${POSTGRES_PORT:-5432} does not accept connections"
import asyncio, sys, time
import asyncpg
from app.core.config import settings   # the same user, password and database the app uses

async def once():
    c = await asyncpg.connect(host=settings.POSTGRES_HOST, port=int(settings.POSTGRES_PORT),
                              user=settings.POSTGRES_USER, password=settings.POSTGRES_PASSWORD,
                              database=settings.POSTGRES_DB, timeout=5)
    await c.close()

deadline = time.time() + 120
while True:
    try:
        asyncio.run(once())
        break
    except (asyncpg.exceptions.CannotConnectNowError, ConnectionError, OSError, asyncio.TimeoutError) as e:
        if time.time() > deadline:
            print(f"[provenza] {e}", file=sys.stderr)
            sys.exit(1)
        time.sleep(2)
PY
}

role="${1:-api}"
[ "$#" -gt 0 ] && shift

case "$role" in
  api|worker|beat|migrate|create-admin|edge-keys)
    check_secrets
    wait_for_postgres
    ;;
esac
case "$role" in
  api|worker|beat) wait_for "${REDIS_HOST:-redis}" "${REDIS_PORT:-6379}" redis ;;
esac

case "$role" in
  migrate)
    log "applying database migrations"
    alembic upgrade head
    exec python scripts/migrate_modules.py
    ;;
  api)
    log "starting API (${API_WORKERS:-2} workers)"
    # Counters of every worker process add up at /metrics (app/core/metrics.py);
    # files from a previous run would be counted again, so the directory starts empty.
    export PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus-multiproc
    rm -rf "$PROMETHEUS_MULTIPROC_DIR" && mkdir -p "$PROMETHEUS_MULTIPROC_DIR"
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000 \
      --workers "${API_WORKERS:-2}" --proxy-headers --forwarded-allow-ips '*' \
      --timeout-keep-alive 75 --no-server-header
    ;;
  worker)
    log "starting Celery worker (concurrency ${CELERY_CONCURRENCY:-2})"
    exec celery -A app.core.celery_app worker --loglevel "${LOG_LEVEL:-info}" \
      --concurrency "${CELERY_CONCURRENCY:-2}" --max-tasks-per-child 200
    ;;
  beat)
    log "starting Celery beat"
    exec celery -A app.core.celery_app beat --loglevel "${LOG_LEVEL:-info}" \
      --schedule /app/run/celerybeat-schedule
    ;;
  create-admin)
    exec python scripts/create_admin.py "$@"
    ;;
  edge-keys)
    exec python scripts/edge_keys.py "$@"
    ;;
  *)
    exec "$role" "$@"
    ;;
esac
