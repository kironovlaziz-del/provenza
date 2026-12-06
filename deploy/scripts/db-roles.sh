#!/usr/bin/env bash
# The database roles and the audit tables' guard (deploy/scripts/db-roles.sql,
# docs/self-hosting.md#database-roles). provenza-migrate.service runs it, as
# root, before and after the migrations; running it again changes nothing:
#   sudo ./scripts/db-roles.sh apply
set -euo pipefail
# shellcheck source=deploy/scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_root
[ "${1:-}" = apply ] || { sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[ -f "$DEPLOY_DIR/.env" ] || die "deploy/.env not found"
pg_user=$(env_get POSTGRES_USER); pg_user=${pg_user:-provenza}
pg_db=$(env_get POSTGRES_DB); pg_db=${pg_db:-provenza}
ensure_db_passwords

# PostgreSQL listens on TCP only once its first start (initdb) is over; until
# then a connection through the socket could reach the temporary server.
ready() { podman exec postgres pg_isready -q -h 127.0.0.1 -U "$pg_user" -d "$pg_db" >/dev/null 2>&1; }
for _ in $(seq 1 90); do ready && break; sleep 2; done
ready || die "PostgreSQL does not accept connections (provenza logs postgres)"

# The passwords reach psql on its input, never on a command line.
{
  printf '\\set owner_role %s\n\\set app_role %s\n' "$PG_OWNER_ROLE" "$PG_APP_ROLE"
  printf '\\set owner_password %s\n\\set app_password %s\n' "$(db_password OWNER)" "$(db_password APP)"
  cat "$DEPLOY_DIR/scripts/db-roles.sql"
} | podman exec -i postgres psql -X -q -v ON_ERROR_STOP=1 -U "$pg_user" -d "$pg_db" -f - >/dev/null
ok "database roles $PG_OWNER_ROLE and $PG_APP_ROLE, audit tables guarded"
