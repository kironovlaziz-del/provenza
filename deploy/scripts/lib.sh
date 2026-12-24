# shellcheck shell=bash disable=SC2034
# Shared helpers for the Provenza scripts (install.sh, upgrade.sh and
# deploy/scripts/*). Source it; it defines functions and variables only.
#
# The stack runs as rootful Podman containers managed by systemd through
# Quadlet: the templates in deploy/quadlet/ are rendered into
# /etc/containers/systemd by deploy/scripts/units.sh.

DEPLOY_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ROOT_DIR=$(dirname "$DEPLOY_DIR")
UNIT_DIR=${PROVENZA_UNIT_DIR:-/etc/containers/systemd}
SYSTEMD_DIR=/etc/systemd/system
RUNTIME_DIR="$DEPLOY_DIR/.runtime"
# The database roles (deploy/scripts/db-roles.sql): the migrations own the
# tables, the services use the application role; the superuser (POSTGRES_USER)
# is left to PostgreSQL itself, backups and restores.
PG_OWNER_ROLE=provenza_owner
PG_APP_ROLE=provenza_app
DB_ROLES_ENV="$RUNTIME_DIR/db-roles.env"
# Module packages (docs/modules.md, "Packages"): what is installed, and the
# keys of the publishers this server accepts packages from. Root only.
MODULES_DIR="$DEPLOY_DIR/.modules"
MODULE_PACKAGES=${MODULE_PACKAGES:-$MODULES_DIR/packages}   # another directory while a change is tried
QUADLET_MIN=4.4   # the first Podman release with Quadlet

VOLUMES=(pg-data redis-data app-data beat-state caddy-data caddy-config prom-data grafana-data alertmanager-data)

if [ -t 1 ]; then B=$'\033[1m' G=$'\033[32m' Y=$'\033[33m' R=$'\033[31m' N=$'\033[0m'; else B="" G="" Y="" R="" N=""; fi
step() { printf '%s→ %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '  %s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '  %s!%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%s✗ %s%s\n' "$R" "$*" "$N" >&2; exit 1; }

require_root() { [ "$(id -u)" = 0 ] || die "run as root (sudo $0 ...): the stack is rootful Podman managed by systemd"; }

# A value from deploy/.env, without sourcing it (the last assignment wins).
env_get() { sed -n "s/^$1=//p" "$DEPLOY_DIR/.env" 2>/dev/null | tail -n1; }
# Set one there (a plain value: letters, digits, _ and commas); the file keeps
# its mode, its owner and everything else.
env_set() {
  local tmp; tmp=$(mktemp)
  { grep -v "^$1=" "$DEPLOY_DIR/.env" || true; printf '%s=%s\n' "$1" "$2"; } > "$tmp"
  cat "$tmp" > "$DEPLOY_DIR/.env"
  rm -f "$tmp"
}

# The locally built images. A bare prefix ("provenza") is a local image name,
# which Podman stores under localhost/.
image_ref() {  # image_ref backend|web
  local prefix tag first
  prefix=$(env_get PROVENZA_IMAGE_PREFIX); prefix=${prefix:-provenza}
  tag=$(env_get PROVENZA_VERSION); tag=${tag:-local}
  first=${prefix%%/*}
  case "$first" in
    *.*|*:*|localhost) ;;
    *) prefix="localhost/$prefix" ;;
  esac
  printf '%s/%s:%s' "$prefix" "$1" "$tag"
}

version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }

quadlet_bin() {
  local p
  for p in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet; do
    [ -x "$p" ] && { printf '%s' "$p"; return 0; }
  done
  return 1
}

# Podman with Quadlet, netavark networking and systemd.
require_podman() {
  command -v podman >/dev/null || die "Podman is not installed (install.sh installs it: apt install podman netavark aardvark-dns)"
  local v backend
  v=$(podman version --format '{{.Client.Version}}' 2>/dev/null || podman --version | awk '{print $NF}')
  version_ge "$v" "$QUADLET_MIN" || die "Podman $v is too old: Quadlet needs $QUADLET_MIN+ (Ubuntu 24.04+, Debian 13+, RHEL/Rocky 9.3+, Fedora)"
  quadlet_bin >/dev/null || die "the Quadlet generator is missing (podman package without /usr/libexec/podman/quadlet)"
  [ -d /run/systemd/system ] || die "systemd is not running: Quadlet units need systemd"
  backend=$(podman info --format '{{.Host.NetworkBackend}}' 2>/dev/null || true)
  [ "$backend" = netavark ] || die "Podman uses the '${backend:-?}' network backend; netavark is required for container DNS (apt install netavark aardvark-dns; see docs/self-hosting.md)"
  PODMAN_VERSION=$v
}

# The two roles' passwords, made once (mode 600, root only). They are set on
# the roles at every start of the migrations, so a lost file is simply made
# again: nothing else needs them.
ensure_db_passwords() {
  ( umask 077
    mkdir -p "$RUNTIME_DIR"; chmod 700 "$RUNTIME_DIR"
    [ -s "$DB_ROLES_ENV" ] || printf 'OWNER=%s\nAPP=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > "$DB_ROLES_ENV"
  )
  chmod 600 "$DB_ROLES_ENV"
  [[ "$(db_password OWNER)" =~ ^[0-9a-f]{32,}$ && "$(db_password APP)" =~ ^[0-9a-f]{32,}$ ]] \
    || die "$DB_ROLES_ENV is damaged: remove it, then run: provenza units && provenza restart"
}
db_password() { sed -n "s/^$1=//p" "$DB_ROLES_ENV" 2>/dev/null | tail -n1; }

# The migrations' role exists in the database (db-roles.sh has been applied).
owner_role_ready() {
  local pg_user pg_db
  pg_user=$(env_get POSTGRES_USER); pg_db=$(env_get POSTGRES_DB)
  [ -s "$RUNTIME_DIR/owner-db.env" ] && [ "$(podman exec postgres psql -X -qtA -U "${pg_user:-provenza}" \
    -d "${pg_db:-provenza}" -c "SELECT 1 FROM pg_roles WHERE rolname = '$PG_OWNER_ROLE'" 2>/dev/null)" = 1 ]
}

# A one-off backend container with the same settings as the services:
#   backend_run [podman run options] -- command args...
backend_run() {
  local opts=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do opts+=("$1"); shift; done
  [ "${1:-}" = -- ] || die "backend_run: missing -- before the command"
  shift
  local domain; domain=$(env_get PROVENZA_DOMAIN)
  # as the migrations' role (deleting an organization purges its audit
  # records, which only the owner may); before the roles exist, as before
  local db_env=()
  owner_role_ready && db_env=(--env-file "$RUNTIME_DIR/owner-db.env")
  podman run --rm --network provenza_data \
    --env-file "$DEPLOY_DIR/.env" "${db_env[@]}" \
    -e ENVIRONMENT=production -e POSTGRES_HOST=postgres -e POSTGRES_PORT=5432 \
    -e REDIS_HOST=redis -e REDIS_PORT=6379 -e "CORS_ORIGINS=https://$domain" \
    -v provenza_app-data:/app/data \
    --read-only --tmpfs /tmp:size=512m --cap-drop=all --security-opt=no-new-privileges \
    "${opts[@]}" "$(image_ref backend)" "$@"
}

# Build the two application images from this checkout, with the installed
# module packages, if any.
build_images() {  # build_images [extra podman build args]
  local log ctx rc=0; log=$(mktemp)
  if [ -z "$(module_packages)" ]; then
    podman build --pull=newer "$@" -t "$(image_ref backend)" -f "$DEPLOY_DIR/backend.Dockerfile" "$ROOT_DIR" >"$log" 2>&1 \
      && podman build --pull=newer "$@" -t "$(image_ref web)" -f "$DEPLOY_DIR/frontend.Dockerfile" "$ROOT_DIR" >"$log" 2>&1 \
      || rc=1
  else
    ctx=$(mktemp -d)
    build_images_with_modules "$log" "$ctx" "$@" || rc=1
    rm -rf "$ctx"
  fi
  [ "$rc" = 0 ] || tail -n 30 "$log" >&2
  rm -f "$log"
  return "$rc"
}

# The backend image gets one more layer (deploy/modules.Dockerfile); the web
# image is compiled from a copy of the frontend with the packages' sections.
build_images_with_modules() {  # build_images_with_modules LOG EMPTY_DIR [extra podman build args]
  local log=$1 ctx=$2 base p name sections=(); shift 2
  base="$(image_ref backend)-base"
  podman build --pull=newer "$@" -t "$base" -f "$DEPLOY_DIR/backend.Dockerfile" "$ROOT_DIR" >"$log" 2>&1 || return 1
  mkdir -p "$ctx/packages" "$ctx/web/deploy" || return 1
  for p in $(module_packages); do
    mkdir -p "$ctx/packages/$p/python/deps" || return 1
    cp -R "$MODULE_PACKAGES/$p/python/." "$ctx/packages/$p/python/" || return 1
    [ -d "$MODULE_PACKAGES/$p/console" ] && sections+=("${p//-/_}=$MODULE_PACKAGES/$p/console")
  done
  podman build --pull=never "$@" --build-arg "BASE=$base" -t "$(image_ref backend)" \
    -f "$DEPLOY_DIR/modules.Dockerfile" "$ctx/packages" >"$log" 2>&1 || return 1
  # as the .dockerignore of the checkout: nothing built or installed there goes along
  tar -C "$ROOT_DIR" --exclude=node_modules --exclude=.next --exclude='.env*' -cf - frontend .dockerignore \
    | tar -C "$ctx/web" -xf - || return 1
  if [ ${#sections[@]} -gt 0 ]; then
    "$DEPLOY_DIR/scripts/module-console.sh" "$ctx/web/frontend" "${sections[@]}" >"$log" 2>&1 || return 1
  fi
  podman build --pull=newer "$@" -t "$(image_ref web)" -f "$DEPLOY_DIR/frontend.Dockerfile" "$ctx/web" >"$log" 2>&1
}

# The installed packages' names.
module_packages() {
  local d
  for d in "$MODULE_PACKAGES"/*/; do [ -f "${d}PACKAGE" ] && basename "$d"; done
  return 0
}
package_get() { sed -n "s/^$1=//p" "$2/PACKAGE" | head -n1; }   # package_get key directory

# Do the images just built start with these modules? Checked before the
# running version is touched: a package made for another Provenza ends here.
modules_fit() {  # modules_fit a,b
  [ -n "$1" ] || return 0
  podman run --rm --network none --env-file "$DEPLOY_DIR/.env" -e ENVIRONMENT=production -e PYTHONWARNINGS=ignore -e "PROVENZA_MODULES=$1" \
    --read-only --tmpfs /tmp:size=512m --cap-drop=all --security-opt=no-new-privileges \
    "$(image_ref backend)" python scripts/modules_check.py load
}

# May the modules that are on now and not in the new list be switched off? Not
# while one holds an audit key: the server could no longer sign its audit log.
modules_may_go() {  # modules_may_go a,b (the new list)
  local off; off=$(list_minus "$(env_get PROVENZA_MODULES | tr -d ' ')" "$1")
  [ -n "$off" ] || return 0
  # shellcheck disable=SC2086
  backend_run -e PYTHONWARNINGS=ignore -- python scripts/modules_check.py in-use ${off//,/ }
}

# ---------------------------------------------------------------- a new version in place of the running one
# (upgrade.sh and modules.sh)

rollback_ref() { printf '%s:rollback' "${1%:*}"; }
keep_images()    { local i; for i in "$(image_ref backend)" "$(image_ref web)"; do podman image exists "$i" && podman tag "$i" "$(rollback_ref "$i")"; done; return 0; }
restore_images() { local i; for i in "$(image_ref backend)" "$(image_ref web)"; do podman image exists "$(rollback_ref "$i")" && podman tag "$(rollback_ref "$i")" "$i"; done; return 0; }

db_sql() {  # as the superuser: works whatever state the application roles are in
  podman exec postgres psql -X -qtA -U "$(v=$(env_get POSTGRES_USER); echo "${v:-provenza}")" \
    -d "$(v=$(env_get POSTGRES_DB); echo "${v:-provenza}")" -c "$1" 2>/dev/null
}
# Every migrated version in the database: Provenza's own, then each module's.
db_revision() {
  local t
  for t in $(db_sql "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename ~ '^alembic_version' ORDER BY tablename"); do
    db_sql "SELECT coalesce(string_agg(version_num, '+' ORDER BY version_num), '-') FROM $t"
  done | paste -sd' ' -
}

latest_dump() {
  local dir; dir=$(env_get BACKUP_DIR); dir=${dir:-./backups}
  ( cd "$DEPLOY_DIR" && { ls -t "$dir"/provenza-*.dump 2>/dev/null || true; } | head -n1 )
}

# The new (or, rolling back, the old) version: migrations first - restarting
# them restarts the API, worker and scheduler, which require them.
start_version() {  # start_version timeout
  systemctl restart provenza-migrate.service --no-block
  systemctl restart provenza-frontend.service --no-block
  systemctl start provenza.target --no-block
  wait_ready "$1" backend worker frontend
}

# Pull the third-party images named in the templates, so no unit pulls at start.
# Can a process in a container signal another in the same container? On some
# hosts AppArmor's container profile denies it (containers-default older than
# the kernel's signal mediation): pg_ctl cannot stop the server it started
# during PostgreSQL's first start, and tini cannot pass on a stop.
signals_ok() {
  podman run --rm --network none --entrypoint sh "$(image_ref backend)" -c 'sleep 30 & p=$!; kill "$p" || exit 1; wait "$p"; exit 0' \
    >/dev/null 2>&1
}

pull_images() {
  local img
  for img in $(sed -n 's/^Image=//p' "$DEPLOY_DIR"/quadlet/*.container | grep -v '^@' | sort -u); do
    podman image exists "$img" || podman pull -q "$img" >/dev/null || return 1
  done
}

container_running() { [ "$(podman container inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
# Healthy, or running when the container has no health check.
container_ready() {
  container_running "$1" || return 1
  local hc; hc=$(podman container inspect -f '{{if .Config.Healthcheck}}yes{{end}}' "$1" 2>/dev/null || true)
  [ -z "$hc" ] && return 0
  podman healthcheck run "$1" >/dev/null 2>&1
}
unit_failed() { [ "$(systemctl show -p ActiveState --value "$1" 2>/dev/null)" = failed ]; }

# Wait until the named containers are ready; fails early if the migrations failed.
wait_ready() {  # wait_ready timeout name...
  local timeout=$1 name pending; shift
  local deadline=$(( $(date +%s) + timeout ))
  while :; do
    if unit_failed provenza-migrate.service; then
      journalctl -u provenza-migrate.service -n 40 --no-pager >&2 || true
      warn "the database migrations failed (log above)"
      return 1
    fi
    pending=""
    for name in "$@"; do container_ready "$name" || pending="$pending $name"; done
    [ -z "$pending" ] && return 0
    if [ "$(date +%s)" -ge "$deadline" ]; then
      warn "not ready in time:$pending"
      podman ps -a --filter name='^(postgres|redis|migrate|backend|worker|beat|frontend|caddy)$' \
        --format '    {{.Names}}\t{{.Status}}' >&2 || true
      return 1
    fi
    sleep 5
  done
}

# Run git as the owner of the checkout, so a root script never leaves
# root-owned files in someone else's repository.
git_as_owner() {
  local owner; owner=$(stat -c %U "$ROOT_DIR/.git" 2>/dev/null || echo root)
  if [ "$owner" = root ] || [ "$(id -un)" = "$owner" ]; then
    git -C "$ROOT_DIR" "$@"
  else
    runuser -u "$owner" -- git -C "$ROOT_DIR" "$@"
  fi
}

# Is this commit the published release? A release (.github/workflows/release.yml)
# publishes release.json - its tag, commit and tree - signed by the release
# workflow. A checkout whose tag points at another commit than that record
# is not the released code: say so loudly. Warns, never stops (docs/releases.md).
release_check() {  # release_check <commit>
  local commit tag repo tmp rec
  commit=$(git_as_owner rev-parse --verify --quiet "$1^{commit}" 2>/dev/null) || {
    printf '    (not a git checkout: the release record is not checked)\n'; return 0; }
  tag=$(git_as_owner tag --points-at "$commit" --list 'v[0-9]*' 2>/dev/null | sort -V | tail -n1)
  if [ -z "$tag" ]; then
    printf '    (%s is not a tagged release, so there is no published record to check it against)\n' \
      "$(git_as_owner rev-parse --short "$commit")"
    return 0
  fi
  repo=$(git_as_owner remote get-url origin 2>/dev/null \
         | sed -nE 's#^(https://github\.com/|git@github\.com:)([^/]+/[^/]+)$#\2#p' | sed 's/\.git$//')
  if [ -z "$repo" ]; then warn "$tag: the repository is not on GitHub - its release record is not checked"; return 0; fi
  command -v curl >/dev/null || { warn "$tag: curl is missing - the release record is not checked"; return 0; }
  tmp=$(mktemp -d)
  if ! curl -fsSL --max-time 20 -o "$tmp/release.json" "https://github.com/$repo/releases/download/$tag/release.json" 2>/dev/null; then
    warn "$tag: no published release record (release.json) was found - this code is not checked against one"
    rm -rf "$tmp"; return 0
  fi
  rec=$(sed -nE 's/^ *"commit": *"([0-9a-f]{40})".*/\1/p' "$tmp/release.json" | head -n1)
  if [ "$rec" != "$commit" ]; then
    warn "THIS IS NOT THE RELEASED CODE: $tag here is commit $commit, the published release $tag is ${rec:-unreadable}."
    warn "Find out where this checkout came from before going on (docs/releases.md)."
    rm -rf "$tmp"; return 0
  fi
  if command -v gh >/dev/null && gh attestation verify "$tmp/release.json" --repo "$repo" >/dev/null 2>&1; then
    ok "$tag is the published release, and its record is signed by the release workflow"
  else
    ok "$tag is the published release (commit ${commit:0:12})"
    printf '    its signature: gh release download %s -p release.json -R %s && gh attestation verify release.json -R %s\n' \
      "$tag" "$repo" "$repo"
  fi
  rm -rf "$tmp"
  return 0
}

# ---------------------------------------------------------------- the egress sensor on this host

SENSOR_UNIT=/etc/systemd/system/provenzasensor.service

# Why this host cannot run the egress sensor (empty: it can). sensor/install.sh
# checks the same again.
sensor_unfit() {
  local kv kmaj kmin
  case "$(uname -m)" in x86_64|amd64|aarch64|arm64) ;; *) echo "no sensor build for $(uname -m)"; return 0 ;; esac
  kv=$(uname -r | cut -d. -f1-2); kmaj=${kv%%.*}; kmin=${kv#*.}; kmin=${kmin%%[!0-9]*}
  if ! [[ "$kmaj" =~ ^[0-9]+$ && "$kmin" =~ ^[0-9]+$ ]]; then echo "kernel version $(uname -r) not understood"; return 0; fi
  if [ "$kmaj" -lt 5 ] || { [ "$kmaj" -eq 5 ] && [ "$kmin" -lt 15 ]; }; then echo "kernel $kv is older than 5.15"; return 0; fi
  [ -f /sys/fs/cgroup/cgroup.controllers ] || { echo "no cgroup v2 at /sys/fs/cgroup"; return 0; }
  [ -r /sys/kernel/btf/vmlinux ] || { echo "the kernel has no BTF (/sys/kernel/btf/vmlinux)"; return 0; }
  return 0
}

# Install, or update, the egress sensor on this host with the build in the
# backend image (made from this checkout), checked against the image's
# SHA256SUMS: sensor/install.sh puts the binary and the units in place, and
# an enrolled sensor restarts on the new binary.
install_sensor_from_image() {
  local a img cid dir rc=0 f
  case "$(uname -m)" in x86_64|amd64) a=amd64 ;; aarch64|arm64) a=arm64 ;; *) warn "no sensor build for $(uname -m)"; return 1 ;; esac
  img=$(image_ref backend)
  podman image exists "$img" || { warn "the backend image $img is not built"; return 1; }
  dir=$(mktemp -d)
  if ! cid=$(podman create "$img" true 2>/dev/null); then rm -rf "$dir"; warn "could not read the backend image"; return 1; fi
  for f in SHA256SUMS "provenza-sensor-linux-$a"; do
    podman cp "$cid:/app/sensor-dist/$f" "$dir/$f" 2>/dev/null || rc=1
  done
  podman rm -f "$cid" >/dev/null
  if [ "$rc" = 0 ] && ( cd "$dir" && grep -E " provenza-sensor-linux-$a\$" SHA256SUMS | sha256sum -c --quiet - ); then
    mv "$dir/provenza-sensor-linux-$a" "$dir/provenza-sensor"
    chmod 0755 "$dir/provenza-sensor"
    "$ROOT_DIR/sensor/install.sh" --binary "$dir/provenza-sensor" --yes || rc=1
  else
    warn "no sensor for linux/$a in the backend image, or it does not match the image's SHA256SUMS"
    rc=1
  fi
  rm -rf "$dir"
  return "$rc"
}

# After an upgrade or a rebuild: the sensor installed on this host, if any,
# onto the new version's binary and units.
refresh_sensor_here() {
  [ -f "$SENSOR_UNIT" ] && [ -x /usr/local/bin/provenza-sensor ] || return 0
  step "Updating the egress sensor on this host"
  install_sensor_from_image \
    || warn "the sensor was not updated (above): sudo $ROOT_DIR/sensor/install.sh --url https://$(env_get PROVENZA_DOMAIN)"
  return 0
}

# ---------------------------------------------------------------- module packages

MODULE_KEYS="$MODULES_DIR/keys"
MODULE_PACKAGE_FORMAT=1

# An Ed25519 public key's fingerprint, as its publisher states it.
key_fingerprint() {  # key_fingerprint key.pem
  case "$(openssl pkey -pubin -in "$1" -noout -text 2>/dev/null)" in 'ED25519 Public-Key'*) ;; *) return 1 ;; esac
  printf 'SHA256:%s\n' "$(openssl pkey -pubin -in "$1" -outform DER | openssl dgst -sha256 -binary | openssl base64 -A | tr -d =)"
}

# Check a package and unpack it: signed by a publisher this server trusts,
# nothing in it but plain files in its one directory. Everything after the
# copy works on the copy, so the file cannot be changed under it.
#   open_package FILE DIR     -> PKG_DIR, PKG_NAME, PKG_VERSION, PKG_MODULES, PKG_SIGNER
open_package() {
  local file=$1 dir=$2 key top
  [ -f "$file" ] || die "no such file: $file"
  [ -f "$file.sig" ] || die "$file.sig is missing: a package comes with its signature, both files in one directory"
  mkdir -p "$dir"
  cp -- "$file" "$dir/package.tar.gz"; cp -- "$file.sig" "$dir/package.sig"
  compgen -G "$MODULE_KEYS/*.pem" >/dev/null \
    || die "no publisher is trusted on this server yet: provenza module trust <their key.pem>"
  PKG_SIGNER=""
  for key in "$MODULE_KEYS"/*.pem; do
    if openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$dir/package.tar.gz" -sigfile "$dir/package.sig" >/dev/null 2>&1; then
      PKG_SIGNER=$(key_fingerprint "$key"); break
    fi
  done
  [ -n "$PKG_SIGNER" ] || die "$(basename "$file"): NOT signed by a publisher this server trusts, or changed after signing. Nothing was installed."

  tar -tzf "$dir/package.tar.gz" > "$dir/names" 2>/dev/null || die "$(basename "$file") is not a package"
  tar -tvzf "$dir/package.tar.gz" > "$dir/types"
  # from files, not pipes: grep -q leaving a pipe early would hide its answer
  grep -qv '^-' "$dir/types" && die "$(basename "$file"): a package holds plain files only"
  grep -qvE '^[a-z0-9][A-Za-z0-9.+-]*(/[A-Za-z0-9_][A-Za-z0-9._+-]*)+$' "$dir/names" && die "$(basename "$file"): a file name in it is not allowed"
  top=$(cut -d/ -f1 "$dir/names" | sort -u)
  [ "$(printf '%s\n' "$top" | wc -l)" = 1 ] || die "$(basename "$file"): a package has one directory"
  ( umask 022; mkdir "$dir/x"; tar -xzf "$dir/package.tar.gz" -C "$dir/x" --no-same-owner --no-same-permissions )
  PKG_DIR="$dir/x/$top"
  [ -f "$PKG_DIR/PACKAGE" ] || die "$(basename "$file") is not a package: it has no PACKAGE"
  [ "$(package_get format "$PKG_DIR")" = "$MODULE_PACKAGE_FORMAT" ] \
    || die "$(basename "$file") has package format $(package_get format "$PKG_DIR"), this Provenza reads $MODULE_PACKAGE_FORMAT: upgrade Provenza first"
  PKG_NAME=$(package_get name "$PKG_DIR"); PKG_VERSION=$(package_get version "$PKG_DIR"); PKG_MODULES=$(package_get modules "$PKG_DIR")
  [[ "$PKG_NAME" =~ ^[a-z][a-z0-9-]{0,49}$ && "$PKG_VERSION" =~ ^[0-9][0-9A-Za-z.+]{0,39}$ \
     && "$PKG_MODULES" =~ ^[a-z][a-z0-9_]*(,[a-z][a-z0-9_]*)*$ ]] || die "$(basename "$file"): its PACKAGE cannot be read"
  compgen -G "$PKG_DIR/python/*.whl" >/dev/null || die "$(basename "$file"): no Python package in it"
}

# Lists of names, separated by commas: in the order given, each once.
list_union() { printf '%s,%s' "$1" "$2" | tr , '\n' | awk 'NF && !seen[$0]++' | paste -sd, -; }
list_minus() { printf '%s' "$1" | tr , '\n' | awk -v drop="$2" 'BEGIN { n = split(drop, d, ","); for (i = 1; i <= n; i++) no[d[i]] = 1 } NF && !($0 in no)' | paste -sd, -; }
list_common() { list_minus "$1" "$(list_minus "$1" "$2")"; }

# The next set of packages, beside the running one: a copy with this package
# in it. Its modules that were on stay on; those of a package that is new here
# are all switched on, unless some were named.
#   stage_package STAGE [a,b]   (after open_package) -> STAGE/packages, NEXT_MODULES
stage_package() {
  local stage=$1 only=${2:-} old="" on
  mkdir -p "$stage/packages"
  [ -d "$stage/packages/.base" ] || { [ -d "$MODULES_DIR/packages" ] && cp -a "$MODULES_DIR/packages/." "$stage/packages/"; mkdir -p "$stage/packages/.base"; }
  NEXT_MODULES=${NEXT_MODULES-$(env_get PROVENZA_MODULES | tr -d ' ')}
  [ -f "$stage/packages/$PKG_NAME/PACKAGE" ] && old=$(package_get modules "$stage/packages/$PKG_NAME")
  if [ -n "$only" ]; then
    [ -z "$(list_minus "$only" "$PKG_MODULES")" ] || die "$PKG_NAME has no module $(list_minus "$only" "$PKG_MODULES"): it has $PKG_MODULES"
    on=$only
  elif [ -n "$old" ]; then on=$(list_common "$(list_common "$NEXT_MODULES" "$old")" "$PKG_MODULES")
  else on=$PKG_MODULES; fi
  NEXT_MODULES=$(list_union "$(list_minus "$NEXT_MODULES" "$(list_union "$old" "$PKG_MODULES")")" "$on")
  rm -rf "${stage:?}/packages/$PKG_NAME"
  cp -R "$PKG_DIR" "$stage/packages/$PKG_NAME"
  printf '%s\n' "$PKG_SIGNER" > "$stage/packages/$PKG_NAME/.signer"
}

# Put a tried set of packages in place of the current one, which is kept as
# packages.old; and back.
commit_packages() {  # commit_packages STAGE a,b
  rm -rf "$MODULES_DIR/packages.old" "$MODULES_DIR/packages.new"
  cp -a "$1/packages" "$MODULES_DIR/packages.new"; rm -rf "$MODULES_DIR/packages.new/.base"
  mkdir -p "$MODULES_DIR/packages"
  mv "$MODULES_DIR/packages" "$MODULES_DIR/packages.old"
  mv "$MODULES_DIR/packages.new" "$MODULES_DIR/packages"
  env_get PROVENZA_MODULES > "$MODULES_DIR/modules.old"
  env_set PROVENZA_MODULES "$2"
}
revert_packages() {
  [ -d "$MODULES_DIR/packages.old" ] || return 0
  rm -rf "$MODULES_DIR/packages"
  mv "$MODULES_DIR/packages.old" "$MODULES_DIR/packages"
  env_set PROVENZA_MODULES "$(cat "$MODULES_DIR/modules.old")"
}
