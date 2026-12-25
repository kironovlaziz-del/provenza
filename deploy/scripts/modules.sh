#!/usr/bin/env bash
# Signed module packages (docs/modules.md, "Packages"), as root:
#
#   provenza module trust KEY.pem [--yes]    accept packages signed with this publisher's key
#   provenza module add FILE.tar.gz [--only a,b] [--yes]
#                                            install a package or a newer version of it;
#                                            FILE.tar.gz.sig must be beside it
#   provenza module list                     packages, their modules, trusted publishers
#   provenza module remove NAME [--yes]      take a package out; its tables stay
#   provenza module untrust FINGERPRINT      no longer accept a publisher's packages
#
# add and remove build new images while the running version serves, check that
# the server loads the modules, back up, and restart. Anything wrong: back to
# what was running, and the database from that backup if it had been migrated.

set -euo pipefail
# shellcheck source=deploy/scripts/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

READY_TIMEOUT=${PROVENZA_READY_TIMEOUT:-600}
ASSUME_YES=0

usage() { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; }
confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  local ans
  printf '%s? %s%s [y/N]: ' "$B" "$1" "$N" >/dev/tty
  IFS= read -r ans </dev/tty || true
  [[ "$ans" =~ ^[YyДд] ]]
}
ensure_dirs() { ( umask 077; mkdir -p "$MODULES_DIR/packages" "$MODULE_KEYS" ); chmod 700 "$MODULES_DIR"; }

cmd_trust() {
  local key=${1:?which key? provenza module trust KEY.pem} fp name
  [ -f "$key" ] || die "no such file: $key"
  fp=$(key_fingerprint "$key") || die "$key is not an Ed25519 public key (PEM)"
  printf '\n  %s%s%s\n\n' "$B" "$fp" "$N"
  echo "  Packages signed with this key will run inside Provenza with all of its rights."
  echo "  Compare the fingerprint with the one the publisher gave you another way (a contract, a call)."
  confirm "Is it the same?" || die "not trusted"
  ensure_dirs
  name=$(printf '%s' "$fp" | sha256sum | cut -c1-16)
  openssl pkey -pubin -in "$key" -out "$MODULE_KEYS/$name.pem"
  ok "trusted: $fp"
}

cmd_untrust() {
  local fp=${1:?which one? provenza module list} key
  for key in "$MODULE_KEYS"/*.pem; do
    [ -f "$key" ] && [ "$(key_fingerprint "$key")" = "$fp" ] || continue
    rm -f "$key"
    ok "no longer trusted: $fp (packages already installed stay: provenza module remove)"
    return 0
  done
  die "no such publisher here: $fp"
}

cmd_list() {
  local p d on key
  on=$(env_get PROVENZA_MODULES | tr -d ' ')
  printf '%sPackages%s\n' "$B" "$N"
  [ -n "$(module_packages)" ] || echo "  none"
  for p in $(module_packages); do
    d="$MODULE_PACKAGES/$p"
    printf '  %s %s\n    on: %s\n' "$p" "$(package_get version "$d")" "$(v=$(list_common "$(package_get modules "$d")" "$on"); echo "${v:-none}")"
    key=$(list_minus "$(package_get modules "$d")" "$on"); [ -z "$key" ] || printf '    off: %s\n' "$key"
    printf '    signed by %s\n' "$(cat "$d/.signer" 2>/dev/null)"
  done
  printf '%sTrusted publishers%s\n' "$B" "$N"
  compgen -G "$MODULE_KEYS/*.pem" >/dev/null || echo "  none"
  for key in "$MODULE_KEYS"/*.pem; do [ -f "$key" ] && printf '  %s\n' "$(key_fingerprint "$key")"; done
  return 0
}

# Build with the staged packages and switch over; back out of it on any failure.
switch_to() {  # switch_to STAGE a,b
  local stage=$1 modules=$2 before dump
  MODULE_PACKAGES="$stage/packages"
  step "Building the images (the running version keeps serving)"
  keep_images
  # until the switch, leaving in any way puts the images back
  trap 'restore_images; rm -rf "$STAGE"' EXIT
  build_images || die "the build failed - nothing was changed, the running version keeps serving"
  modules_fit "$modules" || die "this package does not work with this Provenza (above) - nothing was changed.
  Ask its publisher for the version made for $(git_as_owner describe --tags --always 2>/dev/null || echo 'this one')"
  ok "images built, modules load"

  step "Stopping outside access and backing up"
  before=$(db_revision)
  trap 'restore_images; systemctl start provenza-caddy.service; rm -rf "$STAGE"' EXIT
  systemctl stop provenza-caddy.service
  "$DEPLOY_DIR/scripts/backup.sh" | sed 's/^/    /' || die "the backup failed - nothing was changed, the running version is serving again"
  dump=$(latest_dump)
  ok "backup: $dump"

  step "Restarting (migrations run first)"
  trap '' INT TERM   # half way is the one state nobody wants
  trap 'rm -rf "$STAGE"' EXIT
  commit_packages "$stage" "$modules"
  if start_version "$READY_TIMEOUT"; then
    systemctl start provenza-caddy.service
    podman image prune -f >/dev/null 2>&1 || true
    return 0
  fi
  warn "it did not become healthy - going back"
  journalctl -u provenza-backend.service -n 30 --no-pager >&2 || true
  restore_images
  revert_packages
  if [ -n "$dump" ] && [ "$(db_revision)" != "$before" ]; then
    warn "the migrations had changed the database: restoring $dump"
    ( cd "$DEPLOY_DIR" && PROVENZA_RESTORE_CONFIRM=restore ./scripts/restore.sh "$dump" ) | sed 's/^/    /'
  fi
  start_version "$READY_TIMEOUT" || die "going back did not come up either - see provenza status; the backup is $dump"
  systemctl start provenza-caddy.service
  die "failed, and everything is as it was before"
}

ready_to_change() {
  [ -f "$DEPLOY_DIR/.env" ] || die "deploy/.env not found - install Provenza first with ./install.sh"
  require_podman
  container_running postgres || die "the stack is not running (provenza start)"
  STAGE=$(mktemp -d)
  trap 'rm -rf "$STAGE"' EXIT
}

cmd_add() {
  local file="" only="" had="" new
  while [ $# -gt 0 ]; do
    case "$1" in
      --only) only=${2:?--only which modules?}; shift 2 ;;
      -*) die "unknown option: $1" ;;
      *) [ -z "$file" ] || die "one package at a time"; file=$1; shift ;;
    esac
  done
  [ -n "$file" ] || die "which package? provenza module add FILE.tar.gz"
  ready_to_change
  step "Checking the package"
  open_package "$file" "$STAGE/in"
  ok "$PKG_NAME $PKG_VERSION, signed by $PKG_SIGNER"
  if [ -f "$MODULE_PACKAGES/$PKG_NAME/PACKAGE" ]; then
    had=$(package_get version "$MODULE_PACKAGES/$PKG_NAME")
    [ "$had" = "$PKG_VERSION" ] || version_ge "$PKG_VERSION" "$had" || warn "$had is installed: this one is OLDER"
  fi
  stage_package "$STAGE" "$only"
  modules_may_go "$NEXT_MODULES" || die "this would switch off a module that is needed (above)"
  echo "    modules on after this: ${NEXT_MODULES:-none}"
  new=$(list_minus "$PKG_MODULES" "$NEXT_MODULES")
  [ -z "$new" ] || echo "    also in it, off: $new (--only a,b names all that should be on)"
  confirm "Install it? The site is closed for about a minute" || die "not installed"
  switch_to "$STAGE" "$NEXT_MODULES"
  printf '\n%s✓ %s %s is installed%s (provenza module list)\n' "$G$B" "$PKG_NAME" "$PKG_VERSION" "$N"
}

cmd_remove() {
  local name=${1:?which package? provenza module list} mods next
  [[ "$name" =~ ^[a-z][a-z0-9-]*$ ]] && [ -f "$MODULE_PACKAGES/$name/PACKAGE" ] || die "$name is not installed (provenza module list)"
  ready_to_change
  mods=$(package_get modules "$MODULE_PACKAGES/$name")
  next=$(list_minus "$(env_get PROVENZA_MODULES | tr -d ' ')" "$mods")
  modules_may_go "$next" || die "$name cannot be removed yet (above)"
  confirm "Remove $name ($mods)? What it stored stays in the database. The site is closed for about a minute" || die "not removed"
  mkdir -p "$STAGE/packages"
  cp -a "$MODULE_PACKAGES/." "$STAGE/packages/"
  rm -rf "${STAGE:?}/packages/$name"
  switch_to "$STAGE" "$next"
  printf '\n%s✓ %s is removed%s\n' "$G$B" "$name" "$N"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
args=()
for a in "$@"; do case "$a" in --yes|-y) ASSUME_YES=1 ;; *) args+=("$a") ;; esac; done
set -- "${args[@]}"
case "$cmd" in
  add|remove|trust|untrust|list) require_root; "cmd_$cmd" "$@" ;;
  -h|--help|help|"") usage ;;
  *) usage; die "unknown command: module $cmd" ;;
esac
