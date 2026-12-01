#!/usr/bin/env bash
# proxy/internal/{canon,trust} and sensor/internal/{canon,trust} are copies of
# the same signature-verification code. They may differ only in the module
# path of their imports, and sensor/internal/trust adds command.go and its
# test. This script fails on any other difference, so a fix applied to one
# copy cannot silently miss the other.
#
# Usage: scripts/check-shared-code.sh   (run from anywhere in the repository)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# Files that exist only in the sensor copy.
sensor_only=(
  sensor/internal/trust/command.go
  sensor/internal/trust/command_test.go
)

is_sensor_only() {
  local f
  for f in "${sensor_only[@]}"; do
    [ "$f" = "$1" ] && return 0
  done
  return 1
}

status=0

for pkg in canon trust; do
  proxy_dir="proxy/internal/$pkg"
  sensor_dir="sensor/internal/$pkg"

  for f in "$proxy_dir"/*; do
    name="$(basename "$f")"
    if [ ! -f "$sensor_dir/$name" ]; then
      echo "missing in sensor: $sensor_dir/$name"
      status=1
      continue
    fi
    # Only the module path of the imports may differ.
    if ! diff -u "$f" <(sed 's#provenza/sensor/#provenza/proxy/#g' "$sensor_dir/$name") >/dev/null; then
      echo "copies differ: $f and $sensor_dir/$name"
      diff -u "$f" <(sed 's#provenza/sensor/#provenza/proxy/#g' "$sensor_dir/$name") || true
      status=1
    fi
  done

  for f in "$sensor_dir"/*; do
    name="$(basename "$f")"
    if [ ! -f "$proxy_dir/$name" ] && ! is_sensor_only "$f"; then
      echo "missing in proxy: $proxy_dir/$name"
      status=1
    fi
  done
done

if [ "$status" -eq 0 ]; then
  echo "ok  proxy and sensor copies of canon and trust match"
fi
exit "$status"
