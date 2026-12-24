#!/bin/sh
# Put modules' console sections into a copy of the frontend, before it is built
# (docs/modules.md, "Console sections").
#
#   module-console.sh <frontend directory> <name>=<console directory>...
#
# Each directory becomes frontend/modules/<name>/ and must have an index.ts
# that exports `parts`; frontend/modules/installed.ts is written to list them.
set -eu
to=${1:?usage: module-console.sh <frontend directory> <name>=<console directory>...}
shift
[ -f "$to/modules/slots.tsx" ] || { echo "$to is not Provenza's frontend, or has no module slots" >&2; exit 1; }
imports="" list=""
for arg in "$@"; do
  name=${arg%%=*} from=${arg#*=}
  case "$name" in ''|[!a-z]*|*[!a-z0-9_]*) echo "not a name for a directory of sections: $name" >&2; exit 1 ;; esac
  [ -f "$from/index.ts" ] || { echo "$from has no index.ts" >&2; exit 1; }
  rm -rf "$to/modules/$name"
  cp -R "$from" "$to/modules/$name"
  imports="${imports}import { parts as $name } from \"./$name\";
"
  list="$list...$name, "
done
cat > "$to/modules/installed.ts" <<TS
// Written by deploy/scripts/module-console.sh: the console sections of the
// module packages installed on this server.
import type { ModulePart } from "./slots";
$imports
export const installedParts: ModulePart[] = [${list%, }];
TS
