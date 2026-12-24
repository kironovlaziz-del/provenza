# Modules (experimental)

> This interface is experimental: it may change in any release, 1.x included,
> and is not covered by the compatibility promises.

A module is a separately installed Python package that adds to the Provenza
server. Provenza is complete without any: none is loaded by default.

## Switching one on

Install the package into the backend's Python environment and name the module
in the backend's configuration:

```bash
PROVENZA_MODULES=example          # comma-separated for several
```

Installing alone does nothing: a module that is not listed is not imported. A
module that is listed but missing, broken or made for another version of the
interface **stops the server from starting**, with the reason in the log, so
that a control somebody asked for is never silently absent.

`GET /api/v1/system/modules` (admin, auditor) lists what is on.

The install and upgrade scripts build the backend image from this repository
and do not add packages to it yet; a module needs an image built on top of it.

## What a module can add

| | |
|---|---|
| API routes | under `/api/v1/modules/<name>/`, nowhere else |
| Celery tasks and a schedule | task names start with `<name>.` |
| A holder of audit keys | a KMS or an HSM that signs in place of a key [held on the server](audit-proofs.md#an-audit-key-held-outside-the-server) |
| Protected paths | an organization's own places the [egress sensor](egress-lockdown.md#the-organizations-own-places) keeps agents out of |
| Tables | with Alembic migrations of its own; the revision is kept in `alembic_version_<name>` |
| Console sections | on the Runtime page, on an agent's page and under the audit key ([below](#console-sections)) |

It cannot add pages to the console, or change what is there.

**A module is trusted code.** It runs inside the server with all of the
server's rights; the rules above prevent collisions, not malice. Install only
packages you would let run as Provenza itself. The append-only audit tables
stay guarded by the database ([database roles](self-hosting.md#database-roles)).

## Writing one

`pyproject.toml`:

```toml
[project.entry-points."provenza.modules"]
example = "provenza_example:module"
```

`provenza_example/__init__.py`:

```python
from app.core.modules import Module

module = Module(
    name="example",
    version="0.1.0",
    interface=1,
    router="provenza_example.api:router",
    tasks=("provenza_example.tasks",),
    schedule={"tidy": {"task": "example.tidy", "schedule": 3600.0}},
    migrations="provenza_example:migrations",
)
```

Import nothing else of the application in this file: it is read before the
application is loaded. That is why the parts are named as text.

`provenza_example/api.py`:

```python
from fastapi import APIRouter, Depends

from app.api.deps import require_role
from app.models.user import User, UserRole

router = APIRouter()

@router.get("/hello")                       # /api/v1/modules/example/hello
async def hello(user: User = Depends(require_role(UserRole.admin))):
    return {"org_id": user.org_id}
```

- **Every route needs its own access check**, and every query its `org_id`.
  Provenza adds neither.
- **To hold audit keys**, name an object with `audit_signer="package.module:object"`.
  It has `async sign_ed25519(ref, data) -> bytes` and `async sign_mldsa65(ref, data) -> bytes`;
  `ref` is your own text for the key. Provenza checks every signature against the
  public key and waits 10 seconds at most. Propose the key from a route of yours,
  for an administrator only, with
  `app.services.audit_keys.propose(db, org_id, user_id, reason, outside=OutsideKey(...))`
  (`app.services.audit_signer.OutsideKey`: your module's name, `ref`, and the
  public keys in base64). A module that holds a key cannot be switched off
  before the key is changed.
- **To name protected paths**, give a function with `sensor_places="package.module:function"`:
  `async (db, org_id, workloads) -> {workload id: [{"path": "/srv/finance", "mode": "protect"}]}`,
  where `mode` is `observe`, `protect` or `trap`.
  It is asked at every policy fetch of every sensor, so keep it to a query or
  two. At most 500 absolute, clean paths per workload; anything else makes the
  policy fail to build, and the sensors stay on the last one. What each sensor
  answers is in `EgressSensor.places` (`[{"path", "state"}]`: `held`, `waiting`,
  `absent`, `failed` or `unsupported`; [what they mean](egress-lockdown.md#the-organizations-own-places)).
- Name tables `<name>_...`.
- The first migration has `down_revision = None`. Migrations run after
  Provenza's own, so a foreign key to a Provenza table is fine.
- Switching a module off leaves its tables in place.

### Console sections

The console is compiled, so a module's sections are built into its image: put
their directory in `frontend/modules/` and list them in
`frontend/modules/installed.ts` before `deploy/frontend.Dockerfile` runs.

```ts
import type { ModulePart } from "./slots";
import { Hello } from "./example/Hello";

export const installedParts: ModulePart[] = [
  { module: "example", slot: "agent", component: Hello },
];
```

`frontend/modules/slots.tsx` names the slots and what each passes to its
sections. A section shows only while the server runs its module, and an error
in it stays inside it. Texts go in with `i18n.addResourceBundle`, under a key
of the module's own, in English and Uzbek. As Provenza comes the list is empty:
the slots draw nothing and ask the server nothing.
