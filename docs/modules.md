# Modules (experimental)

> This interface is experimental: it may change in any release, 1.x included,
> and is not covered by the compatibility promises.

A module is a separately installed Python package that adds to the Provenza
server. Provenza is complete without any: none is loaded by default.

## Switching one on

On a server installed with `install.sh`, a module comes as a signed
[package](#packages):

```bash
sudo provenza module trust publisher.pem          # once: whose packages this server accepts
sudo provenza module add example-1.2.0.tar.gz     # with example-1.2.0.tar.gz.sig beside it
```

Elsewhere, install the Python package into the backend's environment and name
the module in the backend's configuration:

```bash
PROVENZA_MODULES=example          # comma-separated for several
```

Installing alone does nothing: a module that is not listed is not imported. A
module that is listed but missing, broken or made for another version of the
interface **stops the server from starting**, with the reason in the log, so
that a control somebody asked for is never silently absent.

`GET /api/v1/system/modules` (admin, auditor) lists what is on.
A [public demo](self-hosting.md#a-public-demo-on-this-installation) on the same
server is shown without modules: its login is told of none, and their routes do
not answer it.

## Packages

A package is one `.tar.gz` file with the module's Python wheel, the wheels it
needs, and its console sections, and a `.sig` file with its publisher's Ed25519
signature. The server needs no account anywhere to install one, and nothing in
it is downloaded: copy the two files over in whatever way you trust.

**Trust first.** `provenza module trust` shows the key's fingerprint; compare it
with the one the publisher gave you another way. Whoever holds that key can run
code inside your Provenza, so trust few.

| | |
|---|---|
| `provenza module add FILE` | installs a package, or a newer version of it. `--only a,b` switches on just these modules of it; a newer version keeps the choice, so a module that is new in it stays off until named with `--only` |
| `provenza module list` | packages, which of their modules are on, who signed them, whom this server trusts |
| `provenza module remove NAME` | takes a package out. Its tables stay, so adding it again finds its data. Refused while a module of it holds an audit key or says it is still needed |
| `provenza module untrust FINGERPRINT` | accepts no more packages from that publisher; those installed stay |

Adding and removing build new images while the running version serves, check
that the server really loads the modules, take a backup, and restart: the site
is closed for about a minute. If anything goes wrong everything is put back,
with the database from that backup if it had been migrated.

**Upgrading Provenza** builds the installed packages into the new version. When
one of them was made for the old version only, the upgrade says so and stops
before anything changes. Get its package for the new version and bring both in
together:

```bash
sudo provenza upgrade --module example-1.3.0.tar.gz
```

What is installed, and the trusted keys, are in `deploy/.modules/` (root only).
Backups do not hold it: when you move to another server, copy this directory
together with `deploy/.env`, then run `install.sh` and restore.

### Making one

[`examples/module`](../examples/module/README.md) is a small complete module
with the commands that pack, sign and install it. `tools/module_package.py`
packs: the same input gives the same file, byte for byte (with the same Python
and zlib). A package may bring
wheels Provenza does not have (`--deps`), but cannot change the version of one
it does.

Sign on a machine that is not the server, keep the private key offline, and
give out the public key's fingerprint separately from the packages.

## What a module can add

| | |
|---|---|
| API routes | under `/api/v1/modules/<name>/`, nowhere else |
| Celery tasks and a schedule | task names start with `<name>.` |
| A holder of audit keys | a KMS or an HSM that signs in place of a key [held on the server](audit-proofs.md#an-audit-key-held-outside-the-server) |
| Protected paths | an organization's own places the [egress sensor](egress-lockdown.md#the-organizations-own-places) keeps agents out of |
| Tables | with Alembic migrations of its own; the revision is kept in `alembic_version_<name>` |
| Another way to lift a stop | with terms of its own, signed with the lift |
| A condition on lifting a stop | it is asked before a person lifts one, and may refuse |
| Administrators of a team | people who act as an administrator within the teams it names, for the requests it lets through |
| Console sections | on the Runtime, Kill Switch, Teams & Roles and Compliance pages, in the form that lifts a stop, on an agent's page and under the audit key ([below](#console-sections)) |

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
- **To lift a stop on terms**, for example until a time, use
  `app.services.kill_switch`: `lift_statement(db, user, event_id, reason, terms={...})`
  is what the administrator signs, `lift_signed(..., terms={...})` checks the
  signature over the same terms and lifts, and `record_lifted` writes the audit
  record and commits. The terms are kept in the event's `lift_proof` and in the
  audit record; keeping to them is the module's work. `engage` and
  `record_engaged(db, None, event, details={...})` stop again.
- **To ask for more before a stop is lifted**, for example a second person, give
  a function with `lift_guard="package.module:function"`: `async (db, user, event, terms) -> None`.
  It is asked in `lift_statement` and in `lift_signed`, there with the
  organization's kill-switch lock held, and raises an API error to refuse;
  `terms` are those the lift is made with, `None` for a plain one. It can only
  refuse: the signature is checked all the same. It is not asked when a stop
  ends because its agent was retired, nor for a stop that a module lifts by
  itself, as below.
- **To name administrators of a team**, give an object with
  `team_admins="package.module:object"`. It has `async teams(db, user) -> [team ids]`,
  sub-teams included, asked at every request of a person whose role is `user` or
  `approver`, and `async may(request, db, user, teams) -> bool`, asked where a
  request needs an administrator and the person is none. Provenza lets nothing
  through by itself: answer `True` only for requests you know, after checking
  that what they are about (the agent, the stop, the team in the body) belongs
  to `teams`, or raise an API error that says why not. These people sign like
  approvers, so being named ends the sign-in they have; `GET /api/v1/users/me`
  lists their teams (`admin_teams`) and the console offers them what is theirs.
  Agents never pass, and lists they read keep to their teams. Of the policy
  hierarchy they write only the [team's own rules](policies.md#a-teams-own-rules).
  The signed policy lists them with their teams, once they have a passkey: an
  approval of theirs counts for an agent that is in one of those teams there.
- **To stop and lift with nobody there**, for example to test the kill switch,
  have an administrator sign beforehand what the module may stop and lift, and
  until when (`signing_sessions.verify_signed`). `lift` then lifts without a
  statement of its own: keep the signed permission as the event's `lift_proof`,
  and call `record_lifted(db, None, event)`. Never lift a stop that the
  permission does not name. `quiet=True` for `record_engaged` and
  `record_lifted` leaves out the notification; the audit record is always made.
- **When switching the module off would leave something undone**, say so with
  `in_use="package.module:function"`: `async (db) -> ["one reason", ...]`.
  `provenza module remove` shows the reasons and stops. An empty list lets it go.
- Name tables `<name>_...`.
- The first migration has `down_revision = None`. Migrations run after
  Provenza's own, so a foreign key to a Provenza table is fine.
- Switching a module off leaves its tables in place.

### Console sections

The console is compiled, so a module's sections are built into its image. They
are a directory with an `index.ts` that exports `parts`:

```ts
import type { ModulePart } from "../slots";
import { Hello } from "./Hello";

export const parts: ModulePart[] = [
  { module: "example", slot: "agent", component: Hello },
];
```

Installing a package does the rest. In a checkout,
`deploy/scripts/module-console.sh frontend example=path/to/console` puts them in
place, for `npm run dev`, `npx tsc` and the tests.

`frontend/modules/slots.tsx` names the slots and what each passes to its
sections. A section shows only while the server runs its module, and an error
in it stays inside it. Texts go in with `i18n.addResourceBundle`, under a key
of the module's own, in English and Uzbek. As Provenza comes there are none:
the slots draw nothing and ask the server nothing.
