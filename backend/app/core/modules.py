# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Modules: separately installed Python packages that add to the backend
(docs/modules.md). EXPERIMENTAL - this interface may change in any release.

A package announces a module with an entry point in the group
"provenza.modules" that points at a Module:

    [project.entry-points."provenza.modules"]
    example = "provenza_example:module"

Installing a package does not switch its module on: only the names listed in
PROVENZA_MODULES are loaded, and nothing of an unlisted one is imported. A
listed module that is missing, broken or made for another version of this
interface stops the server from starting: an operator who asked for a control
must not run without it unnoticed.

A module can add, and cannot replace:
  - API routes, under /api/v1/modules/<name>/ only;
  - Celery tasks and their schedule, named "<name>.<task>";
  - a holder of audit keys outside the server (app/services/audit_signer.py);
  - an organization's own places for the egress sensor to protect
    (egress_sensor.places_for);
  - a condition of its own on lifting a stop (kill_switch.lift_signed);
  - people who act as administrators within a team (app/services/team_admins.py);
  - tables of its own, with migrations of its own (their revision is kept in
    alembic_version_<name>, apart from Provenza's).

A module runs inside the server with all of its rights: it is trusted code,
not a sandboxed plug-in.

The Module says where things are as "package.module:attribute" text, so
reading it imports none of the application: Celery and the migrations read it
before the application is loaded.
"""

from __future__ import annotations

import importlib
import logging
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import metadata
from typing import Any, Dict, Optional, Tuple

from app.core.config import settings

log = logging.getLogger("provenza.modules")

GROUP = "provenza.modules"
# Raised with every change of Module that an existing module would notice.
INTERFACE = 1
_NAME = re.compile(r"[a-z][a-z0-9_]{0,30}")


class ModuleError(RuntimeError):
    """A module listed in PROVENZA_MODULES cannot be used."""


@dataclass(frozen=True)
class Module:
    name: str                          # the entry point's name
    version: str
    interface: int                     # the INTERFACE it was written for
    router: Optional[str] = None       # "package.module:router", a fastapi.APIRouter
    tasks: Tuple[str, ...] = ()        # Python modules that define Celery tasks
    # beat entries: key -> {"task": "<name>.<task>", "schedule": ...}
    schedule: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    migrations: Optional[str] = None   # "package:directory" with Alembic revisions
    # "package.module:object" that signs with audit keys the module holds:
    #   async sign_ed25519(ref: str, data: bytes) -> bytes
    #   async sign_mldsa65(ref: str, data: bytes) -> bytes
    audit_signer: Optional[str] = None
    # "package.module:function" that names an organization's own protected places:
    #   async (db, org_id, workloads) -> {workload id: [{"path": "/srv/finance", "mode": "protect"}]}
    # mode: observe | protect | trap
    sensor_places: Optional[str] = None
    # "package.module:function" asked before a person lifts a stop; it raises an API error to refuse:
    #   async (db, user, event, terms) -> None
    lift_guard: Optional[str] = None
    # "package.module:object" that says who administers a team and what they may do there:
    #   async teams(db, user) -> [team id, ...]
    #   async may(request, db, user, teams) -> bool
    team_admins: Optional[str] = None
    # "package.module:function" that says why the module cannot be switched off now:
    #   async (db) -> ["one reason", ...], empty when it can
    in_use: Optional[str] = None

    @property
    def version_table(self) -> str:
        return f"alembic_version_{self.name}"


def _listed() -> list[str]:
    names = [n.strip() for n in settings.PROVENZA_MODULES.split(",") if n.strip()]
    for n in names:
        if not _NAME.fullmatch(n):
            raise ModuleError(f"PROVENZA_MODULES: {n!r} is not a module name (a-z, 0-9 and _, at most 31 characters)")
        if names.count(n) > 1:
            raise ModuleError(f"PROVENZA_MODULES: {n} is listed twice")
    return names


def _load(name: str) -> Module:
    found = list(metadata.entry_points(group=GROUP, name=name))
    if not found:
        raise ModuleError(f"module {name} is listed in PROVENZA_MODULES but not installed")
    if len(found) > 1:
        raise ModuleError(f"module {name} is provided by more than one installed package")
    try:
        module = found[0].load()
    except Exception as exc:
        raise ModuleError(f"module {name} could not be loaded: {exc}") from exc
    if not isinstance(module, Module):
        raise ModuleError(f"module {name}: its entry point is not a provenza Module")
    if module.interface != INTERFACE:
        raise ModuleError(f"module {name} {module.version} was made for module interface {module.interface}; "
                          f"this Provenza has {INTERFACE}")
    if module.name != name:
        raise ModuleError(f"module {name}: its entry point is a module called {module.name!r}")
    for key, entry in module.schedule.items():
        if not str(entry.get("task", "")).startswith(f"{name}."):
            raise ModuleError(f"module {name}: the scheduled task of {key!r} must be named {name}.<task>")
    return module


@lru_cache(maxsize=1)
def active() -> Tuple[Module, ...]:
    """The modules switched on with PROVENZA_MODULES, in that order."""
    modules = tuple(_load(n) for n in _listed())
    for m in modules:
        log.info("module %s %s is on", m.name, m.version)
    return modules


@lru_cache(maxsize=None)
def audit_signer(name: str) -> Any:
    """What signs with the audit keys the module holds."""
    module = next((m for m in active() if m.name == name), None)
    if module is None:
        raise ModuleError(f"module {name} holds an audit key but is not in PROVENZA_MODULES")
    if module.audit_signer is None:
        raise ModuleError(f"module {name} does not hold audit keys")
    path, _, attribute = module.audit_signer.partition(":")
    return getattr(importlib.import_module(path), attribute)


def sensor_places() -> list:
    """What names the organizations' own protected places, one per module that does."""
    return [_named(m.sensor_places) for m in active() if m.sensor_places is not None]


def lift_guards() -> list:
    """What may refuse that a person lifts a stop, one per module that does."""
    return [_named(m.lift_guard) for m in active() if m.lift_guard is not None]


def team_admins() -> list:
    """What says who administers a team, one per module that does."""
    return [_named(m.team_admins) for m in active() if m.team_admins is not None]


def in_use() -> Dict[str, Any]:
    """What says why a module cannot be switched off now, by module, for those that can say it."""
    return {m.name: _named(m.in_use) for m in active() if m.in_use is not None}


def _named(where: str) -> Any:
    path, _, attribute = where.partition(":")
    return getattr(importlib.import_module(path), attribute)


def include_routers(app: Any) -> None:
    """Each module's routes, under /api/v1/modules/<name> and nowhere else."""
    from fastapi import APIRouter

    for m in active():
        if m.router is None:
            continue
        path, _, attribute = m.router.partition(":")
        try:
            router = getattr(importlib.import_module(path), attribute)
        except Exception as exc:
            raise ModuleError(f"module {m.name}: its router {m.router} could not be loaded: {exc}") from exc
        if not isinstance(router, APIRouter):
            raise ModuleError(f"module {m.name}: {m.router} is not an APIRouter")
        app.include_router(router, prefix=f"{settings.API_V1_STR}/modules/{m.name}", tags=[f"module:{m.name}"])


def configure_celery(celery_app: Any) -> None:
    """Each module's tasks and schedule. The task modules are named here and
    imported by the worker when it starts, after the application is loaded."""
    for m in active():
        celery_app.conf.imports = (*(celery_app.conf.imports or ()), *m.tasks)
        for key, entry in m.schedule.items():
            celery_app.conf.beat_schedule[f"module.{m.name}.{key}"] = dict(entry)


def migrate() -> None:
    """Bring every active module's own tables up to date (scripts/migrate_modules.py)."""
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    backend = Path(__file__).resolve().parents[2]
    for m in active():
        if m.migrations is None:
            continue
        config = Config(str(backend / "alembic.ini"))
        # Provenza's env.py, the module's revisions (% is special in an ini value)
        config.set_main_option("script_location", str(backend / "alembic").replace("%", "%%"))
        config.set_main_option("version_locations", _directory(m).replace("%", "%%"))
        config.set_main_option("path_separator", "os")
        config.attributes["version_table"] = m.version_table
        log.info("migrating module %s", m.name)
        command.upgrade(config, "head")


def _directory(m: Module) -> str:
    from importlib import resources

    package, _, directory = str(m.migrations).partition(":")
    try:
        path = resources.files(package) / directory
    except Exception as exc:
        raise ModuleError(f"module {m.name}: its migrations {m.migrations} were not found: {exc}") from exc
    if not directory or not path.is_dir():
        raise ModuleError(f"module {m.name}: its migrations {m.migrations} were not found")
    return str(path)
