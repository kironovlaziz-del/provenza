# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Migrate the tables of the modules switched on with PROVENZA_MODULES
(docs/modules.md). Run after `alembic upgrade head`; without modules it does
nothing.

    python scripts/migrate_modules.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import modules  # noqa: E402

if __name__ == "__main__":
    try:
        modules.migrate()
    except modules.ModuleError as exc:
        sys.exit(f"[provenza] FATAL: {exc}")
