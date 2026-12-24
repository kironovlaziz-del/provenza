# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""An example of a Provenza module: a note about each agent. Read before the
application is loaded, so it imports nothing else of it."""

from app.core.modules import Module

module = Module(
    name="example",
    version="0.1.0",
    interface=1,
    router="provenza_example.api:router",
    migrations="provenza_example:migrations",
)
