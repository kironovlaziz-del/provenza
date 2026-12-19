# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
One check of every incoming JSON body: its text must be text.

JSON can spell a lone UTF-16 surrogate ("\\ud800" with no partner). Python
decodes it into a string that cannot be encoded as UTF-8, so it fails much
later - when it is stored, hashed or sent back - as a server error instead
of a refused request. This middleware refuses such a body at the door with
422 `request.invalid_text` and the path of the first string that holds one,
before any route reads it.

Only bodies that could hold one are parsed here: a body without a "\\uD8.."
to "\\uDF.." escape is passed on untouched (the common case costs a byte
search). A body that is not valid JSON is left to the route, which refuses
it as it always did.
"""

import json
import re
from typing import Any, List, Optional, Tuple

METHODS = ("POST", "PUT", "PATCH", "DELETE")
# a \u escape in the surrogate range D800-DFFF; checked properly only when present
_ESCAPE = re.compile(rb"\\u[dD][89abcdefABCDEF][0-9a-fA-F]{2}")


def is_json(headers) -> bool:
    ctype = dict(headers or []).get(b"content-type", b"").split(b";", 1)[0].strip().lower()
    return ctype == b"application/json" or ctype.endswith(b"+json")


def _bad(s: str) -> bool:
    if s.isascii():
        return False
    try:
        s.encode("utf-8")
        return False
    except UnicodeEncodeError:
        return True


def lone_surrogate(value: Any) -> Optional[str]:
    """The JSON path of the first key or string holding a lone surrogate, or None."""
    stack: List[Tuple[Any, str]] = [(value, "$")]
    while stack:
        node, where = stack.pop()
        if isinstance(node, str):
            if _bad(node):
                return where
        elif isinstance(node, dict):
            for k, v in node.items():
                if _bad(k):
                    return where
                stack.append((v, f"{where}.{k}"))
        elif isinstance(node, list):
            stack.extend((v, f"{where}[{i}]") for i, v in enumerate(node))
    return None


def refusal(data: bytes) -> Optional[str]:
    """Where a JSON body holds a lone surrogate, or None (also for no JSON at all)."""
    if not _ESCAPE.search(data):
        return None
    try:
        parsed = json.loads(data)
    except ValueError:
        return None
    return lone_surrogate(parsed)


class JSONTextMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in METHODS or not is_json(scope.get("headers")):
            return await self.app(scope, receive, send)
        chunks: List[bytes] = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                break
        data = b"".join(chunks)
        where = refusal(data)
        if where is not None:
            body = json.dumps({"detail": {"code": "request.invalid_text",
                                          "context": {"path": where[:200]}}}).encode()
            await send({"type": "http.response.start", "status": 422,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})
            return
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": data, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
