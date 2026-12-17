"""
The observability bus drops a malformed pub/sub message - not JSON, or an
element that is not an event object - but counts it and logs it, instead of
skipping it silently.
"""

import json
import logging

from app.core import obs_bus


class _FakePubSub:
    def __init__(self, messages):
        self._messages = list(messages)

    async def subscribe(self, channel):
        pass

    async def unsubscribe(self, channel):
        pass

    async def get_message(self, ignore_subscribe_messages=True, timeout=1.0):
        return self._messages.pop(0) if self._messages else None

    async def aclose(self):
        pass


class _FakeRedis:
    messages: list = []

    def __init__(self, **kwargs):
        pass

    def pubsub(self):
        return _FakePubSub(self.messages)

    async def aclose(self):
        pass


def _msg(data):
    return {"type": "message", "data": data}


async def test_malformed_messages_are_counted_and_logged(monkeypatch, caplog):
    import redis.asyncio

    _FakeRedis.messages = [
        _msg("{not json"),
        _msg(json.dumps([{"id": 1}, 7, "x", {"id": 2}])),
        _msg(json.dumps({"id": 3})),
        _msg(json.dumps([{"id": 4}])),
    ]
    monkeypatch.setattr(redis.asyncio, "Redis", _FakeRedis)
    monkeypatch.setattr(obs_bus, "_last_drop_warning", 0.0)
    before = obs_bus.dropped_messages()

    got = []
    with caplog.at_level(logging.WARNING, logger=obs_bus.log.name):
        stream = obs_bus.subscribe(42)
        async for ev in stream:
            got.append(ev["id"])
            if len(got) == 4:
                break
        await stream.aclose()

    assert got == [1, 2, 3, 4]                              # good events still arrive, in order
    assert obs_bus.dropped_messages() - before == 3         # one non-JSON message, two non-object elements
    warnings = [r.getMessage() for r in caplog.records if "dropped a malformed message" in r.getMessage()]
    assert len(warnings) == 1                               # at most one warning a minute
    assert "obs:agents:42" in warnings[0] and "not JSON" in warnings[0]
