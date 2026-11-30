# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The agent's OpenTelemetry trace context goes with every request to Provenza
(provenza.client.trace_headers): the W3C traceparent of the current span,
never tracestate or baggage, and nothing without opentelemetry or a span.
"""

import httpx
import pytest

from provenza import Agent, client
from tests.conftest import SERVER

otel = pytest.importorskip("opentelemetry")
from opentelemetry import baggage, context, trace  # noqa: E402
from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags, TraceState  # noqa: E402

TRACE, SPAN = 0x4BF92F3577B34DA6A3CE929D0E0E4736, 0x00F067AA0BA902B7
TRACEPARENT = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


def _in_span(sampled=True):
    ctx = SpanContext(TRACE, SPAN, is_remote=False, trace_flags=TraceFlags(1 if sampled else 0),
                      trace_state=TraceState([("vendor", "secret-state")]))
    ctx = trace.set_span_in_context(NonRecordingSpan(ctx))
    return baggage.set_baggage("user", "jane.doe@example.com", context=ctx)


@pytest.fixture
def seen(server, tmp_path):
    """The agent, and every request's headers as the server got them."""
    headers = []

    def handle(request: httpx.Request) -> httpx.Response:
        headers.append({k.lower(): v for k, v in request.headers.items()})
        return server.handle(request)

    a = Agent("trace-bot", server_url=SERVER, enrollment_token="pvz_enr_" + "x" * 20,
              identity_path=str(tmp_path / "id.json"), transport=httpx.MockTransport(handle),
              async_transport=httpx.MockTransport(handle))
    yield a, headers
    a.close()


def test_headers_follow_the_current_span():
    assert client.trace_headers() == {}                                  # no span
    token = context.attach(_in_span())
    try:
        assert client.trace_headers() == {"traceparent": TRACEPARENT}    # nothing else
    finally:
        context.detach(token)
    assert client.trace_headers() == {}
    token = context.attach(_in_span(sampled=False))
    try:
        assert client.trace_headers() == {"traceparent": TRACEPARENT[:-2] + "00"}
    finally:
        context.detach(token)


def test_a_governed_call_carries_the_agents_trace(seen):
    agent, headers = seen

    @agent.tool(name="db.read")
    def read(q: str):
        return {"rows": 1}

    token = context.attach(_in_span())
    try:
        assert read("select 1") == {"rows": 1}
    finally:
        context.detach(token)
    governed = [h for h in headers if "x-agent-key" in h]
    assert governed and all(h.get("traceparent") == TRACEPARENT for h in governed)
    assert not any("tracestate" in h or "baggage" in h for h in headers)

    headers.clear()
    assert read("select 2") == {"rows": 1}                               # outside a span: none
    assert headers and not any("traceparent" in h for h in headers)


@pytest.mark.asyncio
async def test_async_calls_carry_it_too(seen):
    agent, headers = seen
    await agent.acheck("db.read", {"q": 1})                                # enrolls first, outside a span
    headers.clear()
    token = context.attach(_in_span())
    try:
        await agent.acheck("db.read", {"q": 2})
    finally:
        context.detach(token)
    assert headers and all(h.get("traceparent") == TRACEPARENT for h in headers)


def test_without_opentelemetry_nothing_is_sent(monkeypatch):
    monkeypatch.setattr(client, "_W3C", False)
    token = context.attach(_in_span())
    try:
        assert client.trace_headers() == {}
    finally:
        context.detach(token)


def test_a_broken_propagator_never_fails_a_request(monkeypatch):
    class Broken:
        def inject(self, carrier):
            raise RuntimeError("broken")
    monkeypatch.setattr(client, "_W3C", Broken())
    assert client.trace_headers() == {}
