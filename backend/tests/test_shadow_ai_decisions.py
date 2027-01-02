"""What a decision about a sighting does to the next visits: one service is
one sighting, Dismiss and Register last, Block closes the service in the AI
Domain Catalog, and a blocked service is always reported."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app.models.ai_incident import AIIncident
from app.models.shadow_ai_sighting import ShadowAISighting
from app.schemas.telemetry import TelemetryEventIn
from tests.conftest import auth_headers
from tests.test_extension_catalog import _source
from tests.test_shadow_ai_people import _ingest, _visit

pytestmark = pytest.mark.asyncio
API = "/api/v1/shadow-ai/"


class Org:
    def __init__(self, client, db, org_and_users, token):
        self.client, self.db, self.o, self.h = client, db, org_and_users, auth_headers(token)

    async def visit(self, *domains, **kw):
        await _ingest(self.db, self.o, [_visit(d, **kw) for d in domains])

    async def rows(self):
        r = await self.client.get(API, headers=self.h)
        assert r.status_code == 200, r.text
        return sorted(r.json()["items"], key=lambda x: x["id"])

    async def do(self, sighting_id, action, expect=200):
        if action in ("dismissed", "reviewing"):
            r = await self.client.put(f"{API}{sighting_id}", json={"status": action}, headers=self.h)
        else:
            r = await self.client.post(f"{API}{sighting_id}/{action}", json={}, headers=self.h)
        assert r.status_code == expect, r.text
        return r.json()

    async def catalog(self):
        r = await self.client.get("/api/v1/domain-catalog/", headers=self.h)
        return {e["domain"]: e for e in r.json()["items"]}

    async def incidents(self):
        return await self.db.scalar(select(func.count(AIIncident.id)).where(AIIncident.org_id == self.o["org"].id))


@pytest.fixture
async def org(client, db_session, org_and_users, admin_token):
    await _source(db_session, org_and_users["org"].id)
    return Org(client, db_session, org_and_users, admin_token)


async def test_one_service_is_one_sighting(org):
    await org.visit("www.deepseek.com", user="anna@corp.example")
    await org.visit("deepseek.com", "platform.deepseek.com", user="bob@corp.example", browser="b2")
    await org.visit("platform.deepseek.com", browser="b3")
    (row,) = await org.rows()
    assert row["domain"] == row["service"] == "deepseek.com" and row["policy"] == "unknown"
    assert row["seen_count"] == 4 and row["people"] == 2 and row["unidentified_browsers"] == 1
    who = (await org.client.get(f"{API}{row['id']}/people", headers=org.h)).json()
    assert {p["user"]: p["visits"] for p in who["people"]} == {"anna@corp.example": 1, "bob@corp.example": 2}
    # the chat is a service of its own in the built-in list; a host nobody knows is itself
    await org.visit("chat.deepseek.com", "www.new-ai.example", "new-ai.example")
    assert [r["domain"] for r in await org.rows()] == ["deepseek.com", "chat.deepseek.com", "new-ai.example"]


async def test_dismiss_lasts_and_can_be_reopened(org):
    await org.visit("grok.com")
    (row,) = await org.rows()
    await org.do(row["id"], "dismissed")
    await org.visit("grok.com", "www.grok.com")
    (row,) = await org.rows()
    assert row["status"] == "dismissed" and row["seen_count"] == 3
    row = await org.do(row["id"], "reviewing")
    assert row["status"] == "reviewing" and row["resolved_at"] is None
    await org.visit("grok.com")
    assert [(r["status"], r["seen_count"]) for r in await org.rows()] == [("reviewing", 4)]


async def test_a_decision_covers_the_duplicates_of_before(org):
    """Sightings from before one service was one sighting."""
    for d in ("deepseek.com", "www.deepseek.com", "platform.deepseek.com", "deepseek.com.evil.example"):
        org.db.add(ShadowAISighting(org_id=org.o["org"].id, tool_name="DeepSeek", domain=d, status="new",
                                    detected_via="domain_visit", display_meta={"kind": "domain", "domain": d}))
    await org.db.flush()
    await org.do((await org.rows())[1]["id"], "dismissed")
    assert [r["status"] for r in await org.rows()] == ["dismissed"] * 3 + ["new"]
    await org.visit("platform.deepseek.com")
    assert len(await org.rows()) == 4


async def test_register_allows_the_service(org):
    await org.visit("www.grok.com")
    (row,) = await org.rows()
    await org.do(row["id"], "register")
    assert (await org.catalog())["grok.com"]["policy_status"] == "allowed"
    await org.visit("grok.com", "www.grok.com")
    (row,) = await org.rows()
    assert row["status"] == "registered" and row["policy"] == "allowed"
    await org.do(row["id"], "block", expect=409)


async def test_block_closes_the_service_and_unblock_opens_it(org):
    await org.visit("www.deepseek.com")
    (row,) = await org.rows()
    await org.do(row["id"], "block")
    assert (await org.catalog())["deepseek.com"]["policy_status"] == "blocked"
    (row,) = await org.rows()
    assert row["status"] == "blocked" and row["policy"] == "blocked"
    await org.do(row["id"], "dismissed", expect=409)

    # the browsers get it, with the chat that is under the same domain
    ext = await _source(org.db, org.o["org"].id)
    listed = (await org.client.get(f"{API}extension/catalog", headers=ext)).json()["domains"]
    assert {d["domain"]: d["status"] for d in listed if "deepseek" in d["domain"]} == {
        "deepseek.com": "blocked", "chat.deepseek.com": "blocked"}

    # every attempt is counted, one incident a day
    await org.visit("deepseek.com", "deepseek.com", "www.deepseek.com", action="blocked")
    (row,) = await org.rows()
    assert row["seen_count"] == 4 and await org.incidents() == 1
    s = await org.db.get(ShadowAISighting, row["id"])
    s.display_meta = {**s.display_meta, "incident_at": (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()}
    await org.db.flush()
    await org.visit("deepseek.com", action="blocked")
    assert await org.incidents() == 2

    await org.do(row["id"], "unblock")
    assert (await org.catalog())["deepseek.com"]["policy_status"] == "unknown"
    assert (await org.rows())[0]["status"] == "reviewing"
    await org.visit("deepseek.com")
    assert len(await org.rows()) == 1 and await org.incidents() == 2


async def test_a_blocked_service_is_reported_even_when_dismissed(org):
    await org.visit("grok.com")
    (row,) = await org.rows()
    await org.do(row["id"], "dismissed")
    r = await org.client.post("/api/v1/domain-catalog/", headers=org.h,
                              json={"domain": "grok.com", "policy_status": "blocked"})
    assert r.status_code == 200
    await org.visit("grok.com", "grok.com")
    assert len(await org.rows()) == 1 and await org.incidents() == 1


@pytest.mark.parametrize("how", ["put", "delete"])
async def test_a_sighting_follows_the_catalog(org, how):
    await org.visit("grok.com")
    (row,) = await org.rows()
    await org.do(row["id"], "block")
    entry = (await org.catalog())["grok.com"]["id"]
    url = f"/api/v1/domain-catalog/{entry}"
    r = await (org.client.put(url, json={"policy_status": "allowed"}, headers=org.h) if how == "put"
               else org.client.delete(url, headers=org.h))
    assert r.status_code == 200, r.text
    assert (await org.rows())[0]["status"] == "reviewing"


async def test_local_programs_stay_dismissed_and_cannot_be_blocked(org):
    def found(agent):
        return TelemetryEventIn(event_type="process_detected", domain="localhost", agent_id=agent,
                                payload={"process_name": "ollama", "ai_tool": "Ollama"})

    await _ingest(org.db, org.o, [found("pc-1")])
    (row,) = await org.rows()
    assert row["policy"] is None
    await org.do(row["id"], "block", expect=409)
    await org.do(row["id"], "dismissed")
    await _ingest(org.db, org.o, [found("pc-1"), found("pc-2")])
    assert [(r["status"], r["seen_count"]) for r in await org.rows()] == [("dismissed", 2), ("new", 1)]


async def test_a_visit_without_a_real_host_is_still_one_sighting(org):
    await org.visit(None)
    await org.visit(None, None)
    (row,) = await org.rows()
    assert row["seen_count"] == 3 and row["policy"] is None


async def test_only_an_administrator_blocks(org, approver_token):
    await org.visit("grok.com")
    (row,) = await org.rows()
    for action in ("block", "unblock"):
        assert (await org.client.post(f"{API}{row['id']}/{action}", headers=auth_headers(approver_token))).status_code == 403
