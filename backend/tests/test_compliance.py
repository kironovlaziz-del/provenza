"""
Compliance auto-mapping: catalog, live status from Provenza data, OWASP
items following the guard modes, per-system EU AI Act obligations for a
high-risk system, attestations (rules, expiry of the manual state), and
immutable reports with an integrity hash.
"""

import secrets

import pytest

from tests.conftest import auth_headers

C = "/api/v1/compliance"


async def _status(client, token, frameworks=None):
    r = await client.get(C + "/status", params={"frameworks": frameworks} if frameworks else None,
                         headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


def _req(result, rid):
    return next(r for r in result["requirements"] if r["id"] == rid)


async def _agent(client, token):
    r = await client.post("/api/v1/agents/register",
                          json={"name": "cmp-" + secrets.token_hex(3), "agent_type": "custom", "capabilities": ["read"],
                                "allowed_tools": [], "allowed_models": [], "max_delegation_depth": 1},
                          headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _high_risk_system(client, token):
    r = await client.post("/api/v1/inventory/", json={"name": "hr-" + secrets.token_hex(3), "kind": "other",
                                                      "domain": "general"}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    sid = r.json()["id"]
    r = await client.post(f"/api/v1/inventory/{sid}/confirm-risk",
                          json={"tier": "high", "justification": "screens job applicants"}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return sid


class TestStatus:
    @pytest.mark.asyncio
    async def test_catalog_and_all_frameworks(self, client, admin_token):
        cat = (await client.get(C + "/catalog", headers=auth_headers(admin_token))).json()
        assert set(cat["frameworks"]) == {"eu_ai_act", "gdpr", "iso42001", "nist_ai_rmf", "owasp_agentic",
                                          "owasp_llm", "mitre_atlas", "nis2", "dora"}
        res = await _status(client, admin_token)
        assert len(res["requirements"]) == len(cat["requirements"])
        for fw, s in res["summary"].items():
            assert set(s["counts"]) == {"pass", "partial", "fail", "manual", "unverified", "na"}
            assert s["score"] is None or 0 <= s["score"] <= 100
        assert all(r["status"] in ("pass", "partial", "fail", "manual", "unverified", "na") for r in res["requirements"])
        only = await _status(client, admin_token, "gdpr")
        assert set(only["summary"]) == {"gdpr"} and all(r["framework"] == "gdpr" for r in only["requirements"])

    @pytest.mark.asyncio
    async def test_content_guards_are_attested_not_checked(self, client, admin_token, db_session, org_and_users):
        """Provenza no longer scans content: ASI01/05/06/07 and LLM02 are
        confirmed by a person, not measured."""
        from sqlalchemy import update

        from app.models.agent import Agent
        await db_session.execute(update(Agent).where(Agent.org_id == org_and_users["org"].id).values(status="retired"))
        res = await _status(client, admin_token, "owasp_agentic")
        assert res["summary"]["owasp_agentic"]["score"] is None                # no agent: nothing to attest
        await _agent(client, admin_token)
        res = await _status(client, admin_token, "owasp_agentic,owasp_llm")
        for rid in ("asi01", "asi05", "asi06", "asi07", "llm02"):
            r = _req(res, rid)
            assert r["attest"] is True and r["status"] == "manual" and r["fix"] is None, (rid, r)
        r = await client.post(C + "/attestations", json={"requirement_id": "asi01", "status": "met"},
                              headers=auth_headers(admin_token))
        assert r.status_code in (200, 201), r.text
        assert _req(await _status(client, admin_token, "owasp_agentic"), "asi01")["status"] == "pass"

    @pytest.mark.asyncio
    async def test_retention_drives_gdpr_storage_limitation(self, client, admin_token):
        R = "/api/v1/retention/settings"
        await client.put(R, json={"agent_content_retention_days": None}, headers=auth_headers(admin_token))
        r = _req(await _status(client, admin_token, "gdpr"), "gdpr.art5_1e")
        assert r["status"] == "fail" and r["fix"] == "/retention"
        assert _req(await _status(client, admin_token, "gdpr"), "gdpr.art25")["status"] == "partial"
        await client.put(R, json={"agent_content_retention_days": 90}, headers=auth_headers(admin_token))
        res = await _status(client, admin_token, "gdpr")
        r = _req(res, "gdpr.art5_1e")
        assert r["status"] == "pass" and any(e["value"] == 90 for e in r["evidence"])
        assert _req(res, "gdpr.art25")["status"] == "pass"


class TestHighRiskSystem:
    @pytest.mark.asyncio
    async def test_per_system_obligations_and_attestation(self, client, admin_token):
        sid = await _high_risk_system(client, admin_token)
        res = await _status(client, admin_token, "eu_ai_act")
        art9 = next(s for s in _req(res, "euaia.art9")["systems"] if s["system_id"] == sid)
        assert art9["status"] == "pass"                                   # risk confirmed by a person
        art11 = next(s for s in _req(res, "euaia.art11")["systems"] if s["system_id"] == sid)
        assert art11["status"] == "manual"                                # technical documentation: a person states it

        r = await client.post(C + "/attestations", json={"requirement_id": "euaia.art11", "system_id": sid, "status": "met",
                                                         "note": "Annex IV file v1", "evidence_url": "https://docs.example/annex-iv"},
                              headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        res = await _status(client, admin_token, "eu_ai_act")
        art11 = next(s for s in _req(res, "euaia.art11")["systems"] if s["system_id"] == sid)
        assert art11["status"] == "pass" and art11["attestation"]["evidence_url"] == "https://docs.example/annex-iv"

        sys_view = (await client.get(f"{C}/systems/{sid}", headers=auth_headers(admin_token))).json()
        assert {r["id"] for r in sys_view["requirements"]} >= {"euaia.art9", "euaia.art11", "euaia.art14"}

        # human oversight outside Provenza is described by a person: their word settles it
        art14 = lambda res: next(s for s in _req(res, "euaia.art14")["systems"] if s["system_id"] == sid)["status"]
        assert art14(res) == "manual"
        r = await client.post(C + "/attestations", json={"requirement_id": "euaia.art14", "system_id": sid, "status": "met"},
                              headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        assert art14(await _status(client, admin_token, "eu_ai_act")) == "pass"

        # a newer attestation supersedes the old one; the history stays
        await client.post(C + "/attestations", json={"requirement_id": "euaia.art11", "system_id": sid, "status": "not_met"},
                          headers=auth_headers(admin_token))
        res = await _status(client, admin_token, "eu_ai_act")
        assert next(s for s in _req(res, "euaia.art11")["systems"] if s["system_id"] == sid)["status"] == "fail"
        hist = (await client.get(C + "/attestations", params={"requirement_id": "euaia.art11", "system_id": sid},
                                 headers=auth_headers(admin_token))).json()
        assert [h["status"] for h in hist] == ["not_met", "met"]

    @pytest.mark.asyncio
    async def test_attestation_rules(self, client, admin_token, approver_token):
        sid = await _high_risk_system(client, admin_token)
        cases = [
            ({"requirement_id": "gdpr.art5_1e", "status": "met"}, 409),                     # automatic
            ({"requirement_id": "euaia.art11", "status": "met"}, 422),                      # per system, no id
            ({"requirement_id": "euaia.art4", "system_id": sid, "status": "met"}, 422),     # org-wide with id
            ({"requirement_id": "nope", "status": "met"}, 404),
            ({"requirement_id": "euaia.art4", "status": "maybe"}, 422),
            ({"requirement_id": "euaia.art4", "status": "met", "evidence_url": "javascript:alert(1)"}, 422),
        ]
        for body, code in cases:
            r = await client.post(C + "/attestations", json=body, headers=auth_headers(admin_token))
            assert r.status_code == code, (body, r.status_code, r.text)
        r = await client.post(C + "/attestations", json={"requirement_id": "euaia.art4", "status": "met"},
                              headers=auth_headers(approver_token))
        assert r.status_code == 403
        assert (await client.get(C + "/status", headers=auth_headers(approver_token))).status_code == 200


class TestReports:
    @pytest.mark.asyncio
    async def test_report_snapshot_and_integrity(self, client, admin_token):
        r = await client.post(C + "/reports", json={"frameworks": ["eu_ai_act", "gdpr"]}, headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        rid, digest = r.json()["id"], r.json()["sha256"]
        got = (await client.get(f"{C}/reports/{rid}", headers=auth_headers(admin_token))).json()
        assert got["sha256"] == digest and got["integrity_ok"] is True
        assert set(got["content"]["summary"]) == {"eu_ai_act", "gdpr"}
        lst = (await client.get(C + "/reports", headers=auth_headers(admin_token))).json()
        assert lst[0]["id"] == rid and "content" not in lst[0]
        assert (await client.get(f"{C}/reports/99999999", headers=auth_headers(admin_token))).status_code == 404


    @pytest.mark.asyncio
    async def test_says_whose_it_is_and_what_it_covers(self, client, admin_token, org_and_users):
        h = auth_headers(admin_token)
        sid = await _high_risk_system(client, admin_token)
        await client.post(C + "/attestations", json={"requirement_id": "euaia.art11", "system_id": sid, "status": "met"},
                          headers=h)
        rid = (await client.post(C + "/reports", json={}, headers=h)).json()["id"]
        got = (await client.get(f"{C}/reports/{rid}", headers=h)).json()
        c = got["content"]
        org, admin = org_and_users["org"], org_and_users["admin"]
        assert c["organization"] == {"id": org.id, "name": org.name}
        assert c["prepared_by"] == {"id": admin.id, "name": admin.name or admin.email, "role": "admin"}
        s = next(x for x in c["scope"]["systems"] if x["id"] == sid)
        assert s["risk_tier"] == "high" and s["stage"] and s["owner"] is None
        assert c["people"][str(admin.id)] == (admin.name or admin.email)      # who attested, by name
        assert got["audit_seq"] > 0

    @pytest.mark.asyncio
    async def test_the_file_is_for_report_readers_and_refuses_an_altered_report(self, client, admin_token, db_session):
        from sqlalchemy.orm.attributes import flag_modified

        from app.models.compliance import ComplianceReport

        h = auth_headers(admin_token)
        rid = (await client.post(C + "/reports", json={"frameworks": ["gdpr"]}, headers=h)).json()["id"]
        r = await client.get(f"{C}/reports/{rid}/file", headers=h)
        assert r.status_code == 200, r.text
        assert r.json()["audit_proof"]["record"]["payload"]["metadata"]["sha256"] == r.json()["sha256"]
        assert (await client.get(f"{C}/reports/99999999/file", headers=h)).status_code == 404
        assert (await client.get(f"{C}/reports/{rid}/file")).status_code in (401, 403)
        rep = await db_session.get(ComplianceReport, rid)
        rep.content["summary"]["gdpr"]["score"] = 100
        flag_modified(rep, "content")
        await db_session.flush()
        r = await client.get(f"{C}/reports/{rid}/file", headers=h)
        assert r.status_code == 409 and r.json()["detail"] == "compliance.report_altered", r.text
        assert (await client.get(f"{C}/reports/{rid}", headers=h)).json()["integrity_ok"] is False


class TestNothingIsMetWithoutEvidence:
    """What the records do not tell is not verified: neither met nor not
    applicable."""

    UNTESTED = ("iso.a5", "iso.a6_2_4", "nist.measure1", "llm09", "atlas.m0003", "atlas.m0008", "nis2.21e", "dora.24")

    @staticmethod
    async def _system(client, token, tier=None, **fields):
        h = auth_headers(token)
        r = await client.post("/api/v1/inventory/", json={"name": "s-" + secrets.token_hex(3), "kind": "other",
                                                          "domain": "general"}, headers=h)
        sid = r.json()["id"]
        if tier:
            r = await client.post(f"/api/v1/inventory/{sid}/confirm-risk",
                                  json={"tier": tier, "justification": "looked at with the owner"}, headers=h)
            assert r.status_code == 200, r.text
        if fields:
            r = await client.patch(f"/api/v1/inventory/{sid}", json=fields, headers=h)
            assert r.status_code == 200, r.text
        return sid

    @staticmethod
    async def _retire_all(db, org_id):
        from sqlalchemy import update

        from app.models.ai_system import AISystem
        await db.execute(update(AISystem).where(AISystem.org_id == org_id).values(lifecycle_stage="retired"))
        await db.flush()

    @pytest.mark.asyncio
    async def test_an_unconfirmed_tier_is_not_a_pass(self, client, admin_token, db_session, org_and_users):
        await self._retire_all(db_session, org_and_users["org"].id)
        res = await _status(client, admin_token)
        for rid in self.UNTESTED + ("euaia.art5", "euaia.art6", "iso.a3", "iso.a6", "gdpr.art30", "gdpr.art35",
                                    "euaia.art9", "euaia.art17"):
            assert _req(res, rid)["status"] == "unverified", rid          # an empty inventory proves nothing

        sid = await self._system(client, admin_token)
        res = await _status(client, admin_token)
        for rid in self.UNTESTED:
            r = _req(res, rid)
            assert r["status"] == "unverified" and "not confirmed for 1 of 1" in r["detail"], (rid, r)
        for rid in ("euaia.art9", "euaia.art17", "euaia.art26", "euaia.art27", "euaia.art72", "euaia.art73"):
            r = _req(res, rid)
            assert (r["status"], r["applicable"], r["fix"]) == ("unverified", "unknown", "/inventory"), (rid, r)
        s = res["summary"]["dora"]
        assert s["applicable"] == sum(s["counts"].values()) - s["counts"]["na"]

        # a person confirms it as minimal: now, and only now, they do not apply
        r = await client.post(f"/api/v1/inventory/{sid}/confirm-risk",
                              json={"tier": "minimal", "justification": "internal search"}, headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        res = await _status(client, admin_token)
        for rid in self.UNTESTED + ("euaia.art9", "euaia.art17", "euaia.art26", "euaia.art72", "euaia.art73"):
            assert _req(res, rid)["status"] == "na", rid

    @pytest.mark.asyncio
    async def test_high_risk_obligations_look_at_the_high_risk_systems(self, client, admin_token, db_session, org_and_users):
        await self._retire_all(db_session, org_and_users["org"].id)
        await self._system(client, admin_token, "minimal")                          # nobody owns it
        hr = await self._system(client, admin_token, "high", business_owner="HR", ai_act_roles=["deployer"])
        res = await _status(client, admin_token, "eu_ai_act")
        art26 = _req(res, "euaia.art26")
        assert "Named owner: 1 of 1" in art26["detail"], art26                       # not 1 of 2
        assert _req(res, "euaia.art73")["status"] == "manual"
        assert _req(res, "euaia.art17")["status"] == "na"                           # a provider's: none is high-risk
        assert hr in [s["system_id"] for s in _req(res, "euaia.art27")["systems"]]

    @pytest.mark.asyncio
    async def test_dates_of_the_ai_act(self, client, admin_token):
        res = await _status(client, admin_token, "eu_ai_act,gdpr")
        assert _req(res, "euaia.art4")["applies_from"] == "2025-02-02"
        assert _req(res, "euaia.art50")["applies_from"] == "2026-08-02"
        for rid in ("euaia.art6", "euaia.art17", "euaia.art26", "euaia.art27"):
            r = _req(res, rid)
            assert (r["applies_from"], r["annex_i_from"]) == ("2027-12-02", "2028-08-02"), rid
        assert _req(res, "gdpr.art32")["applies_from"] is None


class TestAIActRoles:
    """The organization's role per AI system (provider, deployer, importer,
    distributor) decides which EU AI Act obligations apply to it."""

    @pytest.mark.asyncio
    async def test_a_deployer_gets_deployer_obligations_only(self, client, admin_token):
        sid = await _high_risk_system(client, admin_token)
        r = await client.patch(f"/api/v1/inventory/{sid}", json={"ai_act_roles": ["deployer"]},
                               headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        assert r.json()["ai_act_roles"] == ["deployer"]

        res = await _status(client, admin_token, "eu_ai_act")
        on = lambda rid: [s["system_id"] for s in _req(res, rid).get("systems", [])]
        assert sid not in on("euaia.art9") and sid not in on("euaia.art11")   # provider's
        assert sid in on("euaia.art27") and sid in on("euaia.art14")          # deployer's, both
        assert _req(res, "euaia.art17")["status"] == "na"                     # org-wide, provider only
        assert "provider" in _req(res, "euaia.art17")["detail"]
        assert _req(res, "euaia.art26")["status"] != "na"
        assert _req(res, "euaia.art3")["status"] == "pass"

    @pytest.mark.asyncio
    async def test_unstated_roles_keep_every_obligation(self, client, admin_token):
        sid = await _high_risk_system(client, admin_token)
        res = await _status(client, admin_token, "eu_ai_act")
        for rid in ("euaia.art9", "euaia.art23", "euaia.art24", "euaia.art27"):
            assert sid in [s["system_id"] for s in _req(res, rid)["systems"]], rid
        assert _req(res, "euaia.art3")["status"] in ("fail", "partial")

    @pytest.mark.asyncio
    async def test_roles_are_validated(self, client, admin_token):
        sid = await _high_risk_system(client, admin_token)
        for bad in (["manufacturer"], None):
            r = await client.patch(f"/api/v1/inventory/{sid}", json={"ai_act_roles": bad},
                                   headers=auth_headers(admin_token))
            assert r.status_code == 422, bad
        r = await client.patch(f"/api/v1/inventory/{sid}", json={"ai_act_roles": ["deployer", "provider", "deployer"]},
                               headers=auth_headers(admin_token))
        assert r.json()["ai_act_roles"] == ["provider", "deployer"]


class TestMoreFrameworks:
    """OWASP LLM Top 10, MITRE ATLAS, NIS2 and DORA read the same Provenza
    evidence; what only a person can confirm is attested."""

    @pytest.mark.asyncio
    async def test_consumption_caps_and_mfa(self, client, admin_token, db_session, org_and_users):
        res = await _status(client, admin_token, "owasp_llm,mitre_atlas,nis2,dora")
        assert set(res["summary"]) == {"owasp_llm", "mitre_atlas", "nis2", "dora"}
        # the gateway's default caps
        assert _req(res, "llm10")["status"] == "pass" and _req(res, "atlas.m0004")["status"] == "pass"

        assert _req(res, "nis2.21j")["status"] == "fail"           # no second factor required
        # require it for everyone (the admin has one, so its session goes on)
        org_and_users["org"].mfa_required = "all"
        org_and_users["admin"].totp_enabled = True
        await db_session.flush()
        assert _req(await _status(client, admin_token, "nis2"), "nis2.21j")["status"] == "pass"

    @pytest.mark.asyncio
    async def test_attested_items(self, client, admin_token):
        r = await client.post(C + "/attestations", json={"requirement_id": "llm05", "status": "met"},
                              headers=auth_headers(admin_token))
        assert r.status_code in (200, 201), r.text
        assert _req(await _status(client, admin_token, "owasp_llm"), "llm05")["status"] == "pass"



class TestFrameworkSelection:
    """An organization chooses the frameworks it follows; the status and new
    reports default to that choice."""

    @pytest.mark.asyncio
    async def test_choose_frameworks(self, client, admin_token, approver_token):
        h = auth_headers(admin_token)
        got = (await client.get(C + "/frameworks", headers=h)).json()
        assert set(got["selected"]) == set(got["available"]) and "dora" in got["available"]

        r = await client.put(C + "/frameworks", json={"frameworks": ["gdpr", "eu_ai_act"]}, headers=h)
        assert r.status_code == 200, r.text
        assert r.json()["selected"] == ["eu_ai_act", "gdpr"]              # catalog order
        assert (await client.get(C + "/frameworks", headers=h)).json()["selected"] == ["eu_ai_act", "gdpr"]

        assert set((await _status(client, admin_token))["summary"]) == {"eu_ai_act", "gdpr"}
        # an explicit choice still shows any framework
        assert set((await _status(client, admin_token, "dora"))["summary"]) == {"dora"}
        rep = await client.post(C + "/reports", json={}, headers=h)
        assert rep.status_code == 200, rep.text
        got = (await client.get(f"{C}/reports/{rep.json()['id']}", headers=h)).json()
        assert set(got["content"]["summary"]) == {"eu_ai_act", "gdpr"}

        # choosing all of them goes back to "all", including frameworks added later
        every = list((await client.get(C + "/frameworks", headers=h)).json()["available"])
        assert (await client.put(C + "/frameworks", json={"frameworks": every}, headers=h)).status_code == 200
        assert set((await _status(client, admin_token))["summary"]) == set(every)

    @pytest.mark.asyncio
    async def test_rules(self, client, admin_token, approver_token):
        h = auth_headers(admin_token)
        assert (await client.put(C + "/frameworks", json={"frameworks": []}, headers=h)).status_code == 422
        assert (await client.put(C + "/frameworks", json={"frameworks": ["sox"]}, headers=h)).status_code == 422
        # approvers read the choice but do not change it
        assert (await client.get(C + "/frameworks", headers=auth_headers(approver_token))).status_code == 200
        assert (await client.put(C + "/frameworks", json={"frameworks": ["gdpr"]},
                                 headers=auth_headers(approver_token))).status_code == 403

    @pytest.mark.asyncio
    async def test_reports_accept_every_framework(self, client, admin_token):
        r = await client.post(C + "/reports", json={"frameworks": ["nis2", "dora"]}, headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        assert (await client.post(C + "/reports", json={"frameworks": ["nope"]},
                                  headers=auth_headers(admin_token))).status_code == 422
