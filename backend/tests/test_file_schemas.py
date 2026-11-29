# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
docs/pvp/schemas/files/: JSON Schemas of the files a verifier reads - a
Proof of Authority, a signed policy release, a completeness report - next
to the generated schemas of the PVP messages they hold. Every sample in
sdk/testdata/authority/ and every valid case of the authority vectors fits
them, and a file that leaves out or garbles a member does not.
"""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "docs" / "pvp" / "schemas"
DOCS = [json.loads(p.read_text(encoding="utf-8")) for p in
        sorted(SCHEMAS.glob("*.schema.json")) + sorted((SCHEMAS / "files").glob("*.schema.json"))]
REGISTRY = Registry().with_resources([(d["$id"], Resource.from_contents(d)) for d in DOCS])
BY_ID = {d["$id"]: d for d in DOCS}
FILE = "urn:provenza:pvp:1:files/"
FOR_COMMAND = {"authority": FILE + "authority.schema.json", "completeness": FILE + "completeness.schema.json",
               "receipt": "urn:provenza:pvp:1:receipt.schema.json"}
VECTORS = json.loads((ROOT / "sdk" / "testdata" / "authority-vectors.json").read_text(encoding="utf-8"))
VALID = [c for c in VECTORS["cases"] if c["expect"] == "verified"]


def _errors(schema_id, doc):
    return list(Draft202012Validator(BY_ID[schema_id], registry=REGISTRY).iter_errors(doc))


def test_the_schemas_are_valid_json_schemas():
    for d in DOCS:
        Draft202012Validator.check_schema(d)
    assert {FILE + n for n in ("common.schema.json", "release.schema.json", "authority.schema.json",
                               "completeness.schema.json")} <= set(BY_ID)


@pytest.mark.parametrize("case", VALID, ids=[c["name"] for c in VALID])
def test_every_valid_sample_fits_its_schema(case):
    assert _errors(FOR_COMMAND[case["command"]], case["document"]) == []
    for release in case["document"].get("releases") or []:
        assert _errors(FILE + "release.schema.json", release) == []


def test_the_sample_files_fit():
    for p in (ROOT / "sdk" / "testdata" / "authority").glob("*.json"):
        doc = json.loads(p.read_text(encoding="utf-8"))
        kind = doc.get("type")
        assert _errors(FOR_COMMAND[kind], doc) == [], p.name


def _authority():
    return copy.deepcopy(next(c["document"] for c in VALID if c["name"] == "authority/approved"))


@pytest.mark.parametrize("change", [
    lambda d: d.pop("receipt"),
    lambda d: d.update(type="receipt"),
    lambda d: d["releases"][0]["release"]["bundle"].update(sha256="ABC"),
    lambda d: d["releases"][0]["manifest"].pop("signers"),
    lambda d: d["releases"][0]["signatures"][0]["assertion"].pop("signature"),
    lambda d: d["receipt"]["approval"]["statement"].update(decision="maybe"),
    lambda d: d["receipt"]["approval"].update(extra=1),
    lambda d: d["receipt"]["audit_proof"].update(format="something/2"),
    lambda d: d["receipt"]["audit_proof"]["inclusion_path"].append("not hex"),
], ids=["no receipt", "wrong type", "bundle hash not hex", "manifest without signers", "assertion without signature",
        "approval decision unknown", "approval with an unknown member", "audit proof format", "inclusion path"])
def test_a_garbled_file_does_not_fit(change):
    doc = _authority()
    change(doc)
    assert _errors(FOR_COMMAND["authority"], doc)
