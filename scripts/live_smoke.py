"""Bounded local Cerbos PDP smoke check using synthetic policies and identities."""

import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


BASE = os.environ["CERBOS_TEST_BASE"]
HERE = Path(os.environ["CERBOS_TEST_WORK"])


def check(request_id, roles, resources, principal_id="local-test"):
    body = {
        "requestId": request_id,
        "principal": {"id": principal_id, "roles": roles},
        "resources": resources,
    }
    req = Request(
        BASE + "/api/check/resources",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-Audit-Probe": "test-only"},
    )
    with urlopen(req, timeout=5) as response:
        assert response.status == 200
        return body, json.load(response)


tests = [
    (
        "reader",
        ["reader"],
        [{"resource": {"kind": "audit_demo", "id": "doc-1"}, "actions": ["view", "edit"]}],
        {"doc-1": {"view": "EFFECT_ALLOW", "edit": "EFFECT_DENY"}},
    ),
    (
        "guest",
        ["guest"],
        [{"resource": {"kind": "audit_demo", "id": "doc-1"}, "actions": ["view"]}],
        {"doc-1": {"view": "EFFECT_DENY"}},
    ),
    (
        "missing-policy",
        ["reader"],
        [{"resource": {"kind": "no_such_demo_policy", "id": "doc-2"}, "actions": ["view"]}],
        {"doc-2": {"view": "EFFECT_DENY"}},
    ),
    (
        "mixed-batch",
        ["reader"],
        [
            {"resource": {"kind": "audit_demo", "id": "doc-1"}, "actions": ["view"]},
            {"resource": {"kind": "no_such_demo_policy", "id": "doc-2"}, "actions": ["view"]},
        ],
        {"doc-1": {"view": "EFFECT_ALLOW"}, "doc-2": {"view": "EFFECT_DENY"}},
    ),
    (
        "cross-role-allow",
        ["reader", "restricted"],
        [{"resource": {"kind": "audit_role_conflict", "id": "doc-3"}, "actions": ["view"]}],
        {"doc-3": {"view": "EFFECT_ALLOW"}},
    ),
    (
        "same-role-deny",
        ["manager"],
        [{"resource": {"kind": "audit_role_conflict", "id": "doc-3"}, "actions": ["approve"]}],
        {"doc-3": {"approve": "EFFECT_DENY"}},
    ),
    (
        "role-both-allow",
        ["limited"],
        [{"resource": {"kind": "audit_role_constraint", "id": "doc-4"}, "actions": ["view"]}],
        {"doc-4": {"view": "EFFECT_ALLOW"}},
    ),
    (
        "role-list-excludes",
        ["limited"],
        [{"resource": {"kind": "audit_role_constraint", "id": "doc-4"}, "actions": ["edit"]}],
        {"doc-4": {"edit": "EFFECT_DENY"}},
    ),
    (
        "role-cannot-grant",
        ["limited"],
        [{"resource": {"kind": "audit_role_claim", "id": "doc-5"}, "actions": ["edit"]}],
        {"doc-5": {"edit": "EFFECT_DENY"}},
    ),
]

records = []
for name, roles, resources, expected in tests:
    body, result = check("audit-" + name, roles, resources)
    actual = {entry["resource"]["id"]: entry["actions"] for entry in result["results"]}
    assert actual == expected, (name, actual, expected)
    assert result.get("cerbosCallId"), name
    records.append({"name": name, "request": body, "response": result, "expected": expected})

extra_tests = [
    (
        "principal-overrides-and-fallback",
        ["employee"],
        [{"resource": {"kind": "audit_principal_resource", "id": "doc-6"}, "actions": ["approve", "view", "edit"]}],
        {"doc-6": {"approve": "EFFECT_ALLOW", "view": "EFFECT_DENY", "edit": "EFFECT_ALLOW"}},
        "audit_person",
    ),
    (
        "scoped-override-and-fallback",
        ["member"],
        [{"resource": {"kind": "audit_scoped", "id": "doc-7", "scope": "team"}, "actions": ["view", "edit", "share"]}],
        {"doc-7": {"view": "EFFECT_ALLOW", "edit": "EFFECT_DENY", "share": "EFFECT_ALLOW"}},
        "local-test",
    ),
]
for name, roles, resources, expected, principal_id in extra_tests:
    body, result = check("audit-" + name, roles, resources, principal_id)
    actual = {entry["resource"]["id"]: entry["actions"] for entry in result["results"]}
    assert actual == expected, (name, actual, expected)
    assert result.get("cerbosCallId"), name
    records.append({"name": name, "request": body, "response": result, "expected": expected})

for _ in range(25):
    audit = [json.loads(line) for line in (HERE / "audit.ndjson").read_text().splitlines() if line]
    if all(
        {row.get("log.kind") for row in audit if row.get("callId") == record["response"]["cerbosCallId"]}
        == {"access", "decision"}
        for record in records
    ):
        break
    time.sleep(0.2)

for record in records:
    call_id = record["response"]["cerbosCallId"]
    matching = [row for row in audit if row.get("callId") == call_id]
    assert {row["log.kind"] for row in matching} == {"access", "decision"}, call_id
    assert all("x-audit-probe" not in json.dumps(row).lower() for row in matching)
    decision_record = next(row for row in matching if row["log.kind"] == "decision")
    logged_effects = {
        item["resourceId"]: {action: detail["effect"] for action, detail in item["actions"].items()}
        for item in decision_record["checkResources"]["outputs"]
    }
    assert logged_effects == record["expected"], (record["name"], logged_effects)
    record["audit_kinds"] = sorted(row["log.kind"] for row in matching)
    record["excluded_header_absent"] = True

try:
    with urlopen(BASE + "/admin/policies", timeout=5) as response:
        admin_disabled_status = response.status
except HTTPError as error:
    admin_disabled_status = error.code
assert admin_disabled_status == 404

output = HERE / "smoke-results.json"
output.write_text(json.dumps({"service": BASE, "tests": records, "admin_disabled_status": admin_disabled_status}, ensure_ascii=False, indent=2) + "\n")
print(f"PASS: {len(records)} live decision checks; access and decision logs matched by call ID")
