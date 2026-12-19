"""Check that an invalid ALLOW condition denies access and records the error."""

import json
import os
from pathlib import Path
import time
from urllib.request import Request, urlopen


work = Path(os.environ["CERBOS_TEST_WORK"])
body = {
    "requestId": "CER-IAM-CEL-ERROR-01-N1",
    "principal": {"id": "reader-1", "roles": ["reader"]},
    "resources": [{"resource": {"kind": "audit_cel_error", "id": "missing-amount"}, "actions": ["view"]}],
}
request = Request(
    os.environ["CERBOS_TEST_BASE"] + "/api/check/resources",
    data=json.dumps(body).encode(),
    headers={"Content-Type": "application/json"},
)
with urlopen(request, timeout=5) as response:
    assert response.status == 200
    result = json.load(response)
assert len(result["results"]) == 1
assert result["results"][0]["resource"]["id"] == "missing-amount"
effect = result["results"][0]["actions"]["view"]
assert effect == "EFFECT_DENY", result
call_id = result["cerbosCallId"]


def has_evaluation_error(value):
    if isinstance(value, dict):
        if value.get("evaluationErrors"):
            return True
        return any(has_evaluation_error(item) for item in value.values())
    if isinstance(value, list):
        return any(has_evaluation_error(item) for item in value)
    return False


decision = None
for _ in range(25):
    rows = [json.loads(line) for line in (work / "audit.ndjson").read_text().splitlines() if line]
    decision = next((row for row in rows if row.get("callId") == call_id and row.get("log.kind") == "decision"), None)
    if decision is not None:
        break
    time.sleep(0.2)
assert decision is not None, call_id
evaluation_error = has_evaluation_error(decision)
assert evaluation_error, decision
data = {"effect": effect, "evaluation_error": evaluation_error, "call_id": call_id, "request": body, "response": result, "decision_log": decision}
(work / "cel-error-results.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
print("PASS: invalid ALLOW condition denied and evaluation error logged")
