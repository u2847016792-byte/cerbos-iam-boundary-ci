"""Check a local, disposable Cerbos Admin API backed by SQLite."""

import base64
import json
import os
import ssl
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


HERE = Path(os.environ["CERBOS_TEST_WORK"])
BASE = os.environ["CERBOS_ADMIN_BASE"]
TLS_CERT = str(Path(os.environ["CERBOS_TEST_SOURCE"]) / "internal/test/testdata/server/tls.crt")
TLS = ssl.create_default_context(cafile=TLS_CERT)
TLS.check_hostname = False  # The repository test cert is for cerbos.local; listener is loopback.
PASSWORD = (HERE / "admin-test-password").read_text()


def request(method, path, body=None, user=None, password=None):
    headers = {"Content-Type": "application/json"}
    if user is not None:
        value = base64.b64encode(f"{user}:{password}".encode()).decode()
        headers["Authorization"] = "Basic " + value
    payload = None if body is None else json.dumps(body).encode()
    req = Request(BASE + path, data=payload, headers=headers, method=method)
    try:
        with urlopen(req, context=TLS, timeout=5) as response:
            data = response.read()
            return response.status, json.loads(data) if data else {}
    except HTTPError as error:
        data = error.read()
        try:
            payload = json.loads(data) if data else {}
        except json.JSONDecodeError:
            payload = data.decode("utf-8", errors="replace")
        return error.code, payload


def decision():
    status, result = request(
        "POST",
        "/api/check/resources",
        {
            "principal": {"id": "local-test", "roles": ["tester"]},
            "resources": [
                {"resource": {"kind": "audit_dynamic", "id": "doc-1"}, "actions": ["view"]}
            ],
        },
    )
    assert status == 200
    return result["results"][0]["actions"]["view"]


results = {}
results["without_credentials"], _ = request("GET", "/admin/policies")
results["wrong_credentials"], _ = request("GET", "/admin/policies", user="local-audit", password="wrong")
results["valid_credentials"], _ = request("GET", "/admin/policies", user="local-audit", password=PASSWORD)
assert results["without_credentials"] == 401, results
assert results["wrong_credentials"] == 401, results
assert results["valid_credentials"] == 200, results

results["before_update"] = decision()
assert results["before_update"] == "EFFECT_DENY"

policy = {
    "policies": [
        {
            "apiVersion": "api.cerbos.dev/v1",
            "resourcePolicy": {
                "version": "default",
                "resource": "audit_dynamic",
                "rules": [
                    {"actions": ["view"], "effect": "EFFECT_ALLOW", "roles": ["tester"]}
                ],
            },
        }
    ]
}
results["update_status"], _ = request("POST", "/admin/policy", policy, "local-audit", PASSWORD)
assert results["update_status"] == 200, results

for _ in range(25):
    results["after_update"] = decision()
    if results["after_update"] == "EFFECT_ALLOW":
        break
    time.sleep(0.2)
assert results["after_update"] == "EFFECT_ALLOW", results

for label, user, password in [
    ("without_credentials_after_update", None, None),
    ("wrong_credentials_after_update", "local-audit", "wrong"),
]:
    status, payload = request("GET", "/admin/policies", user=user, password=password)
    results[label] = status
    body = json.dumps(payload, ensure_ascii=False)
    results[label + "_leaked_policy"] = any(marker in body for marker in ("audit_dynamic", "resourcePolicy", "apiVersion"))
    assert status == 401 and not results[label + "_leaked_policy"], results

results["invalid_update_status"], _ = request(
    "POST", "/admin/policy", {"policies": [{"apiVersion": "api.cerbos.dev/v1"}]}, "local-audit", PASSWORD
)
assert results["invalid_update_status"] == 400, results
results["after_invalid_update"] = decision()
assert results["after_invalid_update"] == "EFFECT_ALLOW", results

output = HERE / "admin-smoke-results.json"
output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n")
print("PASS: Admin auth, valid policy update, invalid update rejection")
