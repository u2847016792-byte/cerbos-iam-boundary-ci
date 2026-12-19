"""Check signed and altered public test JWTs against the local PDP."""

import json
import os
import re
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

HERE = Path(os.environ["CERBOS_TEST_WORK"])
fixture_text = (Path(os.environ["CERBOS_TEST_SOURCE"]) / "internal/test/testdata/server/checks/check_resources/cr_case_01.yaml").read_text()
match = re.search(r"checkResources:\s*\n\s*input:\s*(\{)", fixture_text)
assert match is not None, "no JSON CheckResources input in Cerbos fixture"
fixture, _ = json.JSONDecoder().raw_decode(fixture_text[match.start(1):])
token = fixture["auxData"]["jwt"]["token"]


def call(jwt):
    body = {
        "principal": {"id": "local-test", "roles": ["reader"]},
        "resources": [
            {"resource": {"kind": "audit_jwt", "id": "doc-jwt"}, "actions": ["view"]}
        ],
        "auxData": {"jwt": {"token": jwt}},
    }
    req = Request(
        os.environ["CERBOS_TEST_BASE"] + "/api/check/resources",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        error.read()
        return error.code, {}


valid_status, valid_result = call(token)
assert valid_status == 200
valid_effect = valid_result["results"][0]["actions"]["view"]
assert valid_effect == "EFFECT_ALLOW", valid_result

parts = token.split(".")
assert len(parts) == 3
first = "A" if parts[2][0] != "A" else "B"
altered = ".".join([parts[0], parts[1], first + parts[2][1:]])
altered_status, altered_result = call(altered)
assert altered_status >= 400, (altered_status, altered_result)

result = {"valid_token_status": valid_status, "valid_effect": valid_effect, "altered_token_status": altered_status}
(HERE / "jwt-smoke-results.json").write_text(json.dumps(result, indent=2) + "\n")
print("PASS: signed test JWT allowed; altered signature rejected")
