#!/usr/bin/env python3
"""Run the three DEFAULT-DENY catalog scenarios against a fresh Cerbos PDP."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
MATRIX_ID = "CER-IAM-DEFAULT-DENY-01"
CASE_FILE = ROOT / "security/scenarios/default-deny.json"
POLICY_FILE = ROOT / "security/fixtures/default-deny/resource.yaml"
CATALOG_FILE = ROOT / "security/matrices/catalog.json"
REVISION_FILE = ROOT / "security/cerbos-revision.txt"


def load_cases():
    catalog = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
    matrix = next((m for m in catalog["matrices"] if m["id"] == MATRIX_ID), None)
    if matrix is None:
        raise ValueError(f"catalog has no {MATRIX_ID} matrix")
    binding = json.loads(CASE_FILE.read_text(encoding="utf-8"))
    if binding.get("matrix_id") != MATRIX_ID:
        raise ValueError("scenario binding has wrong matrix ID")
    cases = binding.get("cases", [])
    expected_ids = {s["id"] for s in matrix["scenarios"]}
    case_ids = [case["scenario_id"] for case in cases]
    if len(case_ids) != len(expected_ids) or set(case_ids) != expected_ids:
        raise ValueError("scenario binding must cover every catalog ID exactly once")
    kinds = {s["id"]: s["kind"] for s in matrix["scenarios"]}
    for case in cases:
        if case["expected_effect"] not in ("EFFECT_ALLOW", "EFFECT_DENY"):
            raise ValueError(f"invalid expected effect for {case['scenario_id']}")
        if (case["expected_effect"] == "EFFECT_ALLOW") != (kinds[case["scenario_id"]] == "positive"):
            raise ValueError(f"effect conflicts with catalog kind for {case['scenario_id']}")
        if not case.get("principal") or not case.get("resource") or not case.get("action"):
            raise ValueError(f"incomplete scenario {case['scenario_id']}")
    return cases


def check_effect(response, case):
    """Reject missing, duplicate, or unexpected results before comparing effect."""
    results = response.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise ValueError("expected exactly one resource result")
    result = results[0]
    if result.get("resource") != case["resource"]:
        raise ValueError("response resource does not match the request")
    actions = result.get("actions")
    if not isinstance(actions, dict) or set(actions) != {case["action"]}:
        raise ValueError("response actions do not match the request")
    actual = actions[case["action"]]
    if actual not in ("EFFECT_ALLOW", "EFFECT_DENY"):
        raise ValueError(f"invalid effect {actual!r}")
    return actual


def unused_local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def binary_build_revision(go_tool, binary):
    info = subprocess.check_output([str(go_tool), "version", "-m", str(binary)], text=True)
    if "\tpath\tgithub.com/cerbos/cerbos/cmd/cerbos\n" not in info:
        raise ValueError("binary is not the Cerbos server")
    values = {}
    for line in info.splitlines():
        if line.startswith("\tbuild\t") and "=" in line:
            key, value = line.removeprefix("\tbuild\t").split("=", 1)
            values[key] = value
    if values.get("vcs.modified") != "false" or not values.get("vcs.revision"):
        raise ValueError("binary lacks clean Git revision build metadata")
    return values["vcs.revision"]


def request_case(base_url, case):
    body = {
        "requestId": case["scenario_id"],
        "principal": case["principal"],
        "resources": [{"resource": case["resource"], "actions": [case["action"]]}],
    }
    request = Request(
        base_url + "/api/check/resources",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(request, timeout=5) as response:
        if response.status != 200:
            raise ValueError(f"unexpected HTTP status {response.status}")
        result = json.load(response)
    return body, result


def wait_ready(process, base_url, case):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Cerbos exited during startup with code {process.returncode}")
        try:
            request_case(base_url, case)
            return
        except (URLError, TimeoutError):
            time.sleep(0.2)
    raise TimeoutError("Cerbos did not become ready within 30 seconds")


def run(binary, source_dir, output, go_tool):
    cases = load_cases()
    pin = REVISION_FILE.read_text(encoding="ascii").strip()
    head = subprocess.check_output(["git", "-C", str(source_dir), "rev-parse", "HEAD"], text=True).strip()
    if head != pin:
        raise ValueError(f"Cerbos HEAD {head} differs from pinned revision {pin}")
    build_revision = binary_build_revision(go_tool, binary)
    if build_revision != pin:
        raise ValueError(f"Cerbos binary revision {build_revision} differs from pinned revision {pin}")
    output.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    report = {
        "matrix_id": MATRIX_ID,
        "cerbos_revision": pin,
        "cerbos_binary_sha256": digest.hexdigest(),
        "started_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "expected_count": len(cases),
        "results": [],
    }
    log_path = output.with_name("default-deny-server.log")
    try:
        with tempfile.TemporaryDirectory(prefix="cerbos-ci-", dir=output.parent) as temp:
            work = Path(temp)
            policies = work / "policies"
            policies.mkdir()
            shutil.copyfile(POLICY_FILE, policies / "resource.yaml")
            http_port = unused_local_port()
            grpc_port = unused_local_port()
            while grpc_port == http_port:
                grpc_port = unused_local_port()
            config = work / "config.yaml"
            config.write_text(
                "server:\n"
                f"  httpListenAddr: \"127.0.0.1:{http_port}\"\n"
                f"  grpcListenAddr: \"127.0.0.1:{grpc_port}\"\n"
                "storage:\n"
                "  driver: disk\n"
                "  disk:\n"
                f"    directory: {json.dumps(str(policies))}\n",
                encoding="utf-8",
            )
            environment = dict(os.environ, CERBOS_NO_TELEMETRY="1")
            with log_path.open("w", encoding="utf-8") as log:
                process = subprocess.Popen(
                    [str(binary), "server", "--config", str(config)],
                    cwd=work, env=environment, stdout=log, stderr=subprocess.STDOUT,
                )
                try:
                    base_url = f"http://127.0.0.1:{http_port}"
                    wait_ready(process, base_url, cases[0])
                    for case in cases:
                        record = {"scenario_id": case["scenario_id"], "expected_effect": case["expected_effect"]}
                        try:
                            request, response = request_case(base_url, case)
                            record["request"] = request
                            record["response"] = response
                            actual = check_effect(response, case)
                            record["actual_effect"] = actual
                            record["status"] = "PASS" if actual == case["expected_effect"] else "FAIL"
                        except (HTTPError, URLError, TimeoutError, ValueError, KeyError) as exc:
                            record["status"] = "FAIL"
                            record["error"] = str(exc)
                        report["results"].append(record)
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
    except Exception as exc:
        report["execution_error"] = str(exc)
    report["completed_count"] = len(report["results"])
    report["passed_count"] = sum(r["status"] == "PASS" for r in report["results"])
    report["failed_count"] = sum(r["status"] == "FAIL" for r in report["results"])
    report["complete"] = report["completed_count"] == report["expected_count"] and report["failed_count"] == 0 and "execution_error" not in report
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--go-tool", default="go", help="Go executable used to verify binary build metadata")
    args = parser.parse_args()
    report = run(args.binary.resolve(), args.source_dir.resolve(), args.output.resolve(), args.go_tool)
    for result in report["results"]:
        print(f"{result['scenario_id']}: {result['status']} ({result.get('actual_effect', result.get('error', '?'))})")
    if "execution_error" in report:
        print(f"execution error: {report['execution_error']}", file=sys.stderr)
    print(f"DEFAULT-DENY: {report['passed_count']}/{report['expected_count']} PASS; complete={report['complete']}")
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
