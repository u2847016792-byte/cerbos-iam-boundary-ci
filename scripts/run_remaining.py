#!/usr/bin/env python3
"""Run the remaining Cerbos IAM catalog scenarios with fresh local evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from run_default_deny import ROOT, binary_build_revision, load_cases, request_case, unused_local_port, wait_ready


CATALOG = ROOT / "security/matrices/catalog.json"
BINDINGS = ROOT / "security/scenarios/evidence-map.json"
PIN = ROOT / "security/cerbos-revision.txt"
FIXTURES = ROOT / "security/fixtures/live/policies"
FIRST_MATRIX = "CER-IAM-DEFAULT-DENY-01"


def load_bindings():
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    expected = {s["id"] for m in catalog["matrices"] if m["id"] != FIRST_MATRIX for s in m["scenarios"]}
    data = json.loads(BINDINGS.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("unsupported evidence binding schema")
    rows = data.get("scenarios", [])
    actual = [r["id"] for r in rows]
    if len(actual) != len(expected) or set(actual) != expected:
        raise ValueError("evidence bindings must cover every remaining scenario exactly once")
    valid_kinds = {"live_check", "native_test", "observed_values"}
    for row in rows:
        if not row.get("evidence"):
            raise ValueError(f"scenario {row['id']} has no evidence binding")
        for item in row["evidence"]:
            if item.get("kind") not in valid_kinds:
                raise ValueError(f"unsupported evidence kind for {row['id']}")
            if item["kind"] == "live_check" and not item.get("expected_actions"):
                raise ValueError(f"live check for {row['id']} has no action oracle")
    return rows


def native_groups(rows):
    groups = {}
    for row in rows:
        for evidence in row["evidence"]:
            if evidence["kind"] != "native_test":
                continue
            test = evidence["test"]
            key = (evidence["package"], test.split("/")[0])
            groups.setdefault(key, set()).add(test)
    return groups


def test_pattern(test_names):
    parts = [name.split("/") for name in test_names]
    if len({len(p) for p in parts}) != 1:
        raise ValueError("native test group has inconsistent path depth")
    return "/".join("^(" + "|".join(re.escape(v) for v in sorted({p[i] for p in parts})) + ")$" for i in range(len(parts[0])))


def run_command(name, argv, cwd, environment, work, timeout=900):
    path = work / (name + ".log")
    try:
        with path.open("w", encoding="utf-8") as log:
            result = subprocess.run(argv, cwd=cwd, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=timeout, check=False)
        return {"name": name, "exit_code": result.returncode, "log": str(path.relative_to(work.parent))}
    except Exception as exc:
        path.write_text(str(exc) + "\n", encoding="utf-8")
        return {"name": name, "exit_code": -1, "log": str(path.relative_to(work.parent)), "error": str(exc)}


def base_config(work, source, http_port, grpc_port):
    path = work / "base-config.yaml"
    path.write_text(
        "server:\n"
        f"  httpListenAddr: \"127.0.0.1:{http_port}\"\n"
        f"  grpcListenAddr: \"127.0.0.1:{grpc_port}\"\n"
        "storage:\n"
        "  driver: disk\n"
        "  disk:\n"
        f"    directory: {json.dumps(str(work / 'policies'))}\n"
        "auxData:\n"
        "  jwt:\n"
        "    keySets:\n"
        "      - id: local-test-keyset\n"
        "        local:\n"
        f"          file: {json.dumps(str(source / 'internal/test/testdata/auxdata/keys/verify_key.jwk'))}\n"
        "audit:\n"
        "  enabled: true\n"
        "  accessLogsEnabled: true\n"
        "  decisionLogsEnabled: true\n"
        "  backend: file\n"
        "  includeMetadataKeys: [x-audit-probe]\n"
        "  excludeMetadataKeys: [x-audit-probe, authorization]\n"
        "  file:\n"
        f"    path: {json.dumps(str(work / 'audit.ndjson'))}\n",
        encoding="utf-8",
    )
    return path


def run_live(binary, source, go_tool, work, environment):
    steps = []
    policies = work / "policies"
    shutil.copytree(FIXTURES, policies)
    http_port, grpc_port = unused_local_port(), unused_local_port()
    while http_port == grpc_port:
        grpc_port = unused_local_port()
    config = base_config(work, source, http_port, grpc_port)
    env = dict(environment, CERBOS_TEST_WORK=str(work), CERBOS_TEST_SOURCE=str(source),
               CERBOS_TEST_BASE=f"http://127.0.0.1:{http_port}", CERBOS_TEST_GRPC=f"127.0.0.1:{grpc_port}", CERBOS_NO_TELEMETRY="1")
    with (work / "base-server.log").open("w", encoding="utf-8") as log:
        process = subprocess.Popen([str(binary), "server", "--config", str(config)], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            wait_ready(process, env["CERBOS_TEST_BASE"], load_cases()[0])
            for name, argv, cwd in [
                ("live-smoke", [sys.executable, str(ROOT / "scripts/live_smoke.py")], ROOT),
                ("live-jwt", [sys.executable, str(ROOT / "scripts/live_jwt.py")], ROOT),
                ("live-cel-error", [sys.executable, str(ROOT / "scripts/live_cel_error.py")], ROOT),
                ("live-api-parity", [str(go_tool), "run", str(ROOT / "scripts/_go/live_api_parity.go")], source),
            ]:
                steps.append(run_command(name, argv, cwd, env, work))
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    admin_http, admin_grpc = unused_local_port(), unused_local_port()
    while admin_http == admin_grpc:
        admin_grpc = unused_local_port()
    admin_env = dict(env, CERBOS_ADMIN_HTTP_PORT=str(admin_http), CERBOS_ADMIN_GRPC_PORT=str(admin_grpc),
                     CERBOS_ADMIN_BASE=f"https://127.0.0.1:{admin_http}")
    generated = run_command("make-admin-config", [str(go_tool), "run", str(ROOT / "scripts/_go/make_admin_config.go")], source, admin_env, work)
    steps.append(generated)
    if generated["exit_code"] == 0:
        with (work / "admin-server.log").open("w", encoding="utf-8") as log:
            process = subprocess.Popen([str(binary), "server", "--config", str(work / "admin-config.yaml")], cwd=work, env=admin_env, stdout=log, stderr=subprocess.STDOUT)
            try:
                # The Admin API uses HTTPS. Its smoke script retries nothing, so wait for the TCP listener.
                import socket
                import time
                deadline = time.monotonic() + 30
                while True:
                    if process.poll() is not None:
                        raise RuntimeError(f"Admin Cerbos exited during startup: {process.returncode}")
                    try:
                        with socket.create_connection(("127.0.0.1", admin_http), timeout=0.5):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("Admin Cerbos did not become ready")
                        time.sleep(0.2)
                steps.append(run_command("live-admin", [sys.executable, str(ROOT / "scripts/live_admin.py")], ROOT, admin_env, work))
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
    return steps


def run_native(rows, source, go_tool, work, environment):
    steps, passes = [], {}
    for (package, parent), tests in sorted(native_groups(rows).items()):
        name = "native-" + parent.lower().replace("_", "-")
        path = work / (name + ".jsonl")
        argv = [str(go_tool), "test", "-tags=tests", "-json", "-count=1", "-run", test_pattern(tests), "./" + package]
        step = run_command(name, argv, source, environment, work, timeout=1200)
        # Keep the exact Go test stream for review, including failures and skips.
        log_path = work / (name + ".log")
        log_path.rename(path)
        step["log"] = str(path.relative_to(work.parent))
        steps.append(step)
        seen = passed_native_tests(path.read_text(encoding="utf-8", errors="replace").splitlines(), package)
        for test in tests:
            passes[(package, test)] = step["exit_code"] == 0 and test in seen
    return steps, passes


def passed_native_tests(lines, package):
    """Return exact passed Go test names from a native JSONL stream."""
    seen = set()
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("Action") == "pass" and event.get("Package", "").endswith("/" + package):
            seen.add(event.get("Test"))
    return seen


def compare_fields(actual, expected):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(key in actual and compare_fields(actual[key], value) for key, value in expected.items())
    return actual == expected


def evaluate_evidence(item, work, native_passes):
    kind = item["kind"]
    if kind == "native_test":
        key = (item["package"], item["test"])
        return bool(native_passes.get(key)), f"Go test {item['package']}::{item['test']}"
    if kind == "observed_values":
        path = work / item["file"]
        if not path.is_file():
            return False, f"missing {path.name}"
        actual = json.loads(path.read_text(encoding="utf-8"))
        return compare_fields(actual, item["expected_fields"]), f"{path.name} expected fields"
    if kind == "live_check":
        path = work / "smoke-results.json"
        if not path.is_file():
            return False, "missing smoke-results.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        tests = data.get("tests")
        if not isinstance(tests, list):
            return False, "invalid live check list"
        matching = [r for r in tests if isinstance(r, dict) and r.get("name") == item["name"]]
        if len(matching) != 1:
            return False, f"expected one live check {item['name']}, found {len(matching)}"
        row = matching[0]
        response = row.get("response")
        if not isinstance(response, dict) or not isinstance(response.get("results"), list):
            return False, f"invalid live response {item['name']}"
        actual = {}
        for result in response["results"]:
            if not isinstance(result, dict) or not isinstance(result.get("resource"), dict) or not isinstance(result.get("actions"), dict):
                return False, f"invalid result in live check {item['name']}"
            resource_id = result["resource"].get("id")
            if not isinstance(resource_id, str) or resource_id in actual:
                return False, f"invalid or repeated resource ID in live check {item['name']}"
            actual[resource_id] = result["actions"]
        okay = bool(row["response"].get("cerbosCallId")) and actual == row["expected"]
        for assertion in item["expected_actions"]:
            okay = okay and actual.get(assertion["resource_id"], {}).get(assertion["action"]) == assertion["effect"]
        if "audit_kinds" in item:
            okay = okay and row.get("audit_kinds") == item["audit_kinds"]
        if item.get("excluded_header_absent"):
            okay = okay and row.get("excluded_header_absent") is True
        return okay, f"live check {item['name']}"
    raise ValueError(f"unknown evidence kind {kind}")


def run(binary, source, output, first_report, go_tool):
    rows = load_bindings()
    pin = PIN.read_text(encoding="ascii").strip()
    head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if head != pin or binary_build_revision(go_tool, binary) != pin:
        raise ValueError("source or binary does not match pinned Cerbos revision")
    first = json.loads(first_report.read_text(encoding="utf-8"))
    first_ids = {case["scenario_id"] for case in load_cases()}
    if not first.get("complete") or {r["scenario_id"] for r in first["results"]} != first_ids or first["cerbos_revision"] != pin:
        raise ValueError("first matrix report is not complete at the pinned revision")
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    if first["cerbos_binary_sha256"] != digest.hexdigest():
        raise ValueError("first matrix used a different Cerbos binary")
    output.parent.mkdir(parents=True, exist_ok=True)
    work = output.parent / "remaining-evidence"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    environment = dict(os.environ, CERBOS_NO_TELEMETRY="1")
    steps, errors = [], []
    try:
        steps.extend(run_live(binary, source, go_tool, work, environment))
    except Exception as exc:
        errors.append(f"live setup: {exc}")
    try:
        native_steps, native_passes = run_native(rows, source, go_tool, work, environment)
        steps.extend(native_steps)
    except Exception as exc:
        errors.append(f"native setup: {exc}")
        native_passes = {}
    results = []
    for row in rows:
        checks = []
        for item in row["evidence"]:
            try:
                passed, description = evaluate_evidence(item, work, native_passes)
            except Exception as exc:
                passed, description = False, f"evidence error: {exc}"
            checks.append({"kind": item["kind"], "passed": passed, "description": description})
        results.append({"scenario_id": row["id"], "status": "PASS" if all(c["passed"] for c in checks) else "FAIL", "evidence": checks})
    all_results = [*first["results"], *results]
    expected_ids = first_ids | {row["id"] for row in rows}
    actual_ids = [result["scenario_id"] for result in all_results]
    report = {
        "cerbos_revision": pin,
        "cerbos_binary_sha256": digest.hexdigest(),
        "expected_count": len(expected_ids),
        "passed_count": sum(r["status"] == "PASS" for r in all_results),
        "failed_count": sum(r["status"] == "FAIL" for r in all_results),
        "steps": steps,
        "errors": errors,
        "results": all_results,
    }
    report["complete"] = (len(actual_ids) == len(expected_ids)
                          and set(actual_ids) == expected_ids
                          and report["passed_count"] == len(expected_ids)
                          and not errors and all(s["exit_code"] == 0 for s in steps))
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--first-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--go-tool", default="go")
    args = parser.parse_args()
    report = run(args.binary.resolve(), args.source_dir.resolve(), args.output.resolve(), args.first_report.resolve(), args.go_tool)
    for result in report["results"]:
        print(f"{result['scenario_id']}: {result['status']}")
    for error in report["errors"]:
        print(error, file=sys.stderr)
    print(f"IAM matrix CI: {report['passed_count']}/{report['expected_count']} PASS; complete={report['complete']}")
    return 0 if report["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
