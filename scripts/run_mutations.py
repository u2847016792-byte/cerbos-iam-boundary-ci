#!/usr/bin/env python3
"""Check that catalogued evidence mutations are rejected by the IAM oracles.

This mutates copies of fresh CI evidence, not Cerbos source or product policies.
It measures sensitivity of the matrix evidence checks, not vulnerability coverage.
"""

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

from run_default_deny import ROOT, REVISION_FILE, check_effect, load_cases
from run_remaining import evaluate_evidence, load_bindings, passed_native_tests


CATALOG = ROOT / "security/matrices/catalog.json"
MUTATIONS = ROOT / "security/mutations/catalog.json"
OPERATORS = {
    "default": {"flip_effect", "duplicate_result", "wrong_resource"},
    "live_check": {"flip_effect", "drop_action", "drop_call_id", "drop_result",
                   "wrong_resource", "extra_action", "duplicate_result_bad_first",
                   "duplicate_test_bad_second", "wrong_audit_kinds"},
    "native_test": {"drop_pass", "wrong_test", "wrong_package"},
    "observed_values": {"alter_leaf", "drop_leaf", "type_flip"},
}


def scenarios():
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    defaults = {row["scenario_id"]: row for row in load_cases()}
    remaining = {row["id"]: row for row in load_bindings()}
    result = {}
    for matrix in catalog["matrices"]:
        for scenario in matrix["scenarios"]:
            scenario_id = scenario["id"]
            if scenario_id in result:
                raise ValueError(f"duplicate catalog scenario {scenario_id}")
            binding = defaults.get(scenario_id, remaining.get(scenario_id))
            if binding is None:
                raise ValueError(f"missing executable binding for {scenario_id}")
            result[scenario_id] = {"matrix_id": matrix["id"], "matrix": matrix,
                                   "scenario": scenario, "binding": binding,
                                   "default": scenario_id in defaults}
    if set(result) != set(defaults) | set(remaining):
        raise ValueError("executable bindings differ from catalog scenarios")
    return result


def target_sha256(target):
    matrix = target["matrix"]
    value = {
        "boundary_id": matrix["boundary_id"],
        "obligation": matrix["obligation"],
        "applicability": matrix["applicability"],
        "scenario": target["scenario"],
        "binding": target["binding"],
    }
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def first_leaf(value, path=()):
    if isinstance(value, dict):
        for key, child in value.items():
            return first_leaf(child, path + (key,))
        raise ValueError("expected fields contain no leaf")
    return path


def mutation_signature(case, target, item):
    operator = case["operator"]
    if item is None:
        return ("default", case["scenario_id"], operator)
    if item["kind"] == "live_check":
        assertion = item["expected_actions"][case.get("assertion_index", 0)]
        return ("live", item["name"], assertion["resource_id"], assertion["action"], operator)
    if item["kind"] == "native_test":
        return ("native", item["package"], item["test"], operator)
    return ("observed", item["file"], first_leaf(item["expected_fields"]), operator)


def validate_manifest(path=MUTATIONS, targets=None):
    if targets is None:
        targets = scenarios()
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1 or not isinstance(data.get("mutations"), list):
        raise ValueError("unsupported mutation catalog schema")
    cases = data["mutations"]
    if not cases:
        raise ValueError("mutation catalog is empty")
    ids, signatures, primary = set(), set(), Counter()
    for case in cases:
        required = {"id", "matrix_id", "scenario_id", "item_index", "operator",
                    "fault", "target_sha256", "campaign"}
        if not isinstance(case, dict) or not required <= case.keys() or set(case) - required - {"assertion_index"}:
            raise ValueError("mutation entry has missing or unknown fields")
        mutation_id = case["id"]
        if not isinstance(mutation_id, str) or not re.fullmatch(r"M[0-9]{2,}", mutation_id) or mutation_id in ids:
            raise ValueError(f"invalid or repeated mutation ID {mutation_id!r}")
        ids.add(mutation_id)
        scenario_id = case["scenario_id"]
        if scenario_id not in targets:
            raise ValueError(f"mutation {mutation_id} names unknown scenario {scenario_id}")
        target = targets[scenario_id]
        if case["matrix_id"] != target["matrix_id"]:
            raise ValueError(f"mutation {mutation_id} has wrong matrix ID")
        if case["target_sha256"] != target_sha256(target):
            raise ValueError(f"mutation {mutation_id} is stale for {scenario_id}")
        if not isinstance(case["fault"], str) or len(case["fault"].strip()) < 20:
            raise ValueError(f"mutation {mutation_id} needs a concrete fault explanation")
        if case["campaign"] not in ("scenario", "edge"):
            raise ValueError(f"mutation {mutation_id} has invalid campaign")
        if case["campaign"] == "scenario":
            primary[scenario_id] += 1
        index = case["item_index"]
        if target["default"]:
            if index is not None or "assertion_index" in case:
                raise ValueError(f"mutation {mutation_id} has an unexpected evidence index")
            item, kind = None, "default"
        else:
            evidence = target["binding"]["evidence"]
            if type(index) is not int or index < 0 or index >= len(evidence):
                raise ValueError(f"mutation {mutation_id} has invalid evidence index")
            item = evidence[index]
            kind = item["kind"]
            if kind == "live_check":
                assertion_index = case.get("assertion_index", 0)
                if type(assertion_index) is not int or not 0 <= assertion_index < len(item["expected_actions"]):
                    raise ValueError(f"mutation {mutation_id} has invalid assertion index")
            elif "assertion_index" in case:
                raise ValueError(f"mutation {mutation_id} has unexpected assertion index")
        if case["operator"] not in OPERATORS[kind]:
            raise ValueError(f"mutation {mutation_id} has invalid operator for {kind}")
        signature = mutation_signature(case, target, item)
        if signature in signatures:
            raise ValueError(f"mutation {mutation_id} repeats another probe target")
        signatures.add(signature)
    if set(primary) != set(targets) or any(count != 1 for count in primary.values()):
        missing = sorted(set(targets) - set(primary))
        repeated = sorted(s for s, count in primary.items() if count != 1)
        raise ValueError(f"need one primary mutation per scenario; missing={missing}, repeated={repeated}")
    return cases


def flip_effect(value):
    if value == "EFFECT_ALLOW":
        return "EFFECT_DENY"
    if value == "EFFECT_DENY":
        return "EFFECT_ALLOW"
    raise ValueError(f"cannot flip effect {value!r}")


def mutate_default(response, case, operator):
    result = response["results"][0]
    action = case["action"]
    if operator == "flip_effect":
        result["actions"][action] = flip_effect(result["actions"][action])
    elif operator == "duplicate_result":
        response["results"].append(deepcopy(result))
    elif operator == "wrong_resource":
        result["resource"]["id"] += "-mutation"
    else:
        raise ValueError(f"unknown default operator {operator}")


def mutate_live(data, item, case):
    matches = [row for row in data["tests"] if row["name"] == item["name"]]
    if len(matches) != 1:
        raise ValueError("baseline has an ambiguous live check")
    row = matches[0]
    assertion = item["expected_actions"][case.get("assertion_index", 0)]
    resource_id, action = assertion["resource_id"], assertion["action"]
    matches = [result for result in row["response"]["results"]
               if result["resource"]["id"] == resource_id]
    if len(matches) != 1:
        raise ValueError("baseline has an ambiguous resource result")
    result = matches[0]
    operator = case["operator"]
    if operator == "flip_effect":
        result["actions"][action] = flip_effect(result["actions"][action])
    elif operator == "drop_action":
        del result["actions"][action]
    elif operator == "drop_call_id":
        row["response"]["cerbosCallId"] = ""
    elif operator == "drop_result":
        row["response"]["results"].remove(result)
    elif operator == "wrong_resource":
        result["resource"]["id"] += "-mutation"
    elif operator == "extra_action":
        result["actions"]["mutation_unrequested_action"] = "EFFECT_ALLOW"
    elif operator == "duplicate_result_bad_first":
        duplicate = deepcopy(result)
        duplicate["actions"][action] = flip_effect(duplicate["actions"][action])
        row["response"]["results"].insert(0, duplicate)
    elif operator == "duplicate_test_bad_second":
        duplicate = deepcopy(row)
        duplicate_result = next(r for r in duplicate["response"]["results"]
                                if r["resource"]["id"] == resource_id)
        duplicate_result["actions"][action] = flip_effect(duplicate_result["actions"][action])
        data["tests"].append(duplicate)
    elif operator == "wrong_audit_kinds":
        row["audit_kinds"] = ["access"]
    else:
        raise ValueError(f"unknown live operator {operator}")


def mutate_observed(data, item, operator):
    path = first_leaf(item["expected_fields"])
    if not path:
        raise ValueError("observed mutation has no target field")
    parent = data
    for part in path[:-1]:
        parent = parent[part]
    key = path[-1]
    value = parent[key]
    if operator == "drop_leaf":
        del parent[key]
    elif operator == "type_flip":
        parent[key] = [value] if not isinstance(value, list) else "wrong type"
    elif operator == "alter_leaf":
        if isinstance(value, bool):
            parent[key] = not value
        elif isinstance(value, str):
            parent[key] = value + "-mutation"
        elif isinstance(value, (int, float)):
            parent[key] = value + 1
        elif isinstance(value, list):
            parent[key] = value + ["mutation"]
        else:
            raise ValueError(f"unsupported observed leaf type {type(value).__name__}")
    else:
        raise ValueError(f"unknown observed operator {operator}")


def evaluate_scenario(binding, work, native_passes):
    for item in binding["evidence"]:
        try:
            if not evaluate_evidence(item, work, native_passes)[0]:
                return False
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            return False
    return True


def native_passes(rows, report, evidence_dir):
    steps = {step["name"]: step for step in report["steps"]}
    found, logs = {}, {}
    for row in rows:
        for item in row["evidence"]:
            if item["kind"] != "native_test":
                continue
            package, test = item["package"], item["test"]
            name = "native-" + test.split("/")[0].lower().replace("_", "-")
            step = steps.get(name)
            if not step or step["exit_code"] != 0:
                raise ValueError(f"missing successful native step {name}")
            path = evidence_dir.parent / step["log"]
            if not path.resolve().is_relative_to(evidence_dir.parent.resolve()) or not path.is_file():
                raise ValueError(f"missing native evidence for {name}")
            key = (path, package)
            if key not in logs:
                logs[key] = (path.read_text(encoding="utf-8", errors="replace").splitlines(),
                             passed_native_tests(path.read_text(encoding="utf-8", errors="replace").splitlines(), package))
            found[(package, test)] = test in logs[key][1]
    return found, logs


def mutate_native(case, item, passes, logs):
    package, test = item["package"], item["test"]
    matching = [(path, lines) for (path, pkg), (lines, _) in logs.items() if pkg == package
                and any(json.loads(line).get("Test") == test and json.loads(line).get("Action") == "pass"
                        for line in lines if line.startswith("{"))]
    if len(matching) != 1:
        raise ValueError(f"expected one native log for {package}::{test}")
    _, lines = matching[0]
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            events.append(None)
    indexes = [i for i, event in enumerate(events) if isinstance(event, dict)
               and event.get("Action") == "pass" and event.get("Test") == test
               and event.get("Package", "").endswith("/" + package)]
    if len(indexes) != 1:
        raise ValueError(f"expected one pass event for {package}::{test}")
    index = indexes[0]
    operator = case["operator"]
    if operator == "drop_pass":
        del events[index]
    elif operator == "wrong_test":
        events[index]["Test"] += "/mutation_missing"
    elif operator == "wrong_package":
        events[index]["Package"] += "/mutation_missing"
    else:
        raise ValueError(f"unknown native operator {operator}")
    mutated_lines = [json.dumps(event) for event in events if event is not None]
    result = passes.copy()
    result[(package, test)] = test in passed_native_tests(mutated_lines, package)
    return result


def baseline(first, full, targets):
    pin = REVISION_FILE.read_text(encoding="ascii").strip()
    expected = set(targets)
    default_ids = {scenario_id for scenario_id, target in targets.items() if target["default"]}
    first_ids = [row["scenario_id"] for row in first.get("results", [])]
    full_ids = [row["scenario_id"] for row in full.get("results", [])]
    if (first.get("cerbos_revision") != pin or full.get("cerbos_revision") != pin
            or not first.get("cerbos_binary_sha256")
            or first["cerbos_binary_sha256"] != full.get("cerbos_binary_sha256")):
        raise ValueError("evidence revision or binary digest differs from the current pin")
    if (not first.get("complete") or set(first_ids) != default_ids or len(first_ids) != len(default_ids)
            or not full.get("complete") or set(full_ids) != expected or len(full_ids) != len(expected)
            or any(row["status"] != "PASS" for row in full["results"])
            or full.get("passed_count") != len(expected) or full.get("failed_count") != 0
            or full.get("errors") or any(step["exit_code"] != 0 for step in full["steps"])):
        raise ValueError("mutation replay requires a complete all-PASS run for this catalog")


def run_case(case, target, first_by_id, evidence_dir, passes, logs, temporary_root):
    scenario_id = case["scenario_id"]
    operator = case["operator"]
    if target["default"]:
        record = first_by_id[scenario_id]
        response = deepcopy(record["response"])
        case_binding = target["binding"]
        if check_effect(response, case_binding) != case_binding["expected_effect"]:
            raise ValueError("baseline default-deny response does not pass its oracle")
        mutate_default(response, case_binding, operator)
        try:
            still_passes = check_effect(response, case_binding) == case_binding["expected_effect"]
        except (ValueError, KeyError, TypeError, IndexError):
            still_passes = False
        return still_passes
    binding = target["binding"]
    if not evaluate_scenario(binding, evidence_dir, passes):
        raise ValueError("baseline scenario evidence does not pass its oracle")
    item = binding["evidence"][case["item_index"]]
    if item["kind"] == "native_test":
        changed_passes = mutate_native(case, item, passes, logs)
        if changed_passes == passes:
            raise ValueError("native mutation did not change parsed evidence")
        return evaluate_scenario(binding, evidence_dir, changed_passes)
    with tempfile.TemporaryDirectory(prefix="matrix-mutation-", dir=temporary_root) as name:
        work = Path(name)
        for path in evidence_dir.glob("*.json"):
            shutil.copyfile(path, work / path.name)
        filename = "smoke-results.json" if item["kind"] == "live_check" else item["file"]
        path = work / filename
        before = path.read_bytes()
        data = json.loads(before)
        if item["kind"] == "live_check":
            mutate_live(data, item, case)
        else:
            mutate_observed(data, item, operator)
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        if path.read_bytes() == before:
            raise ValueError("mutation did not change evidence")
        return evaluate_scenario(binding, work, passes)


def run(args):
    targets = scenarios()
    cases = validate_manifest(args.catalog, targets)
    if args.matrix and args.matrix not in {target["matrix_id"] for target in targets.values()}:
        raise ValueError(f"unknown matrix {args.matrix}")
    selected = [case for case in cases if not args.matrix or case["matrix_id"] == args.matrix]
    first = json.loads(args.first_report.read_text(encoding="utf-8"))
    full = json.loads(args.full_report.read_text(encoding="utf-8"))
    baseline(first, full, targets)
    evidence_dir = args.evidence_dir.resolve()
    if not evidence_dir.is_dir():
        raise ValueError(f"missing evidence directory {evidence_dir}")
    rows = load_bindings()
    passes, logs = native_passes(rows, full, evidence_dir)
    first_by_id = {row["scenario_id"]: row for row in first["results"]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    results = []
    for case in selected:
        result = {key: case[key] for key in ("id", "matrix_id", "scenario_id", "operator", "campaign")}
        try:
            still_passes = run_case(case, targets[case["scenario_id"]], first_by_id,
                                    evidence_dir, passes, logs, args.output.parent)
            result["status"] = "SURVIVED" if still_passes else "KILLED"
        except Exception as exc:
            result["status"] = "INVALID"
            result["error"] = f"{type(exc).__name__}: {exc}"
        results.append(result)
    counts = dict(Counter(row["status"] for row in results))
    report = {
        "schema_version": 1,
        "scope": "Fresh evidence replay of matrix oracles; no Cerbos source mutation",
        "cerbos_revision": full["cerbos_revision"],
        "cerbos_binary_sha256": full["cerbos_binary_sha256"],
        "matrix_filter": args.matrix,
        "expected_count": len(selected),
        "counts": counts,
        "complete": len(results) == len(selected) and counts.get("KILLED", 0) == len(selected),
        "results": results,
    }
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    command = parser.add_subparsers(dest="command", required=True)
    validation = command.add_parser("validate", help="validate mutation coverage and fingerprints")
    validation.add_argument("--catalog", type=Path, default=MUTATIONS)
    execution = command.add_parser("run", help="replay mutations against a complete fresh CI run")
    execution.add_argument("--catalog", type=Path, default=MUTATIONS)
    execution.add_argument("--first-report", type=Path, required=True)
    execution.add_argument("--full-report", type=Path, required=True)
    execution.add_argument("--evidence-dir", type=Path, required=True)
    execution.add_argument("--output", type=Path, required=True)
    execution.add_argument("--matrix", help="replay one matrix; omit to run the full catalog")
    args = parser.parse_args()
    try:
        if args.command == "validate":
            cases = validate_manifest(args.catalog)
            print(f"mutation catalog valid: {len(cases)} probes across {len(scenarios())} scenarios")
            return 0
        report = run(args)
        print(f"matrix mutations: {report['counts']}; complete={report['complete']}")
        return 0 if report["complete"] else 1
    except Exception as exc:
        if args.command == "run":
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps({"complete": False, "error": f"{type(exc).__name__}: {exc}"}) + "\n")
        print(f"mutation check failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
