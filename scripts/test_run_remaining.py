import json
from pathlib import Path
import tempfile
import unittest

from run_remaining import evaluate_evidence, load_bindings, test_pattern


class RemainingScenarioTests(unittest.TestCase):
    def test_exact_catalog_coverage(self):
        rows = load_bindings()
        self.assertEqual(len(rows), len({row["id"] for row in rows}))

    def test_cel_error_has_its_own_oracle(self):
        rows = {row["id"]: row for row in load_bindings()}
        positive = rows["CER-IAM-CEL-ERROR-01-P1"]["evidence"][0]
        negative = rows["CER-IAM-CEL-ERROR-01-N1"]["evidence"][0]
        self.assertEqual(positive["test"], "TestCheck/case_53")
        self.assertEqual(negative["file"], "cel-error-results.json")

    def test_native_test_pattern_is_exact(self):
        self.assertEqual(test_pattern({"TestCheck/case_01", "TestCheck/case_03"}),
                         "^(TestCheck)$/^(case_01|case_03)$")

    def test_live_oracle_rejects_wrong_effect(self):
        item = {"kind": "live_check", "name": "probe", "expected_actions": [
            {"resource_id": "doc", "action": "view", "effect": "EFFECT_DENY"}]}
        record = {"name": "probe", "expected": {"doc": {"view": "EFFECT_ALLOW"}},
                  "response": {"cerbosCallId": "call-1", "results": [
                      {"resource": {"id": "doc", "kind": "example"}, "actions": {"view": "EFFECT_ALLOW"}}]}}
        with tempfile.TemporaryDirectory() as dirname:
            Path(dirname, "smoke-results.json").write_text(json.dumps({"tests": [record]}))
            passed, _ = evaluate_evidence(item, Path(dirname), {})
        self.assertFalse(passed)

    def test_live_oracle_rejects_repeated_resource(self):
        item = {"kind": "live_check", "name": "probe", "expected_actions": [
            {"resource_id": "doc", "action": "view", "effect": "EFFECT_ALLOW"}]}
        good = {"resource": {"id": "doc", "kind": "example"}, "actions": {"view": "EFFECT_ALLOW"}}
        bad = {"resource": {"id": "doc", "kind": "example"}, "actions": {"view": "EFFECT_DENY"}}
        record = {"name": "probe", "expected": {"doc": {"view": "EFFECT_ALLOW"}},
                  "response": {"cerbosCallId": "call-1", "results": [bad, good]}}
        with tempfile.TemporaryDirectory() as dirname:
            Path(dirname, "smoke-results.json").write_text(json.dumps({"tests": [record]}))
            passed, _ = evaluate_evidence(item, Path(dirname), {})
        self.assertFalse(passed)

    def test_live_oracle_rejects_repeated_check_name(self):
        item = {"kind": "live_check", "name": "probe", "expected_actions": [
            {"resource_id": "doc", "action": "view", "effect": "EFFECT_ALLOW"}]}
        record = {"name": "probe", "expected": {"doc": {"view": "EFFECT_ALLOW"}},
                  "response": {"cerbosCallId": "call-1", "results": [
                      {"resource": {"id": "doc", "kind": "example"}, "actions": {"view": "EFFECT_ALLOW"}}]}}
        with tempfile.TemporaryDirectory() as dirname:
            Path(dirname, "smoke-results.json").write_text(json.dumps({"tests": [record, record]}))
            passed, _ = evaluate_evidence(item, Path(dirname), {})
        self.assertFalse(passed)


if __name__ == "__main__":
    unittest.main()
