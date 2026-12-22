import json
from pathlib import Path
import tempfile
import unittest

from run_mutations import (MUTATIONS, run_case, scenarios, target_sha256,
                           validate_manifest)


class MatrixMutationTests(unittest.TestCase):
    def test_every_current_scenario_has_a_probe(self):
        targets = scenarios()
        cases = validate_manifest()
        self.assertGreaterEqual(len(cases), len(targets))
        self.assertEqual(sum(case["campaign"] == "scenario" for case in cases), len(targets))
        self.assertEqual({case["scenario_id"] for case in cases}, set(targets))

    def test_new_scenario_requires_a_probe(self):
        targets = scenarios()
        old = targets["CER-IAM-DEFAULT-DENY-01-P1"]
        new = {**old, "scenario": {**old["scenario"], "id": "CER-IAM-DEFAULT-DENY-01-P99"}}
        targets[new["scenario"]["id"]] = new
        with self.assertRaisesRegex(ValueError, "need one primary mutation per scenario"):
            validate_manifest(MUTATIONS, targets)

    def test_changed_obligation_stales_probe(self):
        targets = scenarios()
        current = targets["CER-IAM-DEFAULT-DENY-01-P1"]
        changed = {**current, "matrix": {**current["matrix"], "obligation": "changed rule"}}
        self.assertNotEqual(target_sha256(current), target_sha256(changed))
        targets["CER-IAM-DEFAULT-DENY-01-P1"] = changed
        with self.assertRaisesRegex(ValueError, "is stale"):
            validate_manifest(MUTATIONS, targets)

    def test_duplicate_live_resource_is_killed(self):
        binding = {"evidence": [{"kind": "live_check", "name": "probe", "expected_actions": [
            {"resource_id": "doc", "action": "view", "effect": "EFFECT_ALLOW"}]}]}
        target = {"default": False, "binding": binding}
        response = {"tests": [{"name": "probe", "expected": {"doc": {"view": "EFFECT_ALLOW"}},
                               "response": {"cerbosCallId": "call-1", "results": [
                                   {"resource": {"id": "doc"}, "actions": {"view": "EFFECT_ALLOW"}}]}}]}
        case = {"scenario_id": "probe-P1", "item_index": 0,
                "operator": "duplicate_result_bad_first"}
        with tempfile.TemporaryDirectory() as dirname:
            work = Path(dirname)
            (work / "smoke-results.json").write_text(json.dumps(response))
            survived = run_case(case, target, {}, work, {}, {}, work)
        self.assertFalse(survived)


if __name__ == "__main__":
    unittest.main()
