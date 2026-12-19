import unittest

from run_default_deny import check_effect, load_cases


class DefaultDenyOracleTests(unittest.TestCase):
    def test_binding_covers_catalog(self):
        self.assertEqual(len(load_cases()), 3)

    def test_denial_and_mismatched_allow(self):
        case = load_cases()[1]
        response = {"results": [{"resource": case["resource"], "actions": {case["action"]: "EFFECT_ALLOW"}}]}
        self.assertNotEqual(check_effect(response, case), case["expected_effect"])

    def test_missing_result_rejected(self):
        with self.assertRaises(ValueError):
            check_effect({"results": []}, load_cases()[0])


if __name__ == "__main__":
    unittest.main()
