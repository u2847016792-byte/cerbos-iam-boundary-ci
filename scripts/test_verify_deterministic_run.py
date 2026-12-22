import unittest

from verify_deterministic_run import WORKFLOW_PATH, verify_run


REPOSITORY = "example/cerbos-iam-boundary-ci"
SHA = "a" * 40
BRANCH = "ci/matrix-mutation-gate"


class DeterministicRunTests(unittest.TestCase):
    def run_record(self):
        return {
            "id": 123,
            "repository": {"full_name": REPOSITORY},
            "path": WORKFLOW_PATH + "@refs/heads/ci/matrix-mutation-gate",
            "event": "workflow_dispatch",
            "head_sha": SHA,
            "head_branch": BRANCH,
            "status": "completed",
            "conclusion": "success",
        }

    def test_accepts_matching_successful_run(self):
        self.assertEqual(verify_run(self.run_record(), REPOSITORY, SHA, BRANCH), 123)

    def test_rejects_wrong_provenance_or_outcome(self):
        changes = {
            "wrong repository": ("repository", {"full_name": "other/repo"}),
            "wrong workflow": ("path", ".github/workflows/ci-foundation.yml@refs/heads/main"),
            "wrong event": ("event", "pull_request"),
            "wrong commit": ("head_sha", "b" * 40),
            "wrong branch": ("head_branch", "main"),
            "unfinished": ("status", "in_progress"),
            "failed": ("conclusion", "failure"),
        }
        for label, (field, value) in changes.items():
            with self.subTest(label=label):
                record = self.run_record()
                record[field] = value
                with self.assertRaises(ValueError):
                    verify_run(record, REPOSITORY, SHA, BRANCH)


if __name__ == "__main__":
    unittest.main()
