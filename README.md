# Cerbos IAM Boundary CI

An independent project that checks IAM behavior in a pinned version of Cerbos. The current catalog contains 18 boundary matrices and 48 scenarios.

## When CI runs

The full CI runs on pull requests and pushes to `main`. Two separate manual Actions workflows are available for targeted checks.

## Workflow

1. Validate the project tooling and scenario catalog.
2. Review coverage when the pinned Cerbos version changes. An unreviewed change produces `REVIEW_REQUIRED` and must be addressed in the pull request.
3. Build Cerbos locally from the pinned version.
4. Run the IAM scenarios, starting with the basic access checks and then the rest of the catalog.
5. Save results and execution evidence in the GitHub Actions run. A complete successful run requires a result for every catalog scenario.
6. Check that the matrix oracles reject their catalogued evidence mutations. Every scenario has a version-bound probe; a new or changed scenario requires an updated probe in the same pull request.
7. A person reviews the pull request. After merge, the same CI runs again on `main`.

For a manual behavior check, run **Actions → Manual IAM deterministic scenarios** on the desired branch. It runs the IAM scenarios and saves their evidence. To check sensitivity separately, run **Manual IAM matrix sensitivity** on the same commit, enter the deterministic run ID, and select `all` or one matrix ID. Sensitivity reuses that verified evidence; it does not rerun Cerbos. A `KILLED` mutation means the oracle detected the injected evidence change; it does not establish that Cerbos has a vulnerability or that every possible product defect is covered.

`REVIEW_REQUIRED` concerns coverage of changed code. `PASS` and `FAIL` describe executed scenarios. `SKIP` is reserved for a genuinely unavailable prerequisite and does not count as a successful check.

This repository implements CI only. It does not deploy Cerbos or provide a CD pipeline.
