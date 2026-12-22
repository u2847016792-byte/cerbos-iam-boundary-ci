# Cerbos IAM Boundary CI

An independent project that checks IAM behavior in a pinned version of Cerbos. The current catalog contains 18 boundary matrices and 48 scenarios.

## When CI runs

GitHub Actions runs on pull requests, pushes to `main`, and manual dispatch.

## Workflow

1. Validate the project tooling and scenario catalog.
2. Review coverage when the pinned Cerbos version changes. An unreviewed change produces `REVIEW_REQUIRED` and must be addressed in the pull request.
3. Build Cerbos locally from the pinned version.
4. Run the IAM scenarios, starting with the basic access checks and then the rest of the catalog.
5. Save results and execution evidence in the GitHub Actions run. A complete successful run requires a result for every catalog scenario.
6. Check that the matrix oracles reject their catalogued evidence mutations. Every scenario has a version-bound probe; a new or changed scenario requires an updated probe in the same pull request.
7. A person reviews the pull request. After merge, the same CI runs again on `main`.

To check sensitivity on demand, open **Actions → Manual IAM matrix sensitivity → Run workflow** and select `all` or enter one matrix ID. The workflow gathers fresh local evidence before running the probes. A `KILLED` mutation means the oracle detected the injected evidence change; it does not establish that Cerbos has a vulnerability or that every possible product defect is covered.

`REVIEW_REQUIRED` concerns coverage of changed code. `PASS` and `FAIL` describe executed scenarios. `SKIP` is reserved for a genuinely unavailable prerequisite and does not count as a successful check.

This repository implements CI only. It does not deploy Cerbos or provide a CD pipeline.
