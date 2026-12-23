# Cerbos IAM Boundary CI

[![Cerbos IAM boundary CI](https://github.com/u2847016792-byte/cerbos-iam-boundary-ci/actions/workflows/ci-foundation.yml/badge.svg)](https://github.com/u2847016792-byte/cerbos-iam-boundary-ci/actions/workflows/ci-foundation.yml)

🛡️ An independent authorization regression project for a [pinned Cerbos PDP revision](security/cerbos-revision.txt). Its **18 boundary matrices** define 48 executable scenarios for policy matching, roles, scopes, JWT auxiliary data, Admin API access, and consistency across decision interfaces. The project tests a local Cerbos server; it does not deploy one.

A boundary matrix states a rule that must hold at a trust boundary. Positive and negative scenarios check the rule with observable decisions and local evidence. The [matrix catalog](security/matrices/catalog.json) defines the rules and scenario IDs; it is a specification, while run artifacts record the verdicts.

## Boundary graph

![Cerbos IAM boundary graph with 18 matrices and 48 scenarios](docs/assets/boundary-matrix-graph.png)

Large nodes are IAM matrices. Green dots are positive checks; pink dots are negative probes. Gray links connect matrices within the same declared trust boundary. The graph reflects the 48-scenario catalog and its pinned local result.

## Current baseline

| Check | Result at the pinned revision |
| --- | --- |
| Live IAM scenarios | **48 PASS · 0 FAIL · 0 SKIP** |
| Matrix sensitivity | **60 KILLED · 0 SURVIVED** |

The [latest reviewed CI run](https://github.com/u2847016792-byte/cerbos-iam-boundary-ci/actions/runs/51064595873) completed the scenario and mutation gates. The 60 [catalogued mutations](security/mutations/catalog.json) inject controlled changes into test evidence to check whether the matrix oracles notice them. `KILLED` means a test detected the simulated change; it is not a Cerbos vulnerability finding.

## CI flow

`Pull request → catalog validation → source coverage review → build pinned Cerbos → 48 scenarios → mutation sensitivity → evidence and verdict → human review`

The [main workflow](.github/workflows/ci-foundation.yml) runs on pull requests and pushes to `main`. A changed Cerbos revision requires a coverage decision before the behavioral checks. The workflow saves scenario and mutation evidence with the run; an incomplete or failing gate blocks a green result. After merge, the same CI runs again on `main`.

For focused checks, **[Manual IAM deterministic scenarios](.github/workflows/manual-deterministic.yml)** runs the behavior suite. **[Manual IAM matrix sensitivity](.github/workflows/matrix-sensitivity.yml)** checks one matrix or the mutation set against a complete deterministic run on the same commit.

## Scope and limits

The results cover the stated local PDP profiles, not Cerbos Hub or a production integration. The catalog's Plan/Check scenarios use valid, complete attributes. A separate strict missing-attribute case remains outside these 48 scenarios; the green baseline does not close it. `REVIEW_REQUIRED` is a source-coverage decision, while `PASS`, `FAIL`, and justified `SKIP` are scenario outcomes. This repository implements CI only.
