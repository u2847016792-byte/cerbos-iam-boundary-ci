# Cerbos IAM Boundary CI

**[Карта пайплайна: от PR до Merge](docs/pipeline-map.webp)** ·
**[HTML-версия карты](docs/pipeline-map.html)** ·
**[Подробная схема и шаги на русском](docs/ci-pipeline.ru.md)**

![Путь от ветки и Pull Request через IAM CI, ревью и Merge до повторного CI на main](docs/pipeline-map.webp)

This repository checks IAM boundary rules against a pinned revision of the
[Cerbos PDP](https://github.com/cerbos/cerbos). It is separate from the Cerbos
upstream repository and does not change upstream product code.

## CI scope: 18 matrices, 48 scenarios

The CI job validates the catalog of 18 matrices and 48 scenarios, then checks
out the Cerbos commit in `security/cerbos-revision.txt`. It computes SHA-256
digests for every referenced source file and each Go function or method in
those files. Before building, it compares the pinned Cerbos source in the PR
with the base branch: every changed production Go/proto source unit or module
file needs an exact decision in `security/matrices/code_decisions.json`.
Missing decisions produce `REVIEW_REQUIRED`, a failed CI job, and a source
review artifact. A developer can invite an AI agent to propose a decision;
the agent is not started automatically. Once review passes, CI builds Cerbos,
starts local PDPs with synthetic
policies, and runs all three scenarios in `CER-IAM-DEFAULT-DENY-01` against
the real CheckResources HTTP API. A second runner checks the other 45 IDs
using live HTTP/gRPC/AuthZEN/Admin API requests and selected native Go tests
from the pinned Cerbos checkout. It writes one result per catalog scenario and
fails CI if any mapped check fails, is skipped, or is missing. Per-scenario
evidence, source inventory, and binary digest are uploaded as CI artifacts.

**A green job means the 48 catalog scenarios passed at the pinned revision.**
Some scenarios are covered by selected upstream tests rather than an
independent live oracle; the result is coverage of this catalog, not a claim
that every IAM behavior or integration is secure. The known strict
PlanResources/CheckResources missing-attribute divergence remains outside
the catalog's full-attribute Plan/Check scenario. The source coverage gate
applies to changes in the **pinned Cerbos revision**; changes only to this CI
repository do not create upstream source changes. It cannot prove the semantic
adequacy of a decision, which still needs human review. CD is not implemented.

For each source unit, the identity is the repository-relative path plus the Go
function or method name. Its digest covers the exact source bytes from the
`func` keyword through the declaration's end. A second digest covers the whole
file, including imports, comments, build directives, and declarations outside
functions. Formatting-only changes therefore also show up for review.

## Local checks

Use Go 1.27.3. With the pinned Cerbos checkout in `../cerbos`:

```sh
go test ./...
python3 -m unittest discover -s scripts -p 'test_*.py'
go run ./cmd/matrixci validate
go run ./cmd/matrixci inventory --source-dir ../cerbos --output artifacts/source-inventory.json
go run ./cmd/matrixci review --base-source-dir ../cerbos --head-source-dir ../cerbos --base-revision "$(cat security/cerbos-revision.txt)" --base-catalog security/matrices/catalog.json --output artifacts/source-review.json --markdown artifacts/source-review.md
(cd ../cerbos && go build -o ../cerbos-iam-boundary-ci/artifacts/cerbos ./cmd/cerbos)
python3 scripts/run_default_deny.py --binary artifacts/cerbos --source-dir ../cerbos --output artifacts/default-deny-results.json
python3 scripts/run_remaining.py --binary artifacts/cerbos --source-dir ../cerbos --first-report artifacts/default-deny-results.json --output artifacts/full-iam-results.json
```

The inventory command refuses to scan a Cerbos checkout whose `HEAD` differs
from the pinned revision or whose tracked files have local changes. Both
scenario runners also check `HEAD` and the binary's embedded Git revision.
No GitHub secrets or external IAM services are needed. The Admin API test
generates disposable local credentials; its password file is excluded from
uploaded artifacts.
