# Cerbos IAM Boundary CI

This repository checks IAM boundary rules against a pinned revision of the
[Cerbos PDP](https://github.com/cerbos/cerbos). It is separate from the Cerbos
upstream repository and does not change upstream product code.

## Current stage: catalog, source inventory, and first live matrix

The CI job validates the catalog of 18 matrices and 48 scenarios, then checks
out the Cerbos commit in `security/cerbos-revision.txt`. It computes SHA-256
digests for every referenced Go file and each function or method in those
files. It builds Cerbos from that checkout, starts a local PDP with a synthetic
test policy, and runs all three scenarios in `CER-IAM-DEFAULT-DENY-01` against
the real CheckResources HTTP API. The inventory, per-scenario request and
response, binary digest, and server log are uploaded as CI artifacts.

**This job runs 3 of 48 IAM scenarios and does not issue a full IAM security
verdict.** The other 45 scenarios, broader decision oracles, and change
coverage gate remain future work. A green job means only this matrix passed.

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
(cd ../cerbos && go build -o ../cerbos-iam-boundary-ci/artifacts/cerbos ./cmd/cerbos)
python3 scripts/run_default_deny.py --binary artifacts/cerbos --source-dir ../cerbos --output artifacts/default-deny-results.json
```

The inventory command refuses to scan a Cerbos checkout whose `HEAD` differs
from the pinned revision or whose tracked files have local changes. The live
runner also checks `HEAD` and the binary's embedded Git revision before
starting Cerbos. No GitHub secrets or external IAM services are needed for
this stage. The runner records only actually executed scenarios and fails the
job if one fails or the expected set is incomplete.
