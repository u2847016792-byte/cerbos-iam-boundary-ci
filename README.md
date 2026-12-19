# Cerbos IAM Boundary CI

This repository checks IAM boundary rules against a pinned revision of the
[Cerbos PDP](https://github.com/cerbos/cerbos). It is separate from the Cerbos
upstream repository and does not change upstream product code.

## Current stage: catalog and source inventory

The first CI job validates the catalog of 18 matrices and 48 scenarios, then
checks out the Cerbos commit in `security/cerbos-revision.txt`. It computes
SHA-256 digests for every referenced Go file and each function or method in
those files. The resulting `source-inventory.json` is uploaded as a CI
artifact.

**This job does not run the 48 IAM scenarios or issue an IAM security verdict.**
The catalog describes the checks; the scenario runner, independent oracles,
and change coverage gate will be added in later stages.

For each source unit, the identity is the repository-relative path plus the Go
function or method name. Its digest covers the exact source bytes from the
`func` keyword through the declaration's end. A second digest covers the whole
file, including imports, comments, build directives, and declarations outside
functions. Formatting-only changes therefore also show up for review.

## Local checks

Use Go 1.27.3. With the pinned Cerbos checkout in `../cerbos`:

```sh
go test ./...
go run ./cmd/matrixci validate
go run ./cmd/matrixci inventory --source-dir ../cerbos --output artifacts/source-inventory.json
```

The inventory command refuses to scan a Cerbos checkout whose `HEAD` differs
from the pinned revision or whose tracked files have local changes. No GitHub
secrets or external IAM services are needed for this stage.
