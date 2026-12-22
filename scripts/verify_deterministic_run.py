#!/usr/bin/env python3
"""Accept only a successful manual deterministic run from this exact revision."""

import argparse
import json
from pathlib import Path
import sys


WORKFLOW_PATH = ".github/workflows/manual-deterministic.yml"


def verify_run(run, repository, head_sha, branch):
    checks = {
        "repository": run.get("repository", {}).get("full_name") == repository,
        "workflow": run.get("path", "").split("@", 1)[0] == WORKFLOW_PATH,
        "event": run.get("event") == "workflow_dispatch",
        "commit": run.get("head_sha") == head_sha,
        "branch": run.get("head_branch") == branch,
        "status": run.get("status") == "completed",
        "conclusion": run.get("conclusion") == "success",
    }
    failed = [name for name, valid in checks.items() if not valid]
    if failed:
        raise ValueError(f"deterministic run is unsuitable: {', '.join(failed)}")
    return run["id"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--branch", required=True)
    args = parser.parse_args()
    try:
        run = json.loads(args.run.read_text(encoding="utf-8"))
        run_id = verify_run(run, args.repository, args.head_sha, args.branch)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"deterministic run rejected: {exc}", file=sys.stderr)
        return 1
    print(f"accepted deterministic run {run_id} for {args.branch}@{args.head_sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
