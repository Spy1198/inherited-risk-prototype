# SPDX-License-Identifier: Apache-2.0
"""Run OpenSSF Scorecard in Docker on every app in apps.json.

    GITHUB_AUTH_TOKEN=... python score_apps.py

Most of the apps have no public Scorecard result, so their own score has to be
measured here. Results go to app-scorecards/<owner>__<name>.json, and a rerun
skips the ones already there. The last column is the public API's score, where
one exists: it shows how far a local run and the API agree.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

IMAGE = "ghcr.io/ossf/scorecard:latest"
OUT = Path("app-scorecards")


def public_scores() -> dict:
    path = Path("out-apps/summary.json")
    return {a["app"]: a["app_score"] for a in json.loads(path.read_text())["apps"]} if path.exists() else {}


def run(repo: str, path: Path) -> str | None:
    """Score one repo. Returns an error message, or None when a result was saved."""
    # "-e NAME" without a value passes the token on without showing it in the process list.
    cmd = ["docker", "run", "--rm", "-e", "GITHUB_AUTH_TOKEN", IMAGE,
           f"--repo=github.com/{repo}", "--format=json", "--show-details"]
    done = subprocess.run(cmd, capture_output=True, text=True)
    try:
        json.loads(done.stdout)["checks"]
    except (ValueError, KeyError, TypeError):
        return (done.stderr.strip().splitlines() or [f"exit code {done.returncode}, no output"])[-1]
    tmp = path.with_suffix(".tmp")
    tmp.write_text(done.stdout)
    tmp.replace(path)
    return None


def main() -> int:
    if not os.environ.get("GITHUB_AUTH_TOKEN"):
        sys.exit("GITHUB_AUTH_TOKEN is not set")
    OUT.mkdir(exist_ok=True)
    repos = [a["repo"] for a in json.loads(Path("apps.json").read_text())["apps"]]
    failed = {}
    for i, repo in enumerate(repos, 1):
        path = OUT / f"{repo.replace('/', '__')}.json"
        if path.exists():
            continue
        print(f"[{i}/{len(repos)}] {repo} ...", flush=True)
        if error := run(repo, path):
            failed[repo] = error

    public = public_scores()
    print(f"\n{'app':<20}{'score':>6}{'public':>8}  checks that gave no result")
    for repo in repos:
        path = OUT / f"{repo.replace('/', '__')}.json"
        if not path.exists():
            print(f"{repo.split('/')[1]:<20}{'-':>6}{'':>8}  FAILED: {failed.get(repo)}")
            continue
        result = json.loads(path.read_text())
        unknown = [c["name"] for c in result["checks"] if c["score"] < 0]
        pub = "-" if public.get(repo) is None else public[repo]
        print(f"{repo.split('/')[1]:<20}{result['score']:>6}{pub:>8}  {', '.join(unknown) or '-'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
