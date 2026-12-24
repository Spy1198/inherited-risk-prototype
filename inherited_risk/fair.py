# SPDX-License-Identifier: Apache-2.0
"""Compare an app's Scorecard score with its dependencies' on the same checks.

The aggregate score is a weighted average of whichever checks ran. A run with
the Scorecard CLI covers 18 checks. The weekly scan behind the public API
usually publishes 14: it leaves out CI-Tests, Contributors,
Dependency-Update-Tool and Vulnerabilities. So an app scored locally and a
dependency scored by the API are not on the same scale. This module recomputes
both from their individual checks, using only the 14 that both have.
"""

from __future__ import annotations

import json
from pathlib import Path
from statistics import median

# Scorecard's weights by risk level: critical 10, high 7.5, medium 5, low 2.5.
# https://github.com/ossf/scorecard#scorecard-checks
WEIGHTS = {
    "Dangerous-Workflow": 10, "Webhooks": 10,
    "Binary-Artifacts": 7.5, "Branch-Protection": 7.5, "Code-Review": 7.5, "Dependency-Update-Tool": 7.5,
    "Maintained": 7.5, "Signed-Releases": 7.5, "Token-Permissions": 7.5, "Vulnerabilities": 7.5,
    "Fuzzing": 5, "Packaging": 5, "Pinned-Dependencies": 5, "SAST": 5, "SBOM": 5, "Security-Policy": 5,
    "CI-Tests": 2.5, "CII-Best-Practices": 2.5, "Contributors": 2.5, "License": 2.5,
}
COMMON = frozenset({
    "Binary-Artifacts", "Branch-Protection", "CII-Best-Practices", "Code-Review", "Dangerous-Workflow", "Fuzzing",
    "License", "Maintained", "Packaging", "Pinned-Dependencies", "SAST", "Security-Policy", "Signed-Releases",
    "Token-Permissions",
})


def aggregate(checks: dict[str, int], only: frozenset[str] | None = None) -> float | None:
    """Scorecard's weighted average. A check scoring -1 gave no result, so it doesn't count."""
    used = {n: s for n, s in checks.items() if s >= 0 and n in WEIGHTS and (only is None or n in only)}
    if not used:
        return None
    return round(sum(WEIGHTS[n] * s for n, s in used.items()) / sum(WEIGHTS[n] for n in used), 1)


def load_own(folder: Path) -> dict[str, dict]:
    """The apps' own results, as score_apps.py saved them: {"owner/name": {...}}."""
    out = {}
    for path in sorted(folder.glob("*.json")):
        raw = json.loads(path.read_text())
        checks = {c["name"]: c["score"] for c in raw["checks"]}
        out[path.stem.replace("__", "/", 1)] = {
            "reported": raw["score"], "comparable": aggregate(checks, COMMON), "checks": checks,
            "date": raw["date"][:10], "version": raw["scorecard"]["version"],
        }
    return out


def compare(own: float, dependencies: list[float], weak_below: float) -> dict:
    """How an app's dependencies score next to the app itself. All scores are on the common checks."""
    return {
        "own": own,
        "scored": len(dependencies),
        "median": round(median(dependencies), 2) if dependencies else None,
        "below_own": sum(d < own for d in dependencies),
        "two_or_more_below_own": sum(d <= own - 2 for d in dependencies),
        "weak": sum(d < weak_below for d in dependencies),
    }


def check_weights(results: list[tuple[str, float, dict[str, int]]]) -> list[str]:
    """Repos whose published score the weights above don't reproduce. Should be empty."""
    wrong = []
    for repo, reported, checks in results:
        mine = aggregate(checks)
        if mine is None or abs(mine - reported) > 0.1001 or set(checks) - set(WEIGHTS):
            wrong.append(repo)
    return wrong
