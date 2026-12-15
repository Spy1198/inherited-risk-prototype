# SPDX-License-Identifier: Apache-2.0
"""Roots in, one CSV row per dependency out."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import sources
from .http import Client

REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:===?\s*([^\s;#,]+))?")

COLUMNS = [
    "package", "version", "relation", "depth", "pulled_in_by",
    "source_repo", "repo_from",
    "scorecard_score", "scorecard_date", "scorecard_source", "low_checks",
    "osv_ids", "osv_count", "depsdev_advisories", "weak", "gaps",
]


@dataclass
class Root:
    name: str
    version: str | None  # None means unpinned
    extras: str = ""
    declared_in: str = ""


def normalize(name: str) -> str:
    """PEP 503 name normalisation, as deps.dev and OSV use for PyPI."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(text: str, declared_in: str) -> list[Root]:
    roots = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = REQ_LINE.match(line)
        if m:
            version = m.group(3)
            if version and "*" in version:  # ==1.* is a range, not a pin
                version = None
            roots.append(Root(m.group(1), version, (m.group(2) or "").strip("[]"), declared_in))
    return roots


@dataclass
class Row:
    package: str
    version: str
    relation: str = "transitive"  # from the studied project's view: "direct" or "transitive"
    depth: int | None = None
    pulled_in_by: set[str] = field(default_factory=set)
    source_repo: str | None = None
    repo_from: str = "none"
    sc: sources.Scorecard | None = None
    osv_ids: list[str] = field(default_factory=list)
    osv_checked: bool = False
    advisories: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    weak: str = ""


def collect(client: Client, roots: list[Root], weak_below: float = 5.0) -> tuple[list[Row], list[str]]:
    rows: dict[tuple[str, str], Row] = {}
    run_gaps: list[str] = []
    # Depth and relation are from the studied project's point of view: the
    # packages it declares are direct (depth 1). deps.dev's own DIRECT/INDIRECT
    # labels are relative to each root package, so they are not used here.
    rank = {"direct": 0, "transitive": 1}

    for root in roots:
        version = root.version
        if version is None:
            version, gaps = sources.default_version(client, root.name)
            run_gaps.append(f"{root.name}: unpinned in {root.declared_in}; used deps.dev default version {version}")
            run_gaps.extend(f"{root.name}: {g}" for g in gaps)
            if version is None:
                continue
        if root.extras:
            run_gaps.append(
                f"{root.name}[{root.extras}]: deps.dev resolves without extras, so packages only the "
                f"'{root.extras}' extra pulls in are missing"
            )
        graph = sources.dependency_graph(client, root.name, version)
        run_gaps.extend(f"{root.name}: {g}" for g in graph.gaps)
        dist = sources.depths(graph)
        label = f"{root.name}=={version}"
        for i, node in enumerate(graph.nodes):
            key = (normalize(node.name), node.version)
            row = rows.setdefault(key, Row(key[0], node.version))
            relation = "direct" if node.relation == "SELF" else "transitive"
            if rank[relation] < rank[row.relation]:
                row.relation = relation
            d = dist.get(i)
            d = None if d is None else d + 1
            if d is not None and (row.depth is None or d < row.depth):
                row.depth = d
            row.pulled_in_by.add(label)
        if not graph.nodes:  # keep the root visible even without a graph
            key = (normalize(root.name), version)
            rows.setdefault(key, Row(key[0], version, "direct", 1, {label}, gaps=list(graph.gaps)))

    for row in rows.values():
        info = sources.version_info(client, row.package, row.version)
        row.source_repo, row.repo_from, row.advisories = info.repo, info.repo_from, info.advisories
        row.gaps.extend(info.gaps)

    for repo in sorted({r.source_repo for r in rows.values() if r.source_repo}):
        sc = sources.scorecard(client, repo)
        for row in rows.values():
            if row.source_repo == repo:
                row.sc = sc
                row.gaps.extend(sc.gaps)
    for row in rows.values():
        if row.sc is None:
            row.sc = sources.scorecard(client, None)
            row.gaps.extend(row.sc.gaps)

    osv, gaps = sources.osv_batch(client, sorted(rows))
    run_gaps.extend(gaps)
    for key, row in rows.items():
        if key in osv:
            row.osv_ids = osv[key]
            row.osv_checked = True
        else:
            row.gaps.append("no OSV answer")

    ordered = sorted(rows.values(), key=lambda r: (rank[r.relation], r.depth if r.depth is not None else 99, r.package))
    for r in ordered:
        r.weak = is_weak(r, weak_below)
    return ordered, run_gaps


def is_weak(row: Row, weak_below: float) -> str:
    """'yes', 'no' or 'unknown'. Missing data is never counted as safe."""
    reasons = []
    if row.osv_ids or row.advisories:
        reasons.append("known vulnerability")
    if row.sc and row.sc.score is not None and row.sc.score < weak_below:
        reasons.append(f"Scorecard < {weak_below:g}")
    if reasons:
        return "yes: " + ", ".join(reasons)
    missing = []
    if row.sc is None or row.sc.score is None:
        missing.append("no Scorecard")
    if not row.osv_checked:
        missing.append("no OSV answer")
    if missing:
        return "unknown: " + ", ".join(missing)
    return "no"


def write_csv(rows: list[Row], path: Path) -> None:
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(COLUMNS)
        for r in rows:
            sc = r.sc
            w.writerow([
                r.package, r.version, r.relation, "" if r.depth is None else r.depth,
                ";".join(sorted(r.pulled_in_by)), r.source_repo or "", r.repo_from,
                "" if sc is None or sc.score is None else f"{sc.score:g}",
                (sc.date or "") if sc else "", sc.source if sc else "none",
                ";".join(sc.low_checks) if sc else "",
                ";".join(r.osv_ids), len(r.osv_ids), ";".join(r.advisories), r.weak,
                " | ".join(dict.fromkeys(r.gaps)),
            ])


def _describe(r: Root) -> str:
    extras = f"[{r.extras}]" if r.extras else ""
    return f"{r.name}{extras}=={r.version or 'unpinned'} ({r.declared_in})"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--requirements", type=Path, action="append", default=[],
                   help="requirements file of the project being studied (repeatable)")
    p.add_argument("--unpinned", action="append", default=[], metavar="NAME[@WHERE]",
                   help="a dependency declared without a version, e.g. requests@README.md")
    p.add_argument("--out", type=Path, default=Path("out"))
    p.add_argument("--cache", type=Path, default=Path("cache"))
    p.add_argument("--delay", type=float, default=1.0, help="seconds between live requests")
    p.add_argument("--weak-below", type=float, default=5.0)
    p.add_argument("--offline", action="store_true", help="use only the cache")
    args = p.parse_args(argv)

    roots: list[Root] = []
    for req in args.requirements:
        roots += parse_requirements(req.read_text(), req.name)
    for item in args.unpinned:
        name, _, where = item.partition("@")
        roots.append(Root(name, None, "", where or "command line"))
    if not roots:
        p.error("no roots: give --requirements or --unpinned")

    client = Client(args.cache, delay=args.delay, offline=args.offline)
    rows, run_gaps = collect(client, roots, args.weak_below)
    args.out.mkdir(parents=True, exist_ok=True)
    write_csv(rows, args.out / "dependencies.csv")
    summary = {
        "roots": [_describe(r) for r in roots],
        "packages": len(rows),
        "weak_threshold": args.weak_below,
        "with_scorecard": sum(1 for r in rows if r.sc and r.sc.score is not None),
        "with_osv_vulns": sum(1 for r in rows if r.osv_ids),
        "weak": sum(1 for r in rows if r.weak.startswith("yes")),
        "unknown": sum(1 for r in rows if r.weak.startswith("unknown")),
        "run_gaps": run_gaps,
        "live_requests": client.live_requests,
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "run_gaps"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
