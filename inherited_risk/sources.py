# SPDX-License-Identifier: Apache-2.0
"""Readers for deps.dev, the Scorecard API and OSV.

Each function returns plain data plus a list of "gaps": short strings saying
what could not be found and why. A gap is a result, never an exception.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field

from .http import Client

DEPSDEV = "https://api.deps.dev/v3"
SCORECARD = "https://api.securityscorecards.dev/projects"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"

# npm metadata also uses git+https://, git+ssh://git@, git:// and /tree/... links.
GITHUB_URL = re.compile(
    r"^(?:git\+)?(?:https?|ssh|git)://(?:git@)?(?:www\.)?github\.com/"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/tree/[^#]*)?/?(?:#.*)?$"
)
OSV_ECOSYSTEM = {"pypi": "PyPI", "npm": "npm"}


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


@dataclass
class Node:
    name: str
    version: str
    relation: str  # SELF, DIRECT or INDIRECT, as deps.dev reports it


@dataclass
class Graph:
    root: str
    nodes: list[Node] = field(default_factory=list)
    edges: list[tuple[int, int]] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


def default_version(client: Client, name: str) -> tuple[str | None, list[str]]:
    r = client.get(f"{DEPSDEV}/systems/pypi/packages/{_q(name)}")
    if r.status != 200 or not r.body:
        return None, [f"deps.dev package lookup failed (HTTP {r.status})"]
    for v in r.body.get("versions", []):
        if v.get("isDefault"):
            return v["versionKey"]["version"], []
    return None, ["deps.dev lists no default version"]


def dependency_graph(client: Client, name: str, version: str) -> Graph:
    g = Graph(root=f"{name}=={version}")
    r = client.get(f"{DEPSDEV}/systems/pypi/packages/{_q(name)}/versions/{_q(version)}:dependencies")
    if r.status != 200 or not r.body:
        g.gaps.append(f"deps.dev has no resolved graph (HTTP {r.status})")
        return g
    if r.body.get("error"):
        g.gaps.append(f"deps.dev resolution error: {r.body['error']}")
    for n in r.body.get("nodes", []):
        vk = n["versionKey"]
        g.nodes.append(Node(vk["name"], vk["version"], n.get("relation", "")))
        for err in n.get("errors") or []:
            g.gaps.append(f"deps.dev node error for {vk['name']}: {err}")
    for e in r.body.get("edges", []):
        g.edges.append((e["fromNode"], e["toNode"]))
    return g


def depths(graph: Graph) -> dict[int, int]:
    """Shortest distance from the root (node 0) to each node, by BFS."""
    adj: dict[int, list[int]] = {}
    for a, b in graph.edges:
        adj.setdefault(a, []).append(b)
    dist = {0: 0} if graph.nodes else {}
    queue = [0] if graph.nodes else []
    while queue:
        cur = queue.pop(0)
        for nxt in adj.get(cur, []):
            if nxt not in dist:
                dist[nxt] = dist[cur] + 1
                queue.append(nxt)
    return dist


@dataclass
class VersionInfo:
    repo: str | None  # "github.com/Owner/Repo", original case when known
    repo_from: str  # "link", "related" or "none"
    advisories: list[str]
    gaps: list[str]


def version_info(client: Client, name: str, version: str, system: str = "pypi") -> VersionInfo:
    r = client.get(f"{DEPSDEV}/systems/{system}/packages/{_q(name)}/versions/{_q(version)}")
    if r.status != 200 or not r.body:
        return VersionInfo(None, "none", [], [f"deps.dev version lookup failed (HTTP {r.status})"])
    advisories = [a.get("id", "") for a in r.body.get("advisoryKeys") or []]
    # Prefer the SOURCE_REPO link: it keeps the owner's case, which the
    # Scorecard API needs. relatedProjects ids are lower-cased.
    for link in r.body.get("links") or []:
        if link.get("label") == "SOURCE_REPO":
            m = GITHUB_URL.match(link.get("url", ""))
            if m:
                return VersionInfo(f"github.com/{m.group(1)}/{m.group(2)}", "link", advisories, [])
    for rel in r.body.get("relatedProjects") or []:
        if rel.get("relationType") == "SOURCE_REPO":
            pid = rel["projectKey"]["id"]
            if pid.startswith("github.com/"):
                return VersionInfo(pid, "related", advisories, [])
            return VersionInfo(None, "none", advisories, [f"source repo is not on GitHub ({pid})"])
    links = r.body.get("links") or []
    elsewhere = sorted({lk.get("url", "") for lk in links if lk.get("label") in ("HOMEPAGE", "DOCUMENTATION")})
    hint = f" (links: {', '.join(elsewhere)})" if elsewhere else ""
    return VersionInfo(None, "none", advisories, [f"no source repository in deps.dev metadata{hint}"])


@dataclass
class Scorecard:
    score: float | None
    date: str | None
    source: str  # "scorecard-api", "scorecard-api-lowercase", "deps.dev" or "none"
    low_checks: list[str]
    gaps: list[str]
    checks: dict[str, int] = field(default_factory=dict)  # every check's score; -1 means no result


def _low_checks(checks: list[dict], low: int) -> list[str]:
    """Checks scoring 0..low. A score of -1 means the check could not run, so it is not "low"."""
    return sorted(c["name"] for c in checks if c.get("score") is not None and 0 <= c["score"] <= low)


def _all_checks(checks: list[dict]) -> dict[str, int]:
    return {c["name"]: c["score"] for c in checks if c.get("score") is not None}


def scorecard(client: Client, repo: str | None, low: int = 3) -> Scorecard:
    if not repo:
        return Scorecard(None, None, "none", [], ["no GitHub repository, so no Scorecard"])
    gaps: list[str] = []
    tries = [(repo, "scorecard-api")]
    if repo.lower() != repo:
        tries.append((repo.lower(), "scorecard-api-lowercase"))
    for rid, source in tries:
        r = client.get(f"{SCORECARD}/{rid}")
        if r.status == 200 and r.body and r.body.get("score") is not None:
            raw = r.body.get("checks", [])
            return Scorecard(
                float(r.body["score"]), r.body.get("date"), source, _low_checks(raw, low), gaps, _all_checks(raw)
            )
        gaps.append(f"Scorecard API: HTTP {r.status} for {rid}")
    # Fall back to deps.dev's copy, which can be months older.
    r = client.get(f"{DEPSDEV}/projects/{_q(repo.lower())}")
    sc = (r.body or {}).get("scorecard") if r.status == 200 else None
    if sc and sc.get("overallScore") is not None:
        date = (sc.get("date") or "")[:10] or None
        raw = sc.get("checks", [])
        return Scorecard(
            float(sc["overallScore"]), date, "deps.dev", _low_checks(raw, low), gaps, _all_checks(raw)
        )
    gaps.append("no Scorecard result in deps.dev either")
    return Scorecard(None, None, "none", [], gaps)


def osv_batch(
    client: Client, packages: list[tuple[str, str]], system: str = "pypi"
) -> tuple[dict[tuple[str, str], list[str]], list[str]]:
    """OSV ids per (name, version), from one /v1/querybatch call per 500 packages."""
    out: dict[tuple[str, str], list[str]] = {}
    gaps: list[str] = []
    ecosystem = OSV_ECOSYSTEM[system]
    for i in range(0, len(packages), 500):
        chunk = packages[i : i + 500]
        payload = {"queries": [{"package": {"name": n, "ecosystem": ecosystem}, "version": v} for n, v in chunk]}
        r = client.post(OSV_BATCH, payload)
        if r.status != 200 or not r.body:
            gaps.append(f"OSV querybatch failed (HTTP {r.status}) for {len(chunk)} packages")
            continue
        for (n, v), res in zip(chunk, r.body.get("results", []), strict=False):
            if res.get("next_page_token"):
                gaps.append(f"OSV results for {n}=={v} are paginated; only the first page was read")
            out[(n, v)] = sorted(x["id"] for x in res.get("vulns", []) or [])
    return out, gaps
