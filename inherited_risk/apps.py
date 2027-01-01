# SPDX-License-Identifier: Apache-2.0
"""Study several applications at once, from the lockfiles they ship.

For each app: its own Scorecard score, the Scorecard score of every direct
dependency, and OSV advisories for every runtime package in the lockfile.
Transitive packages get a Scorecard lookup only with --all-scorecards, because
that is several times more requests.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import fair, lockfiles, sources
from .http import USER_AGENT, Client

THRESHOLDS = (4.0, 5.0, 6.0, 7.0)
# Old releases with known advisories. If OSV returns nothing for these, the
# query is broken and "no vulnerabilities" would mean nothing.
CONTROLS = {"pypi": ("requests", "2.25.0"), "npm": ("lodash", "4.17.15")}

PACKAGE_COLUMNS = [
    "app", "system", "package", "version", "relation", "declared", "exact_pin", "source_repo",
    "scorecard_repo", "scorecard_score", "scorecard_date", "scorecard_source", "low_checks", "advisories", "gaps",
]


@dataclass
class Package:
    system: str
    name: str
    version: str
    looked_up: bool = False
    repo: str | None = None
    sc: sources.Scorecard | None = None
    osv: list[str] | None = None  # None means no answer, which is not the same as no advisories
    gaps: list[str] = field(default_factory=list)

    @property
    def score(self) -> float | None:
        return self.sc.score if self.sc else None

    @property
    def comparable(self) -> float | None:
        return fair.aggregate(self.sc.checks, fair.COMMON) if self.sc else None


@dataclass
class App:
    repo: str
    purpose: str
    lock: lockfiles.Lock
    sc: sources.Scorecard


def fetch_lockfile(entry: dict, folder: Path, offline: bool = False) -> str:
    """The lockfile at the pinned commit. Kept on disk, so a rerun doesn't download it again."""
    path = folder / entry["repo"].replace("/", "__") / entry["commit"][:12] / entry["lockfile"]
    if path.exists():
        return path.read_text()
    if offline:
        raise SystemExit(f"{entry['repo']}: no saved lockfile, and --offline is set")
    url = f"https://raw.githubusercontent.com/{entry['repo']}/{entry['commit']}/{entry['lockfile']}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            text = resp.read().decode()
    except (urllib.error.URLError, TimeoutError) as e:
        raise SystemExit(f"could not download {url}: {e}") from e
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)
    return text


def study(client: Client, apps: list[App], all_scorecards: bool = False, log=lambda msg: None) -> dict:
    packages: dict[tuple[str, str, str], Package] = {}
    wanted: set[tuple[str, str, str]] = set()
    for app in apps:
        for name, version in app.lock.runtime():
            key = (app.lock.system, name, version)
            packages.setdefault(key, Package(*key))
        wanted |= {(app.lock.system, d.name, d.version) for d in app.lock.direct}
    if all_scorecards:
        wanted = set(packages)

    run_gaps: list[str] = []
    for system in sorted({k[0] for k in packages}):
        keys = sorted((n, v) for s, n, v in packages if s == system)
        control = CONTROLS[system]
        answers, _ = sources.osv_batch(client, [control], system)
        if not answers.get(control):
            raise SystemExit(f"stopping: OSV returned nothing for {control[0]} {control[1]}, a vulnerable release")
        answers, gaps = sources.osv_batch(client, keys, system)
        run_gaps += gaps
        for n, v in keys:
            packages[(system, n, v)].osv = answers.get((n, v))
        log(f"OSV {system}: {len(keys)} packages checked")

    for i, key in enumerate(sorted(wanted), 1):
        pkg = packages[key]
        info = sources.version_info(client, pkg.name, pkg.version, pkg.system)
        pkg.looked_up, pkg.repo = True, info.repo
        pkg.sc = sources.package_scorecard(client, pkg.name, pkg.system, info.repo)
        pkg.gaps = info.gaps + pkg.sc.gaps
        if i % 25 == 0 or i == len(wanted):
            log(f"Scorecard: {i}/{len(wanted)} packages")
    # Packages from one repository can have different histories, so one of them may know an old name the others don't.
    moved = {p.repo.lower(): p.sc for p in packages.values() if p.repo and p.score is not None}
    for pkg in packages.values():
        if pkg.repo and pkg.score is None and pkg.repo.lower() in moved:
            pkg.sc = moved[pkg.repo.lower()]
            pkg.gaps = list(pkg.sc.gaps)
    return {"packages": packages, "run_gaps": run_gaps}


def summarize_app(app: App, packages: dict) -> dict:
    lock = app.lock
    direct = [packages[(lock.system, d.name, d.version)] for d in lock.direct]
    direct_keys = {(d.name, d.version) for d in lock.direct}
    runtime = [packages[(lock.system, *k)] for k in lock.runtime()]
    scored = sorted((p for p in direct if p.score is not None), key=lambda p: (p.score, p.name))
    vulnerable = [p for p in runtime if p.osv]
    return {
        "app": app.repo,
        "purpose": app.purpose,
        "system": lock.system,
        "app_score": app.sc.score,
        "direct": len(direct),
        "direct_exact_pins": sum(d.exact for d in lock.direct),
        "direct_scored": len(scored),
        "direct_no_scorecard": len(direct) - len(scored),
        "direct_below": {f"{t:g}": sum(p.score < t for p in scored) for t in THRESHOLDS},
        "direct_below_app": None if app.sc.score is None else sum(p.score < app.sc.score for p in scored),
        "lowest_direct": None if not scored else {"package": scored[0].name, "score": scored[0].score},
        "runtime_packages": len(runtime),
        "runtime_with_advisories": len(vulnerable),
        "direct_with_advisories": sum((p.name, p.version) in direct_keys for p in vulnerable),
        "transitive_with_advisories": sum((p.name, p.version) not in direct_keys for p in vulnerable),
        "runtime_no_osv_answer": sum(p.osv is None for p in runtime),
        "lockfile_gaps": lock.gaps,
    }


def compare_app(app: App, packages: dict, own: dict | None, weak_below: float) -> dict | None:
    """The app next to its direct dependencies, on the common checks. None without a result for the app."""
    if not own or own["comparable"] is None:
        return None
    direct = [packages[(app.lock.system, d.name, d.version)].comparable for d in app.lock.direct]
    return {
        **fair.compare(own["comparable"], [s for s in direct if s is not None], weak_below),
        "own_reported": own["reported"],
        "own_date": own["date"],
    }


def shared(apps: list[App], packages: dict, weak_below: float) -> dict:
    """Weak repositories and packages with advisories that more than one app ships."""
    repos: dict[str, dict] = {}
    flagged: dict[str, dict] = {}
    for app in apps:
        for name, version in app.lock.runtime():
            p = packages[(app.lock.system, name, version)]
            if p.repo and p.score is not None and p.score < weak_below:
                entry = repos.setdefault(p.repo.lower(), {"score": p.score, "packages": set(), "apps": set()})
                entry["packages"].add(name)
                entry["apps"].add(app.repo)
            if p.osv:
                label = f"{app.lock.system}:{name}"
                entry = flagged.setdefault(label, {"versions": set(), "ids": set(), "apps": set()})
                entry["versions"].add(version)
                entry["ids"].update(p.osv)
                entry["apps"].add(app.repo)

    def pick(table: dict) -> list[dict]:
        hits = [(k, v) for k, v in table.items() if len(v["apps"]) > 1]
        hits.sort(key=lambda kv: (-len(kv[1]["apps"]), kv[0]))
        return [{"name": k, **{f: sorted(x) if isinstance(x, set) else x for f, x in v.items()}} for k, v in hits]

    return {"weak_repos": pick(repos), "packages_with_advisories": pick(flagged)}


def write_packages(apps: list[App], packages: dict, path: Path) -> None:
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(PACKAGE_COLUMNS)
        for app in apps:
            direct = {(d.name, d.version): d for d in app.lock.direct}
            for name, version in app.lock.runtime():
                p, d = packages[(app.lock.system, name, version)], direct.get((name, version))
                sc = p.sc
                gaps = list(dict.fromkeys(p.gaps)) if p.looked_up else ["Scorecard not looked up"]
                if p.osv is None:
                    gaps.append("no OSV answer")
                w.writerow([
                    app.repo, app.lock.system, name, version, "direct" if d else "transitive",
                    d.spec if d else "", "" if d is None else ("yes" if d.exact else "no"), p.repo or "",
                    (sc.repo or "") if sc else "",
                    "" if p.score is None else f"{p.score:g}", (sc.date or "") if sc else "", sc.source if sc else "",
                    ";".join(sc.low_checks) if sc else "", ";".join(p.osv or []), " | ".join(gaps),
                ])


def table(rows: list[dict], weak_below: float) -> str:
    out = [f"{'app':<30}{'own':>5}{'direct':>8}{'pinned':>8}{f'<{weak_below:g}':>5}{'none':>6}  "
           f"{'lowest direct dependency':<36}{'runtime':>8}{'advisories':>12}"]
    for r in rows:
        low = r["lowest_direct"]
        own = "-" if r["app_score"] is None else f"{r['app_score']:g}"
        out.append(
            f"{r['app'].split('/')[1]:<30}{own:>5}{r['direct']:>8}{r['direct_exact_pins']:>8}"
            f"{r['direct_below'][f'{weak_below:g}']:>5}{r['direct_no_scorecard']:>6}  "
            f"{(low['package'][:29] + ' ' + format(low['score'], 'g')) if low else '-':<36}"
            f"{r['runtime_packages']:>8}{r['runtime_with_advisories']:>12}"
        )
    return "\n".join(out)


def comparison_table(rows: list[dict], weak_below: float) -> str:
    out = [f"{'app (same 14 checks for both)':<30}{'own':>5}{'median dep':>12}{'below own':>12}{'2+ below':>10}"
           f"{f'<{weak_below:g}':>5}"]
    for r in sorted((r for r in rows if r["comparison"]), key=lambda r: -r["comparison"]["own"]):
        c = r["comparison"]
        mid = "-" if c["median"] is None else f"{c['median']:g}"
        below = f"{c['below_own']}/{c['scored']}"
        out.append(f"{r['app'].split('/')[1]:<30}{c['own']:>5}{mid:>12}{below:>12}"
                   f"{c['two_or_more_below_own']:>10}{c['weak']:>5}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apps", type=Path, default=Path("apps.json"))
    p.add_argument("--out", type=Path, default=Path("out-apps"))
    p.add_argument("--cache", type=Path, default=Path("cache-apps"))
    p.add_argument("--lockfiles", type=Path, default=Path("lockfiles"))
    p.add_argument("--own-scores", type=Path, default=Path("app-scorecards"), help="results from score_apps.py")
    p.add_argument("--delay", type=float, default=1.0, help="seconds between live requests")
    p.add_argument("--weak-below", type=float, choices=THRESHOLDS, default=5.0)
    p.add_argument("--all-scorecards", action="store_true", help="look up transitive packages' Scorecards too (slow)")
    p.add_argument("--offline", action="store_true", help="use only saved lockfiles and the cache")
    args = p.parse_args(argv)

    def log(msg: str) -> None:
        print(msg, flush=True)

    client = Client(args.cache, delay=args.delay, offline=args.offline)
    apps = []
    for entry in json.loads(args.apps.read_text())["apps"]:
        lock = lockfiles.parse(entry["lockfile"], fetch_lockfile(entry, args.lockfiles, args.offline))
        own = sources.scorecard(client, f"github.com/{entry['repo']}")
        apps.append(App(entry["repo"], entry["purpose"], lock, own))
        log(f"{entry['repo']}: {len(lock.direct)} direct, {len(lock.runtime())} runtime packages")

    result = study(client, apps, args.all_scorecards, log)
    own = fair.load_own(args.own_scores)
    rows = [
        {**summarize_app(a, result["packages"]),
         "comparison": compare_app(a, result["packages"], own.get(a.repo), args.weak_below)}
        for a in apps
    ]
    scored = {p.repo.lower(): p.sc for p in result["packages"].values() if p.repo and p.sc and p.sc.checks}
    unexplained = fair.check_weights([(r, sc.score, sc.checks) for r, sc in sorted(scored.items())])
    args.out.mkdir(parents=True, exist_ok=True)
    write_packages(apps, result["packages"], args.out / "packages.csv")
    summary = {
        "weak_below": args.weak_below,
        "all_scorecards": args.all_scorecards,
        "apps": rows,
        "shared": shared(apps, result["packages"], args.weak_below),
        "run_gaps": result["run_gaps"],
        "scores_recomputed": len(scored),
        "scores_not_reproduced": unexplained,
        "failed_requests": client.failures,
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    log("\n" + table(rows, args.weak_below))
    if any(r["comparison"] for r in rows):
        log("\n" + comparison_table(rows, args.weak_below))
        log(f"\nChecked the formula: {len(scored) - len(unexplained)} of {len(scored)} published scores reproduced.")
    if client.failures:
        log(f"\n{client.failures} requests failed and were not cached. Run the same command again to retry only those.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
