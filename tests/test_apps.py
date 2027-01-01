# SPDX-License-Identifier: Apache-2.0
"""Offline tests for lockfile parsing and the multi-app study."""

from __future__ import annotations

import csv
import json

import pytest

from inherited_risk import apps, fair, http, lockfiles, sources
from inherited_risk.http import Response

DD = sources.DEPSDEV
SC = sources.SCORECARD

UV_LOCK = """
version = 1
[[package]]
name = "myapp"
version = "1.0"
source = { virtual = "." }
dependencies = [
  { name = "web", extra = ["fast"] },
  { name = "pinned" },
  { name = "fromgit" },
]
[package.dev-dependencies]
dev = [{ name = "testtool" }]
[package.metadata]
requires-dist = [
  { name = "web", extras = ["fast"], specifier = ">=2" },
  { name = "pinned", specifier = "==1.0" },
  { name = "fromgit", git = "https://github.com/x/fromgit" },
  { name = "pinned", marker = "extra == 'all'", specifier = ">=0" },
]
[[package]]
name = "web"
version = "2.1"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "dup", version = "1.0", source = { registry = "https://pypi.org/simple" } }]
[package.optional-dependencies]
fast = [{ name = "speedup" }]
slow = [{ name = "unused" }]
[[package]]
name = "dup"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "dup"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "speedup"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "unused"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "pinned"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "web" }]
[[package]]
name = "testtool"
version = "9.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "fromgit"
version = "0.1"
source = { git = "https://github.com/x/fromgit" }
"""

NPM = "https://registry.npmjs.org/"
NPM_LOCK = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"dependencies": {"a": "^1.0.0", "alias": "npm:real@2.0.0", "@s/p": "3.0.0", "gitdep": "github:x/y"},
         "devDependencies": {"t": "^1"}},
    "tools/helper": {"version": "0.0.1"},
    "node_modules/helper": {"resolved": "tools/helper", "link": True},
    "node_modules/a": {"version": "1.2.0", "resolved": NPM + "a/-/a-1.2.0.tgz"},
    "node_modules/a/node_modules/b": {"version": "0.1.0", "resolved": NPM + "b/-/b-0.1.0.tgz"},
    "node_modules/b": {"version": "0.1.0", "resolved": NPM + "b/-/b-0.1.0.tgz", "dev": True},
    "node_modules/alias": {"name": "real", "version": "2.0.0", "resolved": NPM + "real/-/real-2.0.0.tgz"},
    "node_modules/@s/p": {"version": "3.0.0", "resolved": NPM + "@s/p/-/p-3.0.0.tgz"},
    "node_modules/t": {"version": "1.0.0", "resolved": NPM + "t/-/t-1.0.0.tgz", "dev": True},
    "node_modules/gitdep": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/y.git#abc"},
}})


def test_uv_lock_separates_runtime_from_dev_and_follows_requested_extras():
    lock = lockfiles.parse("uv.lock", UV_LOCK)
    assert lock.runtime() == [("dup", "1.0"), ("pinned", "1.0"), ("speedup", "1.0"), ("web", "2.1")]
    assert lock.packages[("testtool", "9.0")] is False
    assert lock.packages[("unused", "1.0")] is False  # an extra nobody asked for
    assert lock.packages[("dup", "2.0")] is False  # the version pin picks dup 1.0


def test_uv_lock_direct_dependencies_and_pins():
    lock = lockfiles.parse("uv.lock", UV_LOCK)
    assert [(d.name, d.spec, d.exact) for d in lock.direct] == [("pinned", "==1.0", True), ("web", ">=2", False)]
    assert lock.gaps == ["fromgit: not from a package registry (git), skipped"]


def test_npm_lock_reads_scopes_aliases_nesting_and_dev():
    lock = lockfiles.parse("package-lock.json", NPM_LOCK)
    # b is a dev package at the top level, but a runtime one under a
    assert lock.runtime() == [("@s/p", "3.0.0"), ("a", "1.2.0"), ("b", "0.1.0"), ("real", "2.0.0")]
    assert lock.packages[("t", "1.0.0")] is False
    assert {(d.name, d.version, d.exact) for d in lock.direct} == {
        ("a", "1.2.0", False), ("@s/p", "3.0.0", True), ("real", "2.0.0", False)}
    assert lock.gaps == ["gitdep: not from the npm registry (git+ssh://git@github.com/x/y.git), skipped"]


def test_old_npm_lockfiles_are_refused():
    with pytest.raises(ValueError, match="lockfileVersion 1"):
        lockfiles.parse("package-lock.json", '{"lockfileVersion": 1, "dependencies": {}}')


@pytest.mark.parametrize("url", [
    "https://github.com/O/R", "git+https://github.com/O/R.git", "git+ssh://git@github.com/O/R.git",
    "git://github.com/O/R.git", "https://github.com/O/R/tree/main/packages/x", "https://github.com/O/R#readme",
])
def test_github_url_forms(url):
    assert sources.GITHUB_URL.match(url).groups() == ("O", "R")


class FakeClient:
    """OSV answers come from a dict of name -> ids; everything else from a dict of URLs."""

    def __init__(self, get, vulns, moves=None):
        self._get, self._vulns, self._moves, self.failures = get, vulns, moves or {}, 0
        self.ecosystems = set()

    def get(self, url):
        status, body = self._get.get(url, (404, None))
        return Response(status, body)

    def final_url(self, url):
        return self._moves.get(url, url)

    def post(self, url, payload):
        self.ecosystems |= {q["package"]["ecosystem"] for q in payload["queries"]}
        return Response(200, {"results": [
            {"vulns": [{"id": i} for i in self._vulns.get(q["package"]["name"], [])]} for q in payload["queries"]]})


def _version(repo):
    return 200, {"links": [{"label": "SOURCE_REPO", "url": f"https://github.com/{repo}"}]}


def _study(vulns):
    client = FakeClient({
        f"{DD}/systems/npm/packages/a/versions/1.2.0": _version("weak/a"),
        f"{DD}/systems/npm/packages/%40s%2Fp/versions/3.0.0": _version("strong/p"),
        f"{SC}/github.com/weak/a": (200, {"score": 2.0, "date": "2026-12-01", "checks": []}),
        f"{SC}/github.com/strong/p": (200, {"score": 8.0, "date": "2026-12-01", "checks": []}),
    }, vulns)
    own = sources.Scorecard(6.0, "2026-12-01", "scorecard-api", [], [])
    lock = lockfiles.parse("package-lock.json", NPM_LOCK)
    studied = [apps.App("me/one", "x", lock, own), apps.App("me/two", "x", lock, own)]
    return client, studied, apps.study(client, studied)


def test_study_joins_scores_and_advisories():
    client, studied, result = _study({"lodash": ["GHSA-control"], "b": ["GHSA-b"]})
    assert client.ecosystems == {"npm"}
    row = apps.summarize_app(studied[0], result["packages"])
    assert row["direct"] == 3 and row["direct_scored"] == 2 and row["direct_no_scorecard"] == 1
    assert row["direct_below"] == {"4": 1, "5": 1, "6": 1, "7": 1}
    assert row["direct_below_app"] == 1
    assert row["lowest_direct"] == {"package": "a", "score": 2.0}
    assert row["runtime_with_advisories"] == row["transitive_with_advisories"] == 1
    assert row["direct_with_advisories"] == 0


def test_shared_weak_points_need_more_than_one_app():
    _, studied, result = _study({"lodash": ["GHSA-control"], "b": ["GHSA-b"]})
    both = apps.shared(studied, result["packages"], 5.0)
    assert [(r["name"], r["apps"]) for r in both["weak_repos"]] == [("github.com/weak/a", ["me/one", "me/two"])]
    assert [r["name"] for r in both["packages_with_advisories"]] == ["npm:b"]
    assert apps.shared(studied[:1], result["packages"], 5.0) == {"weak_repos": [], "packages_with_advisories": []}


def test_study_stops_when_the_positive_control_finds_nothing():
    with pytest.raises(SystemExit, match="lodash"):
        _study({"b": ["GHSA-b"]})


def test_csv_says_what_was_not_looked_up(tmp_path):
    _, studied, result = _study({"lodash": ["GHSA-control"]})
    apps.write_packages(studied[:1], result["packages"], tmp_path / "p.csv")
    rows = {r["package"]: r for r in csv.DictReader((tmp_path / "p.csv").open())}
    assert rows["b"]["relation"] == "transitive" and rows["b"]["gaps"] == "Scorecard not looked up"
    assert rows["a"]["scorecard_score"] == "2" and rows["a"]["exact_pin"] == "no"
    assert rows["real"]["scorecard_score"] == "" and "HTTP 404" in rows["real"]["gaps"]


def test_failed_requests_are_counted_and_not_cached(tmp_path, monkeypatch):
    def down(*a, **k):
        raise http.urllib.error.URLError("down")

    monkeypatch.setattr(http.urllib.request, "urlopen", down)
    c = http.Client(tmp_path, delay=0)
    assert c.get("https://e.org/x").status == 0
    assert c.failures == 1 and list(tmp_path.iterdir()) == []


# kutt's real result from 7 Dec 2026: 14 checks, published score 3.5
KUTT = {
    "Binary-Artifacts": 10, "Branch-Protection": 0, "CII-Best-Practices": 0, "Code-Review": 2,
    "Dangerous-Workflow": 10, "Fuzzing": 0, "License": 10, "Maintained": 1, "Packaging": 10,
    "Pinned-Dependencies": 0, "SAST": 0, "Security-Policy": 0, "Signed-Releases": -1, "Token-Permissions": 0,
}


def test_aggregate_reproduces_a_published_score():
    assert set(KUTT) == fair.COMMON
    assert fair.aggregate(KUTT) == 3.5
    assert fair.check_weights([("kutt", 3.5, KUTT), ("wrong", 5.0, KUTT)]) == ["wrong"]


def test_extra_checks_move_the_score_but_not_the_comparable_one():
    local = {**KUTT, "Contributors": 10, "Dependency-Update-Tool": 10, "CI-Tests": 10, "Vulnerabilities": 10}
    assert fair.aggregate(local) == 4.8
    assert fair.aggregate(local, fair.COMMON) == 3.5


def test_a_check_without_a_result_is_not_a_zero():
    assert fair.aggregate({"License": 10, "Fuzzing": -1}) == 10
    assert fair.aggregate({"Fuzzing": -1}) is None


def test_an_unknown_check_is_reported():
    assert fair.check_weights([("new", 3.5, {**KUTT, "Brand-New-Check": 5})]) == ["new"]


def test_app_is_compared_on_the_common_checks(tmp_path):
    def result(score):
        return 200, {"score": 9.9, "date": "2026-12-01", "checks": [{"name": "License", "score": score}]}

    (tmp_path / "me__one.json").write_text(json.dumps({
        "score": 9.0, "date": "2026-12-23T00:00:00Z", "scorecard": {"version": "v5.7.0"},
        "checks": [{"name": "License", "score": 6}, {"name": "Vulnerabilities", "score": 10}]}))
    client = FakeClient({
        f"{DD}/systems/npm/packages/a/versions/1.2.0": _version("weak/a"),
        f"{DD}/systems/npm/packages/%40s%2Fp/versions/3.0.0": _version("strong/p"),
        f"{SC}/github.com/weak/a": result(4),
        f"{SC}/github.com/strong/p": result(8),
    }, {"lodash": ["GHSA-control"]})
    app = apps.App("me/one", "x", lockfiles.parse("package-lock.json", NPM_LOCK),
                   sources.Scorecard(None, None, "none", [], []))
    packages = apps.study(client, [app])["packages"]
    own = fair.load_own(tmp_path)

    got = apps.compare_app(app, packages, own["me/one"], 5.0)

    assert (got["own"], got["own_reported"]) == (6.0, 9.0)
    assert (got["scored"], got["below_own"], got["two_or_more_below_own"], got["weak"]) == (2, 1, 1, 1)
    assert got["median"] == 6.0
    assert apps.compare_app(app, packages, None, 5.0) is None


def _moved_client(moves):
    """uvicorn's real case: its current repository has no Scorecard, its old one does."""
    packages = f"{DD}/systems/pypi/packages/uvicorn"
    return FakeClient({
        packages: (200, {"versions": [
            {"versionKey": {"version": "0.9"}, "publishedAt": "2020-01-01T00:00:00Z"},
            {"versionKey": {"version": "0.54"}, "publishedAt": "2026-09-25T00:00:00Z"},
        ]}),
        f"{packages}/versions/0.54": _version("Kludex/uvicorn"),
        f"{packages}/versions/0.9": _version("encode/uvicorn"),
        f"{SC}/github.com/encode/uvicorn": (200, {"score": 7.3, "date": "2026-12-28", "checks": []}),
    }, {}, moves)


def test_score_is_found_under_the_name_before_a_move():
    client = _moved_client({"https://github.com/encode/uvicorn": "https://github.com/Kludex/uvicorn"})
    sc = sources.package_scorecard(client, "uvicorn", "pypi", "github.com/Kludex/uvicorn")
    assert (sc.score, sc.repo) == (7.3, "github.com/encode/uvicorn")
    assert sc.gaps[-1] == "scored under its old name, github.com/encode/uvicorn"


def test_an_old_name_that_no_longer_redirects_is_not_used():
    sc = sources.package_scorecard(_moved_client({}), "uvicorn", "pypi", "github.com/Kludex/uvicorn")
    assert sc.score is None
    assert "doesn't redirect" in sc.gaps[-1]


def test_old_names_are_only_looked_up_without_a_score():
    client = FakeClient({f"{SC}/github.com/o/r": (200, {"score": 5.0, "date": "2026-12-01", "checks": []})}, {})
    client.final_url = None  # calling it would fail
    assert sources.package_scorecard(client, "p", "pypi", "github.com/o/r").repo == "github.com/o/r"


def test_earlier_repos_samples_the_whole_history():
    url = f"{DD}/systems/npm/packages/p"
    answers = {url: (200, {"versions": [
        {"versionKey": {"version": str(i)}, "publishedAt": f"2026-01-{i:02}T00:00:00Z"} for i in range(1, 31)]})}
    answers |= {f"{url}/versions/{i}": _version(f"o/r{i}") for i in range(1, 31)}
    found = list(sources.earlier_repos(FakeClient(answers, {}), "p", "npm", "github.com/o/r30", releases=4))
    assert found == ["github.com/o/r21", "github.com/o/r11", "github.com/o/r1"]


def test_final_url_follows_redirects_and_is_cached(tmp_path, monkeypatch):
    class Answer:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def geturl(self):
            return "https://github.com/new/r"

    monkeypatch.setattr(http.urllib.request, "urlopen", lambda *a, **k: Answer())
    assert http.Client(tmp_path, delay=0).final_url("https://github.com/old/r") == "https://github.com/new/r"
    offline = http.Client(tmp_path, offline=True)
    assert offline.final_url("https://github.com/old/r") == "https://github.com/new/r"
    assert offline.final_url("https://github.com/other/r") is None


def test_an_old_name_is_shared_by_packages_from_the_same_repository():
    both, old = _version("new/r"), f"{DD}/systems/npm/packages/a"
    client = FakeClient({
        f"{DD}/systems/npm/packages/a/versions/1.2.0": both,
        f"{DD}/systems/npm/packages/%40s%2Fp/versions/3.0.0": both,
        old: (200, {"versions": [{"versionKey": {"version": "0.1"}, "publishedAt": "2020-01-01T00:00:00Z"}]}),
        f"{old}/versions/0.1": _version("old/r"),
        f"{SC}/github.com/old/r": (200, {"score": 3.8, "date": "2026-11-09", "checks": []}),
    }, {"lodash": ["GHSA-control"]}, {"https://github.com/old/r": "https://github.com/new/r"})
    lock = lockfiles.parse("package-lock.json", NPM_LOCK)
    own = sources.Scorecard(6.0, "2026-12-01", "scorecard-api", [], [])
    found = apps.study(client, [apps.App("me/one", "x", lock, own)])["packages"]
    assert found[("npm", "a", "1.2.0")].sc.repo == "github.com/old/r"
    assert found[("npm", "@s/p", "3.0.0")].score == 3.8
