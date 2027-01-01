# SPDX-License-Identifier: Apache-2.0
"""Offline tests: no network. A fake client answers from a dict of URLs."""

from __future__ import annotations

import csv
import json
import urllib.error

import pytest

from inherited_risk import http, pipeline, sources
from inherited_risk.http import Response

DD = sources.DEPSDEV
SC = sources.SCORECARD


class FakeClient:
    def __init__(self, get: dict[str, tuple[int, object]], osv: dict | None = None):
        self._get = get
        self._osv = osv or {"results": []}
        self.seen: list[str] = []
        self.live_requests = 0

    def get(self, url):
        self.seen.append(url)
        status, body = self._get.get(url, (404, None))
        return Response(status, body)

    def post(self, url, payload):
        self.seen.append(url)
        return Response(200, self._osv)


def test_parse_requirements_keeps_pins_and_extras_and_skips_options():
    text = (
        "# comment\ndiscord.py[speed]==2.7.1\n-r other.txt\nrequests\n\nlxml>=5 ; python_version>'3'\n"
        "attrs===26.1.0\nidna==3.*\n"
    )
    roots = pipeline.parse_requirements(text, "req.txt")
    assert [(r.name, r.version, r.extras) for r in roots] == [
        ("discord.py", "2.7.1", "speed"),
        ("requests", None, ""),
        ("lxml", None, ""),  # a range is not a pin
        ("attrs", "26.1.0", ""),  # === is an exact pin
        ("idna", None, ""),  # a wildcard is a range
    ]


def test_normalize_follows_pep_503():
    assert pipeline.normalize("Discord.py") == "discord-py"
    assert pipeline.normalize("typing_extensions") == "typing-extensions"


def test_depths_are_shortest_paths_from_the_root():
    g = sources.Graph("r", [sources.Node(n, "1", "") for n in "abcd"], [(0, 1), (1, 2), (0, 2), (2, 3)])
    assert sources.depths(g) == {0: 0, 1: 1, 2: 1, 3: 2}


def test_scorecard_retries_lowercase_then_falls_back_to_depsdev():
    client = FakeClient({
        f"{DD}/projects/github.com%2Fowner%2Frepo": (200, {"scorecard": {
            "overallScore": 4.1, "date": "2026-08-24T00:00:00Z",
            "checks": [{"name": "Maintained", "score": 0}, {"name": "License", "score": 10}],
        }}),
    })
    sc = sources.scorecard(client, "github.com/Owner/Repo")
    assert (sc.score, sc.date, sc.source, sc.low_checks) == (4.1, "2026-08-24", "deps.dev", ["Maintained"])
    assert client.seen[:2] == [f"{SC}/github.com/Owner/Repo", f"{SC}/github.com/owner/repo"]


def test_scorecard_api_result_is_preferred():
    client = FakeClient({f"{SC}/github.com/Owner/Repo": (200, {
        "score": 3.7, "date": "2026-11-30", "checks": [{"name": "Fuzzing", "score": 0}, {"name": "X", "score": -1}],
    })})
    sc = sources.scorecard(client, "github.com/Owner/Repo")
    assert (sc.score, sc.source, sc.low_checks) == (3.7, "scorecard-api", ["Fuzzing"])  # -1 (not run) is not "low"


def test_source_repo_link_keeps_case_and_beats_related_project():
    client = FakeClient({f"{DD}/systems/pypi/packages/p/versions/1": (200, {
        "links": [{"label": "SOURCE_REPO", "url": "https://github.com/Owner/Repo.git"}],
        "relatedProjects": [{"relationType": "SOURCE_REPO", "projectKey": {"id": "github.com/owner/repo"}}],
        "advisoryKeys": [{"id": "GHSA-x"}],
    })})
    info = sources.version_info(client, "p", "1")
    assert (info.repo, info.repo_from, info.advisories) == ("github.com/Owner/Repo", "link", ["GHSA-x"])


def test_sponsors_page_is_not_a_source_repo():
    # deps.dev's answer for uvicorn 0.54.0, shortened
    body = {
        "links": [{"label": "SOURCE_REPO", "url": "https://github.com/sponsors/Kludex"}],
        "attestations": [{"verified": True, "sourceRepository": "https://github.com/Kludex/uvicorn"}],
        "relatedProjects": [
            {"relationType": "SOURCE_REPO", "projectKey": {"id": "github.com/sponsors/kludex"}},
            {"relationType": "SOURCE_REPO", "projectKey": {"id": "github.com/kludex/uvicorn"}},
        ],
    }
    url = f"{DD}/systems/pypi/packages/uvicorn/versions/0.54.0"
    info = sources.version_info(FakeClient({url: (200, body)}), "uvicorn", "0.54.0")
    assert (info.repo, info.repo_from) == ("github.com/Kludex/uvicorn", "attestation")
    del body["attestations"]
    info = sources.version_info(FakeClient({url: (200, body)}), "uvicorn", "0.54.0")
    assert (info.repo, info.repo_from) == ("github.com/kludex/uvicorn", "related")


def test_missing_scorecard_is_unknown_not_safe():
    row = pipeline.Row("p", "1", sc=sources.Scorecard(None, None, "none", [], []), osv_checked=True)
    assert pipeline.is_weak(row, 5.0) == "unknown: no Scorecard"
    row.osv_ids = ["PYSEC-1"]
    assert pipeline.is_weak(row, 5.0) == "yes: known vulnerability"


def test_missing_osv_answer_is_unknown_not_safe():
    row = pipeline.Row("p", "1", sc=sources.Scorecard(9.0, "2026-12-01", "scorecard-api", [], []))
    assert pipeline.is_weak(row, 5.0) == "unknown: no OSV answer"
    row.osv_checked = True
    assert pipeline.is_weak(row, 5.0) == "no"


def test_depsdev_advisory_counts_as_known_vulnerability():
    row = pipeline.Row("p", "1", sc=sources.Scorecard(9.0, None, "scorecard-api", [], []), osv_checked=True)
    row.advisories = ["GHSA-x"]
    assert pipeline.is_weak(row, 5.0) == "yes: known vulnerability"


def _graph_fixture():
    get = {
        f"{DD}/systems/pypi/packages/app/versions/1.0:dependencies": (200, {
            "nodes": [
                {"versionKey": {"name": "app", "version": "1.0"}, "relation": "SELF"},
                {"versionKey": {"name": "Weak_Lib", "version": "2.0"}, "relation": "DIRECT"},
                {"versionKey": {"name": "deep", "version": "3.0"}, "relation": "INDIRECT"},
            ],
            "edges": [{"fromNode": 0, "toNode": 1}, {"fromNode": 1, "toNode": 2}],
        }),
        f"{DD}/systems/pypi/packages/app/versions/1.0": (200, {"links": [
            {"label": "SOURCE_REPO", "url": "https://github.com/me/app"}]}),
        f"{DD}/systems/pypi/packages/weak-lib/versions/2.0": (200, {"links": [
            {"label": "SOURCE_REPO", "url": "https://github.com/them/weak"}]}),
        f"{DD}/systems/pypi/packages/deep/versions/3.0": (200, {"links": [
            {"label": "HOMEPAGE", "url": "https://example.org/deep"}]}),
        f"{SC}/github.com/me/app": (200, {"score": 8.0, "date": "2026-12-01", "checks": []}),
        f"{SC}/github.com/them/weak": (200, {"score": 2.5, "date": "2026-12-01", "checks": []}),
    }
    osv = {"results": [{}, {"vulns": [{"id": "PYSEC-2"}]}, {}]}  # sorted keys: app, deep, weak-lib
    return FakeClient(get, osv)


def test_collect_joins_graph_scorecard_and_osv(tmp_path):
    rows, run_gaps = pipeline.collect(_graph_fixture(), [pipeline.Root("app", "1.0", "", "req.txt")])
    by = {r.package: r for r in rows}
    assert [(r.package, r.relation, r.depth) for r in rows] == [
        ("app", "direct", 1), ("weak-lib", "transitive", 2), ("deep", "transitive", 3)]
    assert by["weak-lib"].weak == "yes: Scorecard < 5"
    assert by["deep"].weak == "yes: known vulnerability"
    assert any("links: https://example.org/deep" in g for g in by["deep"].gaps)
    assert by["app"].weak == "no"

    pipeline.write_csv(rows, tmp_path / "d.csv")
    out = list(csv.DictReader((tmp_path / "d.csv").open()))
    assert list(out[0].keys()) == pipeline.COLUMNS
    assert out[2]["osv_ids"] == "PYSEC-2" and out[2]["scorecard_score"] == ""


def test_unpinned_root_records_the_assumed_version():
    client = FakeClient({f"{DD}/systems/pypi/packages/lib": (200, {"versions": [
        {"versionKey": {"version": "1"}, "isDefault": False},
        {"versionKey": {"version": "2"}, "isDefault": True}]})})
    _, run_gaps = pipeline.collect(client, [pipeline.Root("lib", None, "", "README.md")])
    assert "lib: unpinned in README.md; used deps.dev default version 2" in run_gaps


def test_http_cache_stores_404_but_not_5xx(tmp_path, monkeypatch):
    calls = []

    def fake_urlopen(req, timeout):
        calls.append(req.full_url)
        code = 503 if "flaky" in req.full_url else 404
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, None)

    monkeypatch.setattr(http.urllib.request, "urlopen", fake_urlopen)
    c = http.Client(tmp_path, delay=0)
    assert c.get("https://e.org/missing").status == 404
    assert c.get("https://e.org/missing").cached is True
    assert c.get("https://e.org/flaky").status == 503
    assert c.get("https://e.org/flaky").cached is False
    assert calls == ["https://e.org/missing", "https://e.org/flaky", "https://e.org/flaky"]
    assert len(list(tmp_path.iterdir())) == 1
    assert json.loads(next(tmp_path.iterdir()).read_text())["status"] == 404


def test_offline_client_never_touches_the_network(tmp_path, monkeypatch):
    monkeypatch.setattr(http.urllib.request, "urlopen", lambda *a, **k: pytest.fail("network used"))
    assert http.Client(tmp_path, offline=True).get("https://e.org/x").status == 0
