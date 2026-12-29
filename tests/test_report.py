# SPDX-License-Identifier: Apache-2.0
"""The README, the table and the chart must match the saved data."""

import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import report  # noqa: E402
from inherited_risk.http import Client  # noqa: E402

APPS = json.loads((ROOT / "out-apps/summary.json").read_text())["apps"]
with (ROOT / "out-apps/packages.csv").open(newline="") as f:
    PACKAGES = list(csv.DictReader(f))
FINDINGS = report.findings(APPS, PACKAGES)
README = " ".join((ROOT / "README.md").read_text().split())


@pytest.mark.parametrize("name", FINDINGS)
def test_the_readme_quotes_the_current_number(name):
    assert FINDINGS[name] in README


def test_table_and_chart_are_up_to_date():
    assert (ROOT / "out-apps/table.md").read_text() == report.markdown_table(APPS)
    assert (ROOT / "out-apps/chart.svg").read_text() == report.chart(APPS)


def test_check_tables_are_up_to_date():
    results = report.check_results(PACKAGES, Client(ROOT / "cache-apps", offline=True))
    assert (ROOT / "out-apps/checks.md").read_text() == report.checks_table(results)
    assert report.checks_table(results, min_known=0.9) in (ROOT / "README.md").read_text()


def row(app, package, version, relation="direct", repo="", score="", system="npm"):
    return {"app": app, "system": system, "package": package, "version": version, "relation": relation,
            "source_repo": repo, "scorecard_score": score}


def test_shared_weak_counts_direct_and_indirect_use():
    direct, shipped = report.shared_weak([
        row("a", "tiny", "1.0", repo="github.com/X/Tiny", score="2.0"),
        row("b", "tiny", "0.9", "transitive"),
        row("b", "good", "1.0", repo="github.com/x/good", score="8.0"),
        row("c", "tiny", "1.0", "transitive", system="pypi"),
    ])
    assert direct == {"npm:github.com/x/tiny": {"a"}}
    assert shipped == {"npm:github.com/x/tiny": {"a", "b"}}  # not c: a Python package of the same name


def test_shared_weak_does_not_guess_between_two_repositories():
    _, shipped = report.shared_weak([
        row("a", "moved", "1.0", repo="github.com/x/old", score="2.0"),
        row("a", "moved", "2.0", repo="github.com/x/new", score="3.0"),
        row("b", "moved", "1.0", "transitive"),
        row("c", "moved", "1.5", "transitive"),
    ])
    assert shipped == {"npm:github.com/x/old": {"a", "b"}, "npm:github.com/x/new": {"a"}}


def test_check_table_leaves_out_checks_without_a_result():
    results = {"pypi": [{"Fuzzing": 0, "Maintained": 0}, {"Fuzzing": 10, "Maintained": -1}],
               "npm": [{"Fuzzing": 0, "Maintained": 10}, {"Fuzzing": 0, "Maintained": 10}]}
    head = "| Check | Python | npm |\n|---|---|---|\n"
    fuzzing = "| Fuzzing | 50% of 2 | 100% of 2 |\n"
    assert report.checks_table(results) == head + fuzzing + "| Maintained | 100% of 1 | 0% of 2 |\n"
    assert report.checks_table(results, min_known=0.9) == head + fuzzing
