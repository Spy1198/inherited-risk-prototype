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

APPS = json.loads((ROOT / "out-apps/summary.json").read_text())["apps"]
with (ROOT / "out-apps/packages.csv").open(newline="") as f:
    FINDINGS = report.findings(APPS, list(csv.DictReader(f)))
README = " ".join((ROOT / "README.md").read_text().split())


@pytest.mark.parametrize("name", FINDINGS)
def test_the_readme_quotes_the_current_number(name):
    assert FINDINGS[name] in README


def test_table_and_chart_are_up_to_date():
    assert (ROOT / "out-apps/table.md").read_text() == report.markdown_table(APPS)
    assert (ROOT / "out-apps/chart.svg").read_text() == report.chart(APPS)
