# SPDX-License-Identifier: Apache-2.0
"""Work out the README's numbers and draw its chart from out-apps/.

    python report.py

Reads out-apps/summary.json and out-apps/packages.csv, prints the findings,
and writes out-apps/table.md and out-apps/chart.svg. No network.
"""

import csv
import json
from html import escape
from pathlib import Path

OUT = Path("out-apps")
NAMES = {"pypi": "Python", "npm": "npm"}


def percent(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%"


def weak_share(apps: list[dict]) -> str:
    """How many scored direct dependencies are below 5, over all these apps."""
    weak = sum(a["comparison"]["weak"] for a in apps)
    scored = sum(a["comparison"]["scored"] for a in apps)
    return f"{weak} of {scored:,} ({percent(weak, scored)})"


def findings(apps: list[dict], packages: list[dict]) -> dict[str, str]:
    """Every number the README quotes, as the text it is quoted with."""
    def total(key: str) -> int:
        return sum(a[key] for a in apps)

    compared = [a["comparison"] for a in apps]
    scored = sum(c["scored"] for c in compared)
    below = sum(c["below_own"] for c in compared)
    flagged = {(p["system"], p["package"], p["version"]) for p in packages if p["advisories"]}
    out = {
        "direct dependencies": f"{total('direct'):,}",
        "with a score": f"{scored:,}",
        "without a Scorecard": f"{total('direct_no_scorecard')} "
                               f"({percent(total('direct_no_scorecard'), total('direct'))})",
        "score below 5": weak_share(apps),
        "score below their app": f"{below} of {scored:,} ({percent(below, scored)})",
        "apps scoring above their median dependency": str(sum(c["own"] > c["median"] for c in compared)),
        "below 5, apps scoring 6 or more": weak_share([a for a in apps if a["comparison"]["own"] >= 6]),
        "below 5, apps scoring under 6": weak_share([a for a in apps if a["comparison"]["own"] < 6]),
        "packages with advisories": str(total("runtime_with_advisories")),
        "packages with advisories, each version once": str(len(flagged)),
        "of those, indirect": f"{total('transitive_with_advisories')} "
                              f"({percent(total('transitive_with_advisories'), total('runtime_with_advisories'))})",
        "apps with no advisories": str(sum(a["runtime_with_advisories"] == 0 for a in apps)),
    }
    for system, name in NAMES.items():
        out[f"below 5, {name}"] = weak_share([a for a in apps if a["system"] == system])
        # A package that ten apps use counts ten times above. Here each version counts once.
        once = {(p["package"], p["version"]): float(p["scorecard_score"]) for p in packages
                if p["system"] == system and p["relation"] == "direct" and p["scorecard_score"]}
        out[f"below 5, {name}, each version once"] = percent(sum(s < 5 for s in once.values()), len(once))
    return out


def by_own_score(apps: list[dict]) -> list[dict]:
    return sorted(apps, key=lambda a: (-a["comparison"]["own"], a["app"].lower()))


def markdown_table(apps: list[dict]) -> str:
    out = ["| App | Kind | Own score | Median dependency | Dependencies below the app | Below 5 | No Scorecard "
           "| Runtime packages | With advisories |", "|---|---|---|---|---|---|---|---|---|"]
    for a in by_own_score(apps):
        c = a["comparison"]
        out.append(f"| {a['app']} | {NAMES[a['system']]} | {c['own']} | {c['median']:g} | {c['below_own']} of "
                   f"{c['scored']} | {c['weak']} | {a['direct_no_scorecard']} | {a['runtime_packages']} "
                   f"| {a['runtime_with_advisories']} |")
    return "\n".join(out) + "\n"


def chart(apps: list[dict]) -> str:
    """One row per app: its own score and its median dependency's, joined by a line."""
    low, high, row, top, plot = 3, 9, 26, 104, 250
    own_color, dep_color, ink, soft, grid = "#257de0", "#f47230", "#191919", "#666666", "#e4e4e4"
    groups = {s: by_own_score([a for a in apps if a["system"] == s]) for s in NAMES}
    height = top + row * max(len(g) for g in groups.values()) + 40
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 {height}" font-family="Helvetica, Arial, '
           f'sans-serif" font-size="13" fill="{ink}" role="img" '
           'aria-label="Scorecard score of each app next to the median score of its direct dependencies">',
           f'<rect width="860" height="{height}" fill="#ffffff"/>',
           '<text x="16" y="26" font-size="17" font-weight="bold">'
           "Most apps score higher than their typical dependency</text>",
           f'<text x="16" y="47" fill="{soft}">OpenSSF Scorecard score out of 10, on the same 14 checks</text>',
           f'<circle cx="480" cy="42" r="5.5" fill="{own_color}"/><text x="491" y="47">the app itself</text>',
           f'<circle cx="596" cy="42" r="5.5" fill="{dep_color}"/>'
           '<text x="607" y="47">its median direct dependency</text>']
    for column, (system, group) in enumerate(groups.items()):
        left = 150 + column * 430

        def x(score: float, left: int = left) -> float:
            return round(left + (score - low) / (high - low) * plot, 1)

        bottom = top + row * len(group) - 6
        out.append(f'<text x="{left}" y="80" font-weight="bold">{NAMES[system]}</text>')
        for tick in range(low, high + 1):
            out.append(f'<line x1="{x(tick)}" y1="90" x2="{x(tick)}" y2="{bottom}" stroke="{grid}"/>')
            out.append(f'<text x="{x(tick)}" y="{bottom + 18}" text-anchor="middle" fill="{soft}">{tick}</text>')
        for i, app in enumerate(group):
            c, y = app["comparison"], top + row * i
            name = escape(app["app"].split("/")[1] if app["app"] != "nextcloud/server" else "nextcloud")
            out.append(f'<text x="{left - 12}" y="{y + 4}" text-anchor="end">{name}</text>')
            out.append(f'<line x1="{x(c["own"])}" y1="{y}" x2="{x(c["median"])}" y2="{y}" stroke="#b8b8b8" '
                       'stroke-width="2"/>')
            for score, color in ((c["median"], dep_color), (c["own"], own_color)):
                out.append(f'<circle cx="{x(score)}" cy="{y}" r="5.5" fill="{color}" stroke="#ffffff" '
                           'stroke-width="1.5"/>')
    return "\n".join([*out, "</svg>"]) + "\n"


def main() -> None:
    apps = json.loads((OUT / "summary.json").read_text())["apps"]
    with (OUT / "packages.csv").open(newline="") as f:
        packages = list(csv.DictReader(f))
    missing = [a["app"] for a in apps if not a["comparison"]]
    if missing:
        raise SystemExit(f"No own score for {', '.join(missing)}. Run score_apps.py, then inherited_risk.apps again.")
    for name, value in findings(apps, packages).items():
        print(f"{name}: {value}")
    (OUT / "table.md").write_text(markdown_table(apps))
    (OUT / "chart.svg").write_text(chart(apps))


if __name__ == "__main__":
    main()
