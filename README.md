# inherited-risk-prototype

A small, tested pipeline that asks one question about one project:
**does a repository with a decent OpenSSF Scorecard score inherit risk from
weaker or vulnerable dependencies?**

It takes a Python project's dependencies, resolves the full tree with
[deps.dev](https://deps.dev), finds each package's source repository, and joins
in its [Scorecard](https://scorecard.dev) result and its [OSV](https://osv.dev)
vulnerabilities. The output is one CSV row per package, plus a list of every
gap in the data.

I built it as groundwork for the OpenSSF BEAR mentorship
"Measuring Inherited Supply Chain Risk Across Open Source Ecosystems", on my own
project, [Scouter](https://github.com/Spy1198/Scouter), so I could check every
row by hand. One project is not a study; see "What this is not".

## Run it

Python 3.11+, standard library only (pytest and ruff for development).

```bash
python -m inherited_risk.pipeline \
    --requirements path/to/requirements-bot.txt \
    --unpinned requests@README.md --unpinned beautifulsoup4@README.md \
    --unpinned lxml@README.md --unpinned openpyxl@README.md \
    --unpinned pillow@imported-not-declared \
    --out out --cache cache
python -m pytest -q tests        # 13 offline tests
```

- One request at a time, 1 s apart, with a User-Agent that says what it is.
- Every 200 and 404 is cached in `cache/`, so `--offline` replays a run exactly
  (this repo's `out/` replays with 0 live requests). A 429, a 5xx or a network
  error is **not** cached, so a later run retries it.

## Results for Scouter (16 Dec 2026)

Roots: `discord.py[speed]==2.7.1` from `requirements-bot.txt`; `requests`,
`beautifulsoup4`, `lxml`, `openpyxl` from the README's unpinned `pip install`
line; and `pillow`, which the code imports (`sheet_render.py`) but nothing declares.
**22 packages**: 6 direct, 16 transitive, up to depth 3.
Full table: `out/dependencies.csv`; gaps: `out/summary.json`.

**Scouter scored 6.3 on Scorecard; its Discord library, discord.py, scores
3.7** (Scorecard API, scan of 30 Nov 2026), with 7 checks at 0–3:
Branch-Protection, CII-Best-Practices, Fuzzing, Pinned-Dependencies, SAST,
Security-Policy and Token-Permissions. (Scouter's 6.3 is from my own earlier
run; it isn't in the public Scorecard API and this pipeline didn't fetch it.)
So on this one project the answer to the BEAR question is yes, by Scorecard
score.

| Weak if Scorecard below | Packages | Which |
|---|---|---|
| 4 or 5 | 1 | discord.py |
| 6 (or Scouter's own 6.3) | 2 | discord.py, lxml (5.7) |
| 7 | 10 | + pillow, aiohttp, certifi, soupsieve and four aio-libs packages |

The answer depends heavily on the threshold: 1 package at < 5, 10 at < 7.
This is the mentorship's "Thresholds" question, live.

- **Known vulnerabilities: none.** OSV returns 0 advisories for all 22 versions,
  and deps.dev's `advisoryKeys` agrees. Control: the same query for
  `requests==2.25.0` returns 8 advisories, so the query works. But 5 of 6 direct
  dependencies are unpinned, so these are the *latest* versions, not
  necessarily what Scouter runs. A real install could differ.
- **Most common low checks** across the 16 scored repositories:
  CII-Best-Practices (12), Branch-Protection (9), Pinned-Dependencies (9),
  Token-Permissions (8), Code-Review (7).
- **Shared weak point:** 7 of the 16 transitive packages come from one GitHub
  org, aio-libs (aiohttp and six packages it pulls in), all from discord.py.
  Five score 6.4–6.8 with the same low checks (Branch-Protection,
  CII-Best-Practices, …); two have no Scorecard result.

## Data gaps (all kept in the output, none hidden)

- **6 of 22 packages (27%) have no Scorecard result**, and the pipeline marks
  them `unknown`, never safe (a package with no OSV answer is `unknown` too):
  - beautifulsoup4, openpyxl, et-xmlfile: deps.dev records no source repository,
    only a homepage (crummy.com, readthedocs.io, heptapod.net), so there is no
    GitHub repo for Scorecard to look up;
  - audioop-lts, aiohappyeyeballs, propcache: on GitHub, but the Scorecard API
    returns 404 and deps.dev holds no Scorecard result for them either.
- **Repository-name case matters.** deps.dev's project ids are lower-case
  (`github.com/rapptz/discord.py`); the Scorecard API returns 404 for that and
  200 for `Rapptz/discord.py`. The pipeline prefers deps.dev's `SOURCE_REPO`
  link, which keeps the case, and then tries lower case.
- **Stale fallback.** certifi has no Scorecard API result, so its 6.3 comes from
  deps.dev's copy dated 24 Aug 2026, almost 4 months older than the others. The
  CSV records the source and date of every score. (deps.dev also had
  discord.py at 4.3 from 24 Aug; the API's 30 Nov scan says 3.7.)
- **Extras and markers.** deps.dev resolves `discord.py` without the `[speed]`
  extra, so its packages are missing, and it ignores environment markers:
  `audioop-lts` is only needed on Python ≥ 3.13 but appears anyway.
- **Unpinned versions** are assumed to be deps.dev's default (latest) version,
  and each one is listed in `run_gaps`. A range (`>=5`, `==1.*`) is treated the
  same way, so the version used may not even satisfy it.
- **Names.** The pipeline sends PEP 503 names (`discord-py`). OSV accepts them:
  `Flask-Cors`, `flask-cors` and `flask_cors` 3.0.8 each return the same 12
  advisories.
- **Scouter itself is not in the public Scorecard API** (404). Its 6.3 is from my
  own run, not something this pipeline fetched.

## What this is not

One small project with 22 dependencies. No claim about ecosystems, and no
judgement of any maintainer: a low Scorecard check often means a solo
maintainer without branch-protection reviewers, not an unsafe package.
The mentorship work would add a fair sample, GUAC for the graph, Syft SBOMs
instead of deps.dev resolution alone, and more ecosystems.

## Layout

| Path | What |
|---|---|
| `inherited_risk/http.py` | Cached, rate-limited client |
| `inherited_risk/sources.py` | deps.dev, Scorecard and OSV readers; each returns data plus "gaps" |
| `inherited_risk/pipeline.py` | Roots → graph → repo → Scorecard → OSV → CSV |
| `tests/test_pipeline.py` | Offline tests with a fake client |
| `cache/` | Raw API answers from the 16 Dec run, for `--offline` replay |
| `LANDSCAPE.md` | What exists for the BEAR mentorship (repo, issues, open questions) |

Apache-2.0.
