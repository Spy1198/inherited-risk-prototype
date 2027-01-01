# inherited-risk-prototype

**Do well-run open source projects depend on weaker ones?** This repo measures
that for 30 applications people actually run, such as Nextcloud, Open WebUI and
Node-RED. It joins [OpenSSF Scorecard](https://scorecard.dev) scores,
[deps.dev](https://deps.dev) and [OSV](https://osv.dev) vulnerabilities, using
the exact versions in each app's lockfile.

I built it as groundwork for the OpenSSF BEAR mentorship "Measuring Inherited
Supply Chain Risk Across Open Source Ecosystems", with Claude Code's help on the
code and this write-up.

## Results for 30 apps (24 Dec 2026, corrected 2 Jan 2027)

15 Python and 15 npm apps, with 1,432 direct dependencies between them.
A package that several apps use is counted once for each app.

![Each app's own Scorecard score next to the median score of its direct dependencies](out-apps/chart.svg)

**1. Usually yes.** 19 of the 30 apps score higher than their median direct
dependency. 669 of 1,241 (54%) scored dependencies are below the app that uses
them.

**2. A good score of its own is only partly reassuring.** Below 5 is this repo's
line for "weak". Apps scoring 6 or more have fewer weak dependencies, but still
161 of 451 (36%). For the other apps it is 383 of 790 (48%).

**3. npm dependencies score lower here than Python ones.** 311 of 587 (53%) are
below 5, against 233 of 654 (36%) for Python. Counting each package version only
once gives nearly the same result: 54% and 38%.

**4. Most packages with known vulnerabilities are indirect.** 357 runtime
packages have an OSV advisory (285 if each version is counted once), and 279 (78%)
of the 357 come in through another package. 5 apps have none.
An advisory means that version is affected, not that the app can be attacked.

**5. Part of the picture is missing.** 191 (13%) of the direct dependencies
have no Scorecard result. They are reported as unknown, never as safe.

Overall, 544 of 1,241 (44%) scored dependencies are below 5. Every app is in
[`out-apps/table.md`](out-apps/table.md), and every package, with its gaps, is in
[`out-apps/packages.csv`](out-apps/packages.csv).

### What was corrected on 2 January 2027

[YajatGupta07](https://github.com/YajatGupta07) checked the 285 dependencies that
had no Scorecard result and
[found scores for 88 of them](https://github.com/ossf/wg-bear/issues/133#issuecomment-8287605273).
That led to three fixes:

- **Moved repositories.** The API often keeps a score under a repository's old name:
  `fastapi/fastapi` gives 404, `tiangolo/fastapi` gives 6.9. After a 404, the code now
  looks for old names in earlier releases. It only uses one that GitHub still redirects
  to the current repository. `scorecard_repo` in `packages.csv` shows the name used.
- **Sponsors pages.** deps.dev sometimes gives a `github.com/sponsors/` page as the
  source repository. Those are now skipped.
- **Wrong 404s.** In December the API answered 404 for some repositories that do have a
  score, and this repo saved those answers. All 404s were asked for again, and
  14 repositories that used an older copy from deps.dev now have their API score.

94 more dependencies have a score now. The main results hold: 44% are below 5, as before.
One app, wger, is no longer above its median dependency, so finding 1 went from 20
apps to 19.

### BEAR's other two questions (30 Dec 2026, numbers updated 2 Jan 2027)

The findings above are about risk a project inherits. The same data also covers
the other two questions the mentorship asks.

**Which security gaps are common?** This table counts each direct dependency's
repository once and shows how many score 0. It lists the checks that gave a result
for at least 90% of them. All 14 are in [`out-apps/checks.md`](out-apps/checks.md).

| Check | Python | npm |
|---|---|---|
| CII-Best-Practices | 94% of 380 | 96% of 417 |
| Fuzzing | 75% of 380 | 96% of 416 |
| SAST | 74% of 363 | 78% of 397 |
| Security-Policy | 55% of 380 | 55% of 417 |
| Maintained | 27% of 380 | 48% of 417 |
| Code-Review | 22% of 379 | 29% of 411 |
| License | 1% of 380 | 5% of 417 |
| Binary-Artifacts | 1% of 380 | 0% of 417 |

The biggest differences are upkeep and fuzzing, which is part of why npm scores
lower in finding 3. A 0 on `Maintained` can also mean a small package that is
simply finished.

**Do many apps share the same weak spots?** Yes, but mostly indirectly. Only
2 weak repositories are a direct dependency of five or more apps. Counting
everything the apps install, 37 weak repositories reach five or more apps. One
small npm package is a direct dependency of 2 apps, but 12 of the 15 npm apps
install it. The 37 is a minimum, because an indirect package only has a score here
if some app also uses it directly.

### Comparing scores fairly

A Scorecard run on your own computer covers 18 checks, but the public results
usually contain 14. Comparing the two totals directly would be wrong. So the app
and its dependencies are both recalculated from the same 14 checks
(`inherited_risk/fair.py`). As a check, the same formula reproduces all 796
published scores it was tried on.

### Limits

- **The apps were picked by hand**, so this describes these 30 apps, not Python,
  npm or open source as a whole. The first 10 were chosen on 23 December and the
  other 20 a day later, after I had seen the first results but before looking up
  the new apps. The rules are in `apps.json`.
- Only the lockfile in the repository's root folder is read. An app with a Python
  back end and an npm front end is counted for one of them.
- Scorecard measures how a repository is run, not how safe its code is. A low score
  is often a volunteer without time for reviews. It is not a judgement of anyone.
- Indirect dependencies are checked for vulnerabilities but not scored.
- Packages installed from git or a URL are skipped and listed as gaps.

### Related work

Applicants for the same mentorship have posted other pilot analyses in
[ossf/wg-bear](https://github.com/ossf/wg-bear/issues), mostly starting from popular
packages. This one starts from applications, uses their exact locked versions, and
compares scores on the same checks. Two of them answer the last two questions for
packages: [#106](https://github.com/ossf/wg-bear/issues/106) on the checks that fail
most, and [#73](https://github.com/ossf/wg-bear/issues/73) on how stopping at direct
dependencies hides shared weak spots. The results here point the same way.

### Run it

Python 3.11+, standard library only (pytest and ruff for development).

```bash
python -m inherited_risk.apps    # downloads the 30 lockfiles; other answers come from cache-apps/
python report.py                 # prints the numbers above, writes the table and the chart
python -m pytest -q tests        # offline
```

`score_apps.py` measures the apps' own scores. It needs Docker and a GitHub token,
and its results are already in `app-scorecards/`.

- One request at a time, 1 s apart, with a User-Agent that says what it is.
- Every 200 and 404 is cached. A 429, a 5xx or a network error is **not**, so a
  later run retries it.

## The first test: my own project, Scouter (16 Dec 2026)

Before the 30 apps, I ran an earlier version on my own project,
[Scouter](https://github.com/Spy1198/Scouter), so I could check every row by hand.
It resolves the dependency tree with deps.dev instead of a lockfile.

```bash
python -m inherited_risk.pipeline \
    --requirements path/to/requirements-bot.txt \
    --unpinned requests@README.md --unpinned beautifulsoup4@README.md \
    --unpinned lxml@README.md --unpinned openpyxl@README.md \
    --unpinned pillow@imported-not-declared \
    --out out --cache cache
```

`--offline` replays that run from `cache/` with 0 live requests.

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

### Data gaps (all kept in the output, none hidden)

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

## What comes next

The mentorship work would add a fair sample, GUAC for the graph, Syft SBOMs, and
more ecosystems.

## Layout

| Path | What |
|---|---|
| `inherited_risk/http.py` | Cached, rate-limited client |
| `inherited_risk/sources.py` | deps.dev, Scorecard and OSV readers; each returns data plus "gaps" |
| `inherited_risk/apps.py` | The 30-app study: lockfiles → packages → Scorecard → OSV |
| `inherited_risk/lockfiles.py` | Reads `uv.lock` and `package-lock.json` |
| `inherited_risk/fair.py` | Recalculates scores on the 14 shared checks |
| `score_apps.py`, `report.py` | The apps' own scores; the README's numbers and chart |
| `inherited_risk/pipeline.py` | Roots → graph → repo → Scorecard → OSV → CSV |
| `tests/` | Offline tests with a fake client |
| `out-apps/` | The 30-app results: every package, the tables and the chart |
| `cache/`, `cache-apps/` | Raw API answers from the two runs |
| `LANDSCAPE.md` | What exists for the BEAR mentorship (repo, issues, open questions) |

Apache-2.0.
