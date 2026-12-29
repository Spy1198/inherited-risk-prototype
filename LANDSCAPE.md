# BEAR mentorship: what exists (read on 16 Dec 2026)

Sources: the LFX Mentorship listing and the `ossf/wg-bear` GitHub repository,
including its issues and pull requests. All read only; nothing posted.

## Who and what

- **Repository:** [ossf/wg-bear](https://github.com/ossf/wg-bear), the OpenSSF
  BEAR working group (Belonging, Empowerment, Allyship, Representation; formerly
  the DEI working group).
- **Program:** LFX Mentorship "BEAR Mentorship Project: Measuring Inherited
  Supply Chain Risk Across Open Source Ecosystems", Winter 2027, about 175 hours.
  Applications close 17 Dec 2026. Mentors: Ejiro Oghenekome (@EjiroOS) and
  Sal Kimmich.
- The listing says most of the effort goes into **analysis rather than code**.

## The planned pipeline

Scorecard (repository practices) + Syft (SBOMs) + GUAC (dependency graph and
query layer) + OSV (known vulnerabilities).

## The three research questions

1. What security gaps are common?
2. How much risk is hidden in dependencies (inherited, not visible from the
   project's own score)?
3. Are there shared weak points that many projects depend on?

## Open design questions the listing names

- **Sampling:** which projects, and how to keep the sample fair.
- **Thresholds:** what score counts as "weak".
- **Missing data:** what to do when a package has no Scorecard or no SBOM.
- **Depth:** how far down the dependency tree to go.
- **Fair reporting:** how to publish results without shaming maintainers.

## Milestones (from the listing)

| Weeks | Milestone |
|---|---|
| 1–4 | Set up tools and the sample |
| 6 (26 Feb) | Data collected |
| 8 | GUAC loaded; first answers |
| 9–11 | Analysis and a published dataset |
| 12 | Report and presentation |

## Applicant activity in the repo

About 25 applicant issues and PRs with pilot analyses (for example #40, #60,
#61, #71, #76, #86, #94–#96, #99, #101, #104–#108; #30 was closed). I saw no
maintainer review on #40. Adding one more pilot PR there would add noise, so
the code stays in my own repository and the results go in one issue.

## How this prototype relates

`README.md` here is a one-project dry run of questions 1–3 with deps.dev,
Scorecard and OSV. It hit three of the five open questions directly:

- thresholds: 1 weak package at < 5, 10 at < 7;
- missing data: 27% of packages had no Scorecard;
- depth: extras and environment markers change the tree.

It does not use Syft or GUAC yet.
