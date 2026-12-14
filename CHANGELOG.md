# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/), versions follow [SemVer](https://semver.org/).

## Unreleased

## 0.3.0 - 2026-12-14

### Added
- `subnet6` in a zone is accepted and validated (an IPv6 network from /16 to /126 with zero host bits, not multicast,
  loopback or link-local, not overlapping another zone's `subnet6`). Nothing uses it yet; it is the first step of
  IPv6 support, and a bad value is a spec error instead of an unknown key.
- A zone with `subnet6` is dual-stack in the lab: the firewall gets the first address of the network and the zone
  host the second, IPv6 and IPv6 forwarding are switched on (they stay off for a spec without `subnet6`), and the host
  routes its IPv6 default through the firewall. Probes still go over IPv4 only; this is step 2 of the IPv6 work.

## 0.2.0 - 2026-11-02

### Added
- `check --only PATTERN` and `--skip PATTERN` (repeatable globs matched against the `from -> to probe` text) run a
  part of the spec while one rule is being fixed. Flows that are left out are not sent, and a selection that leaves
  nothing is exit 2.
- `check --github-annotations` prints one `::error` workflow command per failed expectation, so GitHub Actions shows
  the failure (with the deciding rule from the trace) on the pull request. A spec path inside `$GITHUB_WORKSPACE` is
  made relative, which is what GitHub needs to attach the note to the file.
- `docs/design-notes.md`: why the tool is built the way it is, what was tried and rejected, how the mutation check was
  done, and the questions this design usually draws.
- `ROADMAP.md`: the next small steps, in order.

### Changed
- Releases: a commit that adds a numbered heading to this file releases that version (the Release workflow tests, builds and
  makes the tag itself). Pushing a `vX.Y.Z` tag or running the workflow by hand still works.

## 0.1.0 - 2026-10-18

First release: `check`, `matrix`, `diff` and `cleanup`; real network namespaces, a sanity pass before the ruleset is
loaded, rule tracing for failed expectations, JUnit, Markdown and JSON reports.
