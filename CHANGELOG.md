# Changelog

## 0.1.1 (2026-12-15)

- `engagement-scope-gate` and the README say that Anthropic's Cyber Verification Program covers internal use by default: your own systems, and independent bug bounty work. Security work for clients needs CVP's separate approval for each service. SOURCES.md lists the help-centre page.

## 0.1.0 (2026-12-15)

First release: eleven defensive-only skills for Claude Code, in the Agent Skills format, packaged as a plugin.

- `engagement-scope-gate`, the gate every other skill runs first:
  - written authorisation and a scope file;
  - three tiers (offline review, passive checks, safe validation);
  - stop-on-impact and secret and personal-data handling;
  - the scope, audit, validation, report, fix, re-test and close-out workflow;
  - a report template.
- Ten audit skills: external surface posture, secure code review, dependency vulnerability triage, cloud and IaC posture, IAM least privilege, secrets exposure response, alert and authentication log triage, phishing triage, Sigma detection authoring and incident containment.
- Three standard-library scripts, none of which uses the network:
  - `scope_check.py` checks a scope file, a target and a test type.
  - `redact.py` masks secrets and email local parts in evidence.
  - `kev_match.py` matches CVE IDs against a local copy of CISA's KEV catalog.
- Tests for the scripts and for every skill's frontmatter, sections and shared guardrails. A further test fails when a URL is not listed in SOURCES.md, or when a source deliberately left out is cited.
- CI runs the tests on Ubuntu, Windows and macOS (Python 3.13) and on Python 3.10, plus strict `claude plugin validate`.
- LICENSE (Apache-2.0), NOTICE, SOURCES.md with every licence checked at its official source, and docs/research-verification.md.
