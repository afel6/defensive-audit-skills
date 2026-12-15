# Changelog

## 0.2.0 (2026-12-15)

Built to the locked spec in `docs/SPEC_LOCK.md`, whose traceability matrix maps every requirement to a skill, a test and an evidence anchor.

- **Six new skills:** `ownership-authorisation-review`, `money-handling-review`, `invoice-integrity-review`, `payment-integration-review`, `refund-controls-review` and `quota-enforcement-review`.
  - `money_check.py`, `invoice_check.py`, `payment_check.py`, `refund_check.py` and `quota_check.py` check owner-produced JSON exports offline. Each has `--json` and `--self-test`, and fails closed.
- **No real transactions, no payment-provider calls (live or sandbox), and no testing of third-party payment infrastructure.**
  - `scope_check.py` refuses known payment-provider domains as targets and as scope assets.
  - It adds a passive `data-review` test type, and has a `--self-test`.
- **Redaction.** `redact.py` also masks Luhn-valid card numbers and mod-97-valid IBANs. It fails closed on empty or unreadable input, and has a `--self-test`.
- **`kev_match.py`.** It has a `--self-test`, and `--json` is documented.
- **All 17 skills share a seven-line Never list.** Social engineering and financial data were added.
- **Retrofit to the `how-to-build-a-skill` standard**, which was first applied in this release; the 0.1.x skills had failed its checker. The changes:
  - a `skill.yaml` per skill;
  - descriptions of at most 400 characters;
  - bundled files named with the skill-folder variable;
  - other skills load `engagement-scope-gate` instead of reaching into its folder;
  - SOURCES.md entries as bullets, each with a licence and `Cited in:`.
- **New tests:** a script contract (fail-closed and self-test for every script), Windows behaviour, and traceability. `.gitattributes` keeps LF line ends, and a `VERSION` file is added.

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
