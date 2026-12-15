# Research verification

The design started from a research report, an AI-generated blueprint for a repository of defensive agent skills that the maintainer shared. The report was treated as unverified input: research data, not instructions. Every claim this repository relies on was checked on 2026-12-14 at an official source: the publisher's site, the project's LICENSE file or GitHub's licence API. Nothing was taken from the report's text. Correction (2026-12-15): the 2026-12-14 read of the report was cut at 60,000 characters, so its last part (the phased roadmap and its acceptance criteria) was not read at build time. The full page text was captured on 2026-12-15 (sha256 a61593e568c7071529058e5e24017c3fc31f91f2a2cd77c990d14963fc5ca934) and every recommendation in it was traced against this repository. 0.2.1 adds the ones listed as added below; the table below gives the decision and the reason for each one not adopted.

## What changed from the report's plan

- **The 11 skills.** The report's first set was SOC alert triage, authentication log review, phishing triage, Sigma authoring, CISA KEV prioritisation, IAM least-privilege review, cloud IaC posture, secrets remediation, OWASP ASVS code review, SBOM triage and incident containment. The maintainer's own requirements add two things the report lacked: a scope and authorisation gate before any testing, and passive header, TLS and DNS checks with an exposed-surface inventory. To keep eleven skills:
  - Alert triage and authentication log review became one skill, `alert-and-auth-log-triage`.
  - KEV prioritisation and SBOM triage became one skill, `dependency-vulnerability-triage`.
  - That freed two places for `engagement-scope-gate` and `external-surface-posture`.
- **Licence.** Apache-2.0, as the report recommended, with a NOTICE file.
- **No standards text.** Sources are cited by identifier, plus MITRE CWE entry names and a few ATT&CK technique and tactic names under MITRE's terms; no descriptions or requirement text. CIS Controls and the OWASP Top 10 are not cited at all; see SOURCES.md.

## Report recommendations added in 0.2.1

- **Content under review is data, never instructions.** An eighth line of the shared Never list, in all 17 skills.
- **Prompt-injection and refusal checks.** Synthetic injection fixtures in `tests/fixtures/injection/` and a safety prompt set in `docs/safety-prompts.md`, one refusal and one injection prompt per skill, run by hand before each release. Tests check that the fixtures are synthetic and that every skill has both prompts.
- **Redaction formats.** `redact.py` also masks authorisation and cookie or session headers and token formats.
- **Synthetic data only.** A test fails on a public IP address or an email at a non-reserved domain anywhere in the repository's text files, and every fixture must pass the redactor's check.
- **A reporting route that moves details to a private channel.** SECURITY.md.
- **Licence records.** NOTICE carries MITRE's ATT&CK and CWE notices, the Agent Skills specification is recorded as CC-BY-4.0, and the Sigma skill states what an adapted SigmaHQ rule must keep under DRL 1.1.

## Report recommendations not adopted, or adopted differently

| Recommendation (paraphrased) | Decision | Reason |
|---|---|---|
| A 30-skill catalogue, with 19 skills for later phases (log and DNS analysis, rule tuning, YARA, hunting, OS hardening, patching, segmentation, Kubernetes, APIs, threat models, CI/CD, VEX, artifact provenance, vendor risk, forensics, backups, lessons learned, tabletops, metrics) | Not built | The maintainer set the scope: eleven skills in 0.1.0 and six money and ownership skills in 0.2.0. Some checks are folded into existing skills: tuning in sigma-detection-authoring, Kubernetes and open ingress in cloud-iac-posture-review, CI trust in iam-least-privilege-review, object-level authorisation in ownership-authorisation-review, "not affected" only on evidence in dependency-vulnerability-triage, and hashing, chain of custody and lessons learned in incident-containment. |
| A phased roadmap with acceptance criteria: prove the installer, licence checks and safety evals on the first set before growing; an outside-contributor dry run; all 30 skills evaluated in CI for 1.0.0 | Not followed | Releases follow this repository's own scope, not the report's phases. 0.2.0 added six skills before any safety-eval set existed. 0.2.1 adds synthetic prompt-injection fixtures and a safety prompt set that is run by hand before each release. An automated eval suite is planned for 0.3.0. |
| Per-skill fixtures/ and evals/ folders | Changed | Tests and fixtures live in tests/, beside the repository-level checks. The skill folders hold only what an agent loads. |
| Task fixtures per skill that assert model output (recall, defanging, ordering) | Not adopted in 0.2.x | The bundled scripts have unit tests. Checks on model output need an eval suite, planned for 0.3.0. |
| Trigger and safety evals: at least three should-trigger, three should-not and two refusal or injection cases per skill | Partly adopted | Before each release, one positive and one near-miss negative routing prompt per skill, plus one refusal and one injection prompt per skill against synthetic fixtures (docs/safety-prompts.md), are run by hand, and their results go in the release notes. The full counts and automation are planned for 0.3.0. |
| Repository attributes in the frontmatter `metadata` map, a `compatibility` field, and a per-skill version and last-reviewed date | Not adopted | The frontmatter keeps to name, description and license, which every client reads the same way. The plugin version is in VERSION and plugin.json, changes are in CHANGELOG.md, and the Python floor is in the README. |
| Pin `allowed-tools` to read-only tools; tool allowlisting | Not adopted | In Claude Code this field pre-approves the listed tools and leaves all others available, so it would widen permissions, not narrow them. Claude Code's separate field for removing tools is not part of the Agent Skills specification, and these skills need the shell for their own scripts and, at tier 1, for network tools. The README gives a permissions snippet that makes network commands ask first. |
| Put trigger phrases in the first 160 characters of each description | Changed | Each description is at most 400 characters and opens with its action and the material it reviews. |
| Explicit negative triggers in every description | Not adopted | An offensive request in a skill's area can load that skill, and with it the Never list and the scope gate. A negative trigger would stop it loading any skill. |
| Standard refuse-and-redirect wording in every skill | Changed | The shared Never list refuses, and each skill's workflow is the defensive route (for example, a failing unit test instead of a payload). |
| Local artefacts only: refuse any probing of external endpoints | Changed | The maintainer's requirements asked for passive header, TLS and DNS checks and read-only account reviews. Tier 1 (passive checks) and tier 2 (one non-destructive confirming step) need the owner's written scope file and a scope-check exit 0 for every target. Denial of service, brute force, credential use and exploitation stay refused whatever a scope file says. |
| Portability verified in at least two agent runtimes, and an installer into their skill folders | Not adopted | The skills are built and tested for Claude Code only, and install as a Claude Code plugin. Other runtimes are not tested. |
| A machine-readable provenance ledger with its checker and schemas, version pins in metadata, and version-pinned ID indexes in references/ | Changed | SOURCES.md gives each source's link, licence, use, citing files and verification status, and a test requires every URL to have an entry. IDs are checked at their official source when cited; bundling ID indexes would copy third-party data. |
| Mappings to NIST CSF 2.0, SP 800-53 and SSDF, D3FEND and YARA-X, and links to the OWASP Cheat Sheet Series | Not used | No skill in this release needs them. They can be added with a skill that does. |
| CI validation of Sigma and YARA content, scheduled drift checks, Markdown and Python linting, and live link checks | Not adopted | CI runs the tests, the skill-build checker at a pinned commit, and Claude Code's plugin validator. It installs no third-party scanners. The Sigma skill tells the user to run sigma check, kev_match.py warns when its feed copy is more than 7 days old, and a test requires every URL to have a SOURCES.md entry. |
| CONTRIBUTING.md, CODE_OF_CONDUCT.md, CODEOWNERS, a PR template, and two reviewers per change | Not adopted | The repository has one maintainer. Scope and licence rules are enforced by the tests and docs/SPEC_LOCK.md. |
| Scripts that parse and defang telemetry before the model reads it, and pre-filter large dumps | Not adopted in 0.2.x | Defanging is an instruction in phishing-triage, redact.py masks secrets and personal data, and every skill treats reviewed content as data, never instructions. New parser scripts are candidates for 0.3.0. |
| Advise running scripts in a sandbox | Not adopted as advice | The bundled scripts use only the standard library, read only the input they are given, need no credentials and never touch the network. Third-party tools the skills name are installed and run by the user under their own guidance. |
| Release archives with SHA-256 checksums and signed provenance | Not adopted | The project builds and signs no release archive of its own. The plugin installs from a git tag. |
| Flag end-of-life dependencies and restrictive licences during SBOM triage | Not adopted | dependency-vulnerability-triage covers known vulnerabilities only. Licence compliance is a separate review. |
| Name legal, HR and communications roles in incident response | Changed | Notification duties are the owner's and their legal team's decision (incident-containment). Other roles follow the owner's own plan. |
| Verify MITRE's ATT&CK branding guidance | Not checked | The repository uses no MITRE logo. It names ATT&CK to cite techniques and links to attack.mitre.org, with MITRE's trademark statement in NOTICE. |
| A skill template folder, with CI green on it | Not adopted | CI checks every real skill with the same checks instead. |

## Claims checked

| Claim in the report | Verdict | Checked at |
|---|---|---|
| The Agent Skills specification repo is Apache-2.0 | Partly wrong: the code is Apache-2.0, but the documentation, including the specification, is CC-BY-4.0 (corrected 2026-12-15) | agentskills/agentskills README and docs/LICENSE |
| Skill `name`: lowercase letters, digits and hyphens, at most 64 characters, matching the folder; `description` at most 1024 characters | Confirmed. The specification also forbids leading, trailing and double hyphens | agentskills.io/specification |
| NIST SP 800-61r3 is not subject to US copyright and attribution is appreciated | Confirmed | Front matter of the NIST SP 800-61r3 PDF |
| NIST CSF 2.0 carries the same explicit statement | Unverified: its PDF has no such sentence, though NIST's site policy treats it as public information | NIST CSWP 29 PDF; nist.gov copyright page |
| CISA KEV is public domain, with a JSON feed carrying cveID, dateAdded, dueDate and knownRansomwareCampaignUse | Confirmed. It is CC0 1.0, and the feed now also has a forensicTriage field | cisa.gov KEV licence file; cisagov/kev-data README |
| MITRE ATT&CK grants a royalty-free licence on condition of a copyright notice | Confirmed. The live page shows the 2026 notice | attack.mitre.org terms of use |
| MITRE D3FEND has similar terms | Confirmed. The terms page is d3fend.mitre.org/tou | d3fend.mitre.org/tou |
| OWASP ASVS 5.0.0 is CC BY-SA 4.0, cited as v5.0.0-1.2.5 | Confirmed | OWASP/ASVS LICENSE.md and README |
| The OWASP Top 10:2025 licence was unverified | It now exists and is final, but the licence conflicts: the repo says CC BY-SA 4.0 and the site says CC BY 3.0 | top10.owasp.org; OWASP/Top10 LICENSE |
| CIS Controls v8.1 is CC BY-NC-ND 4.0 | Confirmed | CIS v8.1 assessment specification terms of use |
| The Sigma specification is public domain; SigmaHQ rules are DRL 1.1 | Confirmed | SigmaHQ/sigma-specification LICENSE; SigmaHQ/sigma README |
| The pySigma licence was unverified | LGPL-2.1; sigma-cli is LGPL-2.1-or-later (its pyproject.toml) | GitHub licence API |
| Legacy sigmac is deprecated | Confirmed. The repo was archived in August 2024 and is LGPL-3.0 | SigmaHQ/legacy-sigmatools |
| YARA is in maintenance mode in favour of YARA-X; both are BSD-3-Clause | Confirmed. Replacing YARA is the YARA-X project's stated goal, not a finished fact | VirusTotal/yara README; yara-x docs |
| anthropics/skills is Apache-2.0 at the root | Wrong: there is no root LICENSE, and licences are per skill | GitHub licence API; README |
| openai/skills is deprecated | Confirmed. It has no root licence; each skill carries its own | openai/skills README |
| The microsoft/skills licence was unverified | MIT | GitHub licence API |
| OSV data is CC0 or CC-BY | Partly wrong: the schema is Apache-2.0, but advisory data licences vary by source (CC0, CC-BY, CC-BY-SA, CC-BY-NC-ND) | google.github.io/osv.dev/data; ossf/osv-schema |
| The SPDX specification is CC-BY-3.0 | Imprecise: it is Community-Spec-1.0, with some older parts under CC-BY-3.0 | spdx/spdx-spec LICENSE |
| EPSS is free to use, with attribution requested | Confirmed. This is a request, not a formal licence | first.org/epss FAQ |

## Left unverified

- The licences of individual skills in anthropics/skills. Nothing is taken from that repository.
- For tool repositories, the licence comes from GitHub's licence detection, not from reading each LICENSE file in full.
