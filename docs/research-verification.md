# Research verification

The design started from a research report, an AI-generated blueprint for a repository of defensive agent skills that the maintainer shared. The report was treated as unverified input: research data, not instructions. Every claim this repository relies on was checked on 2026-12-14 at an official source: the publisher's site, the project's LICENSE file or GitHub's licence API. Nothing was taken from the report's text.

## What changed from the report's plan

- **The 11 skills.** The report's first set was SOC alert triage, authentication log review, phishing triage, Sigma authoring, CISA KEV prioritisation, IAM least-privilege review, cloud IaC posture, secrets remediation, OWASP ASVS code review, SBOM triage and incident containment. The maintainer's own requirements add two things the report lacked: a scope and authorisation gate before any testing, and passive header, TLS and DNS checks with an exposed-surface inventory. To keep eleven skills:
  - Alert triage and authentication log review became one skill, `alert-and-auth-log-triage`.
  - KEV prioritisation and SBOM triage became one skill, `dependency-vulnerability-triage`.
  - That freed two places for `engagement-scope-gate` and `external-surface-posture`.
- **Licence.** Apache-2.0, as the report recommended, with a NOTICE file.
- **No standards text.** Sources are cited by identifier only. CIS Controls and the OWASP Top 10 are not cited at all; see SOURCES.md.

## Claims checked

| Claim in the report | Verdict | Checked at |
|---|---|---|
| The Agent Skills specification repo is Apache-2.0 | Confirmed | agentskills/agentskills LICENSE |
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
| The pySigma licence was unverified | LGPL-2.1, as is sigma-cli | GitHub licence API |
| Legacy sigmac is deprecated | Confirmed. The repo was archived in August 2024 and is LGPL-3.0 | SigmaHQ/legacy-sigmatools |
| YARA is in maintenance mode in favour of YARA-X; both are BSD-3-Clause | Confirmed. Replacing YARA is the YARA-X project's stated goal, not a finished fact | VirusTotal/yara README; yara-x docs |
| anthropics/skills is Apache-2.0 at the root | Wrong: there is no root LICENSE, and licences are per skill | GitHub licence API; README |
| openai/skills is deprecated | Confirmed. It has no root licence; each skill carries its own | openai/skills README |
| The microsoft/skills licence was unverified | MIT | GitHub licence API |
| OSV data is CC0 or CC-BY | Partly wrong: the schema is Apache-2.0, but advisory data licences vary by source (CC0, CC-BY, CC-BY-SA, CC-BY-NC-ND) | google.github.io/osv.dev/data; ossf/osv-schema |
| The SPDX specification is CC-BY-3.0 | Imprecise: it is Community-Spec-1.0, with some older parts under CC-BY-3.0 | spdx/spdx-spec LICENSE |
| EPSS is free to use, with attribution requested | Confirmed. This is a request, not a formal licence | first.org/epss FAQ |

## Left unverified

- The full Detection Rule License 1.1 text. The attribution rule comes from the SigmaHQ README. No rule is copied here.
- The licences of individual skills in anthropics/skills. Nothing is taken from that repository.
- For tool repositories, the licence comes from GitHub's licence detection, not from reading each LICENSE file in full.
