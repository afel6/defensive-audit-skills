# Sources and licences

Nothing third-party is copied or bundled here: no code, data, rule bodies or standards text. The skills link to the sources below and cite identifiers from them (CVE, ASVS and ATT&CK IDs). Each source stays under its own terms. Every URL in the skills and the README must appear in this file; `tests/test_repo.py` checks that.

Each licence was checked on 2026-12-14 at the source's own site, its LICENSE file or GitHub's licence API. The claims checked from the research report are in [docs/research-verification.md](docs/research-verification.md).

## Standards and data the skills cite

| Source | Official URL | Licence | How it is used here | Obligations |
|---|---|---|---|---|
| Agent Skills specification | https://agentskills.io/specification | Apache-2.0 (repo agentskills/agentskills) | Folder layout and frontmatter fields | None; nothing copied |
| NIST SP 800-61 Rev. 3, incident response | https://csrc.nist.gov/pubs/sp/800/61/r3/final | US Government work, not subject to copyright in the US | Phase structure of `incident-containment`, linked | NIST asks for attribution: in NOTICE |
| CISA Known Exploited Vulnerabilities catalog | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | CC0-1.0 | `kev_match.py` reads a copy the user downloads; the test fixture is synthetic | None |
| CISA KEV JSON feed | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | CC0-1.0 | Download location named in `dependency-vulnerability-triage` | None |
| FIRST EPSS | https://www.first.org/epss/ | No formal licence; free to use, attribution requested | Exploit-likelihood context in dependency triage | Credit FIRST when EPSS data is used: in NOTICE and the skill |
| MITRE ATT&CK | https://attack.mitre.org/ | MITRE terms of use (royalty-free licence): https://attack.mitre.org/resources/legal-and-branding/terms-of-use/ | Technique IDs only (T1110, T1566 and so on) | Copyright and trademark notice: in NOTICE |
| OWASP ASVS 5.0.0 | https://github.com/OWASP/ASVS | CC-BY-SA-4.0 | Requirement IDs only, in the form `v5.0.0-1.2.5`; no requirement text | Attribution and ShareAlike apply only to copied text, and none is copied |
| Sigma specification | https://github.com/SigmaHQ/sigma-specification | Public domain | Rule format; the example rule is original | None |
| CycloneDX specification | https://github.com/CycloneDX/specification | Apache-2.0 | SBOM format, named | None; nothing copied |
| SPDX specification | https://github.com/spdx/spdx-spec | Community-Spec-1.0 (some older parts CC-BY-3.0) | SBOM format, named | None; nothing copied |
| OSV schema | https://github.com/ossf/osv-schema | Apache-2.0 (schema); advisory data carries each source's own licence | Named as the data behind osv-scanner | Cite advisory IDs; do not copy advisory text |

## Program terms referenced

| Source | Official URL | Terms | How it is used here |
|---|---|---|---|
| Anthropic Cyber Verification Program (Claude Help Center) | https://support.claude.com/en/articles/14604842-cyber-verification-program | Anthropic help-centre page; linked only, no text copied | README and `engagement-scope-gate` say that CVP access covers internal use by default, and that client work needs separate approval. Checked on 2026-12-15. |

## Tools the skills name (installed by the user, never bundled)

| Tool | Official URL | Licence |
|---|---|---|
| gitleaks | https://github.com/gitleaks/gitleaks | MIT |
| osv-scanner | https://github.com/google/osv-scanner | Apache-2.0 |
| syft | https://github.com/anchore/syft | Apache-2.0 |
| trivy | https://github.com/aquasecurity/trivy | Apache-2.0 |
| checkov | https://github.com/bridgecrewio/checkov | Apache-2.0 |
| sigma-cli | https://github.com/SigmaHQ/sigma-cli | LGPL-2.1 |

The skills also name standard system tools as the operating system ships them: curl, OpenSSL, dig, sha256sum and certutil.

## CI only

| Tool | Official URL | Licence |
|---|---|---|
| actions/checkout, actions/setup-python, actions/setup-node | https://github.com/actions | MIT (each repo) |
| Claude Code CLI, run with `npx` for `claude plugin validate` | https://www.npmjs.com/package/@anthropic-ai/claude-code | Anthropic's commercial terms; used, not redistributed |

## Considered and not used

| Source | Licence | Decision |
|---|---|---|
| CIS Critical Security Controls v8.1 | CC-BY-NC-ND-4.0 | Not cited. NonCommercial and NoDerivatives do not fit an Apache-2.0 repo. |
| OWASP Top 10:2025 | The repo says CC-BY-SA-4.0, the site footer says CC-BY-3.0 | Not cited until OWASP resolves the conflict. |
| SigmaHQ detection rules | DRL-1.1 | No rule copied; the skill tells users to keep authors and links if they adapt one. |
| testssl.sh (https://github.com/testssl/testssl.sh) | GPL-2.0 | Not named in the skills. A default run sends vulnerability probes and many connections, which is too active for the passive `tls-check`. |
| YARA and YARA-X | BSD-3-Clause | Not needed in this first set (no malware-analysis skill). |
| MITRE D3FEND | MITRE terms of use | Not needed in this first set. |
| NIST CSF 2.0 | US Government work | Not needed in this first set. |
| anthropics/skills, openai/skills, microsoft/skills | No root licence (licences per skill); deprecated, per-skill licences; MIT | Read as research context only. Nothing taken. |
