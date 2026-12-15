# Sources and licences

Nothing third-party is copied or bundled here: no code, data, rule bodies or standards text. The skills link to the sources below and cite identifiers from them (CVE, ASVS, ATT&CK, CWE and OWASP API IDs). They also reproduce MITRE CWE entry names and a few ATT&CK technique and tactic names, under MITRE's terms; the notices are in NOTICE. Each source stays under its own terms.

Each entry is one top-level bullet, in the format of the `how-to-build-a-skill` standard. It gives the link, the licence or terms, how the source is used, `Cited in:` with the skills or files that cite it, and its verification status. Every URL in the skills, the README and the NOTICE must have an entry; `tests/test_repo.py` checks that, and the CI job `skill-build-standard` checks the GitHub links (SBC-11).

Licences were checked at the source's own site, its LICENSE file or GitHub's licence API, on 2026-12-14 and 2026-12-15. The claims checked from the research report are in [docs/research-verification.md](docs/research-verification.md).

## Standards and data the skills cite

- **Agent Skills specification**
  https://agentskills.io/specification
  Licence: CC-BY-4.0 for the specification text (agentskills/agentskills docs/LICENSE); the repository's code is Apache-2.0.
  Use: the folder layout and frontmatter fields; no text copied.
  Cited in: `README`.
  Status: corrected 2026-12-15 (upstream README licence section and docs/LICENSE); the 2026-12-14 record named the code licence only.
  Primary source: https://github.com/agentskills/agentskills (README "License" and docs/LICENSE), read 2026-12-15: "Documentation is licensed under CC-BY-4.0".
- **NIST SP 800-61 Rev. 3, incident response**
  https://csrc.nist.gov/pubs/sp/800/61/r3/final
  Licence: public domain in the United States (a U.S. Government work); NIST asks for attribution, given in NOTICE.
  Use: the phase structure of incident containment, linked.
  Cited in: `incident-containment`.
  Status: verified 2026-12-14 (front matter of the PDF).
- **CISA Known Exploited Vulnerabilities catalog**
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  Licence: CC0 1.0.
  Use: `kev_match.py` reads a copy the user downloads; the test fixture is synthetic.
  Cited in: `dependency-vulnerability-triage`.
  Status: verified 2026-12-14 (cisa.gov licence file, cisagov/kev-data README).
- **CISA KEV JSON feed**
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  Licence: CC0 1.0.
  Use: the download location named in the skill.
  Cited in: `dependency-vulnerability-triage`.
  Status: verified 2026-12-14.
- **FIRST EPSS**
  https://www.first.org/epss/
  Terms: no formal licence. FIRST's FAQ (https://www.first.org/epss/faq) says EPSS is free to use and that attribution is requested when EPSS data is used in publications or products.
  Use: exploit-likelihood context in dependency triage. No EPSS data is included.
  Cited in: `dependency-vulnerability-triage`, `NOTICE`.
  Status: verified 2026-12-15 (EPSS FAQ; the Get the Data page gives no attribution format in its HTML).
  Primary source: https://www.first.org/epss/faq, read 2026-12-15: "Attribution is requested when EPSS data is used in publications or products."
- **MITRE ATT&CK**
  https://attack.mitre.org/
  Terms: MITRE terms of use, a royalty-free licence (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/); copyright and trademark notice in NOTICE.
  Use: technique IDs such as T1110 and T1566, and a few names used as labels (the techniques Brute Force, Password Spraying and Phishing, and the tactic in the Sigma example tag); no descriptions. MITRE's copyright designation and licence are reproduced in NOTICE, as the terms require for any copy.
  Cited in: `alert-and-auth-log-triage`, `phishing-triage`, `sigma-detection-authoring`.
  Status: verified 2026-12-15 (terms of use and technique pages).
  Primary source: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/, read 2026-12-15: "is authorized provided that you reproduce MITRE's copyright designation and this license".
- **OWASP ASVS 5.0.0**
  https://github.com/OWASP/ASVS
  Licence: CC BY-SA 4.0.
  Use: requirement IDs only (`v5.0.0-1.2.5`); no requirement text.
  Cited in: `secure-code-review`.
  Status: verified 2026-12-14 (repo LICENSE.md).
  Primary source: https://github.com/OWASP/ASVS/blob/master/LICENSE.md, read 2026-12-15: "Attribution-ShareAlike 4.0 International".
- **OWASP API Security Top 10 2023**
  https://api-security.owasp.org/editions/2023/en/0x11-t10
  Licence: CC BY-SA 4.0. It is stated on the project page https://owasp.org/www-project-api-security/ and in the repository LICENSE.
  Use: risk IDs only (API1, API3, API4, API5 and API6 of 2023), each with a link; no risk names and no text. (c) OWASP API Security Project team.
  Cited in: `ownership-authorisation-review`, `refund-controls-review`, `quota-enforcement-review`.
  Status: verified 2026-12-15 (official edition page, project page and repo LICENSE).
  Primary source: https://github.com/OWASP/API-Security/blob/master/LICENSE, read 2026-12-15: "Creative Commons Attribution-ShareAlike 4.0 International Public License".
- **MITRE CWE entries**
  https://cwe.mitre.org/data/definitions/639.html, https://cwe.mitre.org/data/definitions/862.html, https://cwe.mitre.org/data/definitions/863.html, https://cwe.mitre.org/data/definitions/362.html, https://cwe.mitre.org/data/definitions/367.html, https://cwe.mitre.org/data/definitions/770.html, https://cwe.mitre.org/data/definitions/347.html, https://cwe.mitre.org/data/definitions/345.html, https://cwe.mitre.org/data/definitions/681.html, https://cwe.mitre.org/data/definitions/1339.html, https://cwe.mitre.org/data/definitions/837.html
  Terms: MITRE CWE terms of use, a royalty-free licence (https://cwe.mitre.org/about/termsofuse.html); copyright and trademark notice in NOTICE.
  Use: CWE IDs, each with its entry name read from its own entry page; no other CWE text. The terms make any copy conditional on MITRE's copyright designation and licence, both reproduced in NOTICE.
  Cited in: `ownership-authorisation-review` (639, 862, 863), `money-handling-review` (1339, 681, 362, 837), `invoice-integrity-review` (1339), `payment-integration-review` (347, 345, 837), `refund-controls-review` (837, 367, 863), `quota-enforcement-review` (770, 367).
  Status: verified 2026-12-15 (each entry page and the terms page).
  Primary source: https://cwe.mitre.org/about/termsofuse.html, read 2026-12-15: "authorized on the condition that you reproduce MITRE’s copyright designation and this license".
- **ISO 4217, currency codes**
  https://www.iso.org/standard/64758.html
  Terms: ISO copyright. SIX, the maintenance agency, publishes the code lists free of charge, but its website terms give content for personal and information use only and forbid reproduction.
  Use: named only; the checkers test the shape of a code, not its membership. Examples and tests use four codes (EUR, USD, JPY, GBP) as sample identifiers; no ISO text, code list, table or minor-unit data.
  Cited in: `money-handling-review`, `invoice-integrity-review`.
  Status: iso.org not verifiable (HTTP 403 on 2026-12-14 and 2026-12-15); SIX pages read 2026-12-15.
  Primary source: https://www.six-group.com/en/products-services/financial-information/data-standards.html, read 2026-12-15: "make them available online and free of charge"; https://www.six-group.com/en/services/legal/terms-and-conditions/terms-of-use.html, read 2026-12-15: "may not be reproduced or reused in any way". iso.org: HTTP 403.
- **Sigma specification**
  https://github.com/SigmaHQ/sigma-specification
  Licence: public domain.
  Use: the rule format; the example rule is original.
  Cited in: `sigma-detection-authoring`.
  Status: verified 2026-12-14 (repo LICENSE).
- **CycloneDX specification**
  https://github.com/CycloneDX/specification
  Licence: Apache-2.0.
  Use: the SBOM format, named.
  Cited in: `dependency-vulnerability-triage`.
  Status: verified 2026-12-14.
- **SPDX specification**
  https://github.com/spdx/spdx-spec
  Licence: Community Specification License 1.0 (Community-Spec-1.0), with some older parts under CC-BY-3.0.
  Use: the SBOM format, named; nothing copied.
  Cited in: `dependency-vulnerability-triage`.
  Status: verified 2026-12-14 (v3.0.1 LICENSE).
- **OSV schema**
  https://github.com/ossf/osv-schema
  Licence: Apache-2.0 (the schema). Advisory data carries each source's own licence, so advisory IDs are cited and advisory text is never copied.
  Use: named as the data behind osv-scanner.
  Cited in: `dependency-vulnerability-triage`.
  Status: verified 2026-12-14.

## Tools the skills name (installed by the user, never bundled)

- **gitleaks**
  https://github.com/gitleaks/gitleaks
  Licence: MIT.
  Cited in: `secrets-exposure-response`.
  Status: verified 2026-12-14 (GitHub licence API).
- **osv-scanner**
  https://github.com/google/osv-scanner
  Licence: Apache-2.0.
  Cited in: `dependency-vulnerability-triage`.
  Status: verified 2026-12-14 (GitHub licence API).
- **syft**
  https://github.com/anchore/syft
  Licence: Apache-2.0.
  Cited in: `dependency-vulnerability-triage`.
  Status: verified 2026-12-14 (GitHub licence API).
- **trivy**
  https://github.com/aquasecurity/trivy
  Licence: Apache-2.0.
  Cited in: `dependency-vulnerability-triage`, `cloud-iac-posture-review`.
  Status: verified 2026-12-14 (GitHub licence API).
- **checkov**
  https://github.com/bridgecrewio/checkov
  Licence: Apache-2.0.
  Cited in: `cloud-iac-posture-review`.
  Status: verified 2026-12-14 (GitHub licence API).
- **sigma-cli**
  https://github.com/SigmaHQ/sigma-cli
  Licence: LGPL-2.1-or-later (its pyproject.toml).
  Cited in: `sigma-detection-authoring`.
  Status: verified 2026-12-14 (GitHub licence API).
  Primary source: https://github.com/SigmaHQ/sigma-cli/blob/main/pyproject.toml, read 2026-12-15: "LGPL-2.1-or-later" (its license field).

The skills also name standard system tools as the operating system ships them: curl, OpenSSL, dig, sha256sum and certutil.

## Program terms referenced

- **Anthropic Cyber Verification Program (Claude Help Center)**
  https://support.claude.com/en/articles/14604842-cyber-verification-program
  Terms: an Anthropic help-centre page, linked only; no text copied.
  Use: CVP access covers internal use by default, and client work needs separate approval.
  Cited in: `README`; the gate skill says the same without the link.
  Status: verified 2026-12-15.

## CI only

- **actions/checkout, actions/setup-python, actions/setup-node**
  https://github.com/actions
  Licence: MIT (each repository).
  Cited in: `.github/workflows/ci.yml`.
  Status: verified 2026-12-15 (GitHub licence API).
- **afel6/afel6-ai-engineering-skills (the `how-to-build-a-skill` checker)**
  https://github.com/afel6/afel6-ai-engineering-skills
  Licence: MIT (the repository's LICENSE file), from the same maintainer. It is run in CI at a pinned commit, not redistributed.
  Cited in: `.github/workflows/ci.yml`.
  Status: verified 2026-12-15 (LICENSE file).
- **Claude Code CLI, run with npx for `claude plugin validate`**
  https://www.npmjs.com/package/@anthropic-ai/claude-code
  Terms: Anthropic's commercial terms; used, not redistributed.
  Cited in: `.github/workflows/ci.yml`.
  Status: verified 2026-12-14.

## Considered and not used

- **CIS Critical Security Controls v8.1**. Licence: CC BY-NC-ND 4.0. Not cited: the NonCommercial and NoDerivatives terms do not fit an Apache-2.0 repo.
- **OWASP Top 10:2025**. Licence: the repo says CC BY-SA 4.0 and the site footer says CC BY 3.0. Not cited until OWASP resolves the conflict.
  Primary source: https://top10.owasp.org/2025/, read 2026-12-15: "licensed under a Creative Commons Attribution 3.0 Unported License"; https://github.com/OWASP/Top10/blob/master/LICENSE, read 2026-12-15: "Creative Commons Attribution-ShareAlike 4.0 International Public License".
- **SigmaHQ detection rules (Detection Rule License 1.1)**
  https://github.com/SigmaHQ/Detection-Rule-License
  Licence: DRL 1.1 (SPDX DRL-1.1), which its README says is based on the MIT License. Shared rules keep their author, a link to the rule and a DRL notice with its text or link; alerts built from matches keep the author.
  Use: no rule copied; the skill tells owners what an adapted rule must keep.
  Cited in: `sigma-detection-authoring`.
  Status: verified 2026-12-15 (LICENSE.Detection.Rules.md and README).
  Primary source: https://github.com/SigmaHQ/Detection-Rule-License, read 2026-12-15: "indicate the Rules are licensed under this Detection Rule License".
- **testssl.sh**. Licence: GPL-2.0. Not named in the skills: a default run sends vulnerability probes and many connections, which is too active for a passive TLS check.
- **YARA and YARA-X**. Licence: BSD-3-Clause. Not needed (no malware-analysis skill).
- **MITRE D3FEND**. Terms: MITRE terms of use. Not needed.
- **NIST CSF 2.0**. A U.S. Government work. Not needed.
- **PCI DSS**. Terms: PCI SSC terms allow personal, non-commercial review only, with no copying or derivative works. The payment skill names PCI DSS scope as context and cites no requirement numbers.
- **anthropics/skills, openai/skills, microsoft/skills**. anthropics/skills has no root licence (licences are per skill); openai/skills is deprecated, with per-skill licences; microsoft/skills is MIT. They were read as research context only; nothing was taken.
