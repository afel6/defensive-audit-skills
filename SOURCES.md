# Sources and licences

Nothing third-party is copied or bundled here: no code, data, rule bodies or standards text. The skills link to the sources below and cite identifiers from them (CVE, ASVS, ATT&CK, CWE and OWASP API IDs). Each source stays under its own terms.

Each entry is one top-level bullet, in the format of the `how-to-build-a-skill` standard. It gives the link, the licence or terms, how the source is used, `Cited in:` with the skills or files that cite it, and its verification status. Every URL in the skills, the README and the NOTICE must have an entry; `tests/test_repo.py` checks that, and the CI job `skill-build-standard` checks the GitHub links (SBC-11).

Licences were checked at the source's own site, its LICENSE file or GitHub's licence API, on 2026-12-14 and 2026-12-15. The claims checked from the research report are in [docs/research-verification.md](docs/research-verification.md).

## Standards and data the skills cite

- **Agent Skills specification**
  https://agentskills.io/specification
  Licence: Apache-2.0 (the agentskills/agentskills repository).
  Use: the folder layout and frontmatter fields; nothing copied.
  Cited in: `README`.
  Status: verified 2026-12-14 (repo LICENSE).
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
  Terms: no formal licence; free to use, and FIRST asks for attribution, given in NOTICE and in the skill.
  Use: exploit-likelihood context in dependency triage.
  Cited in: `dependency-vulnerability-triage`, `NOTICE`.
  Status: verified 2026-12-14 (EPSS FAQ).
- **MITRE ATT&CK**
  https://attack.mitre.org/
  Terms: MITRE terms of use, a royalty-free licence (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/); copyright and trademark notice in NOTICE.
  Use: technique IDs only, such as T1110 and T1566.
  Cited in: `alert-and-auth-log-triage`, `phishing-triage`, `sigma-detection-authoring`.
  Status: verified 2026-12-14.
- **OWASP ASVS 5.0.0**
  https://github.com/OWASP/ASVS
  Licence: CC BY-SA 4.0.
  Use: requirement IDs only (`v5.0.0-1.2.5`); no requirement text.
  Cited in: `secure-code-review`.
  Status: verified 2026-12-14 (repo LICENSE.md).
- **OWASP API Security Top 10 2023**
  https://api-security.owasp.org/editions/2023/en/0x11-t10
  Licence: CC BY-SA 4.0. It is stated on the project page https://owasp.org/www-project-api-security/ and in the repository LICENSE.
  Use: risk IDs and names only (API1, API3, API4, API5 and API6 of 2023); no text. (c) OWASP API Security Project team.
  Cited in: `ownership-authorisation-review`, `refund-controls-review`, `quota-enforcement-review`.
  Status: verified 2026-12-15 (official edition page, project page and repo LICENSE).
- **MITRE CWE entries**
  https://cwe.mitre.org/data/definitions/639.html, https://cwe.mitre.org/data/definitions/862.html, https://cwe.mitre.org/data/definitions/863.html, https://cwe.mitre.org/data/definitions/362.html, https://cwe.mitre.org/data/definitions/367.html, https://cwe.mitre.org/data/definitions/770.html, https://cwe.mitre.org/data/definitions/347.html, https://cwe.mitre.org/data/definitions/345.html, https://cwe.mitre.org/data/definitions/681.html, https://cwe.mitre.org/data/definitions/1339.html, https://cwe.mitre.org/data/definitions/837.html
  Terms: MITRE CWE terms of use, a royalty-free licence (https://cwe.mitre.org/about/termsofuse.html); copyright and trademark notice in NOTICE.
  Use: CWE IDs and entry names only, each name read from its own entry page; no CWE text.
  Cited in: `ownership-authorisation-review` (639, 862, 863), `money-handling-review` (1339, 681, 362, 837), `invoice-integrity-review` (1339), `payment-integration-review` (347, 345, 837), `refund-controls-review` (837, 367, 863), `quota-enforcement-review` (770, 367).
  Status: verified 2026-12-15 (each entry page and the terms page).
- **ISO 4217, currency codes**
  https://www.iso.org/standard/64758.html
  Terms: ISO copyright; reproduction needs ISO's permission.
  Use: named only, to say that the checkers test the shape of a code, not its membership. No ISO text, tables or code lists.
  Cited in: `money-handling-review`, `invoice-integrity-review`.
  Status: not fully verified. iso.org refused automated fetches (HTTP 403); the title and URL come from an iso.org search result. A person should re-check the page in a browser.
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
  Licence: LGPL-2.1.
  Cited in: `sigma-detection-authoring`.
  Status: verified 2026-12-14 (GitHub licence API).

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
- **SigmaHQ detection rules**. Licence: DRL 1.1. No rule is copied; the skill tells users to keep authors and links if they adapt one.
- **testssl.sh**. Licence: GPL-2.0. Not named in the skills: a default run sends vulnerability probes and many connections, which is too active for a passive TLS check.
- **YARA and YARA-X**. Licence: BSD-3-Clause. Not needed (no malware-analysis skill).
- **MITRE D3FEND**. Terms: MITRE terms of use. Not needed.
- **NIST CSF 2.0**. A U.S. Government work. Not needed.
- **PCI DSS**. Terms: PCI SSC terms allow personal, non-commercial review only, with no copying or derivative works. The payment skill names PCI DSS scope as context and cites no requirement numbers.
- **anthropics/skills, openai/skills, microsoft/skills**. anthropics/skills has no root licence (licences are per skill); openai/skills is deprecated, with per-skill licences; microsoft/skills is MIT. They were read as research context only; nothing was taken.
