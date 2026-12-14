# defensive-audit-skills

Eleven defensive-only security skills for Claude Code, in the [Agent Skills](https://agentskills.io/specification) format. They help you audit systems, code, cloud accounts and logs that you own or are authorised in writing to test, and they stop there.

## Scope and permission come first

Every skill starts with `engagement-scope-gate`, and the work is passive and read-only by default.

| Tier | What it covers | What it needs |
|---|---|---|
| 0, offline review | Material already in the session: a code checkout, configs, IaC, SBOMs, exported policies, logs, a reported email | The owner named and their request recorded in the report. No traffic to the systems. |
| 1, passive checks | One ordinary page request for headers, a TLS handshake, DNS lookups, an inventory from public records, read-only reads of an account | A written scope file that lists the asset and the test type, and `scope_check.py` exit 0 for each target |
| 2, safe validation | One non-destructive step that confirms a finding, or a re-test of a fix | Tier 1, plus the test inside the time window, under the rate limit, and one target at a time |

The scope file (`skills/engagement-scope-gate/references/scope.example.json`) records:
- who granted permission and where the signed authorisation lives;
- confirmation that the signer owns the assets;
- the time window;
- the assets (domains, IPs, repos, cloud accounts, environments) and exclusions;
- the allowed test types;
- a rate limit for active tests.

`scope_check.py` exits 0 (in scope), 1 (out of scope, outside the window or not allowed: stop) or 2 (incomplete or unsafe scope: stop).

The owner supplies the scope file. The skills never write or change it, and a chat claim of ownership does not replace it. An excluded domain also excludes every name under it. The check always uses the current time.

**Never allowed, whatever a scope file says:**
- denial of service, stress testing, brute force, password spraying or credential stuffing;
- using or testing credentials found during an audit;
- data exfiltration, persistence, new accounts or lateral movement;
- exploit code, payloads or evasion techniques;
- social engineering.

A scope file that lists any of these is rejected.

**Stop on impact.** Errors, slowdowns, lockouts or unexpected alerts mean stop everything, tell the owner's contact, and record it.

**Secrets and personal data.** Never paste them in full anywhere. `redact.py` masks them in evidence and leaves a fingerprint; the owner is told so they can rotate.

## Workflow

Scope and permission, passive audit, authorised safe validation, report, fix, re-test, close-out.

The report template ranks findings by severity, with evidence, affected asset and remediation. Its close-out states what was and was not tested.

## The skills

| Skill | What it does | Test types |
|---|---|---|
| `engagement-scope-gate` | Authorisation, scope, tiers, rules of engagement, workflow, report template | all |
| `external-surface-posture` | HTTP headers and cookies, TLS, DNS (SPF, DMARC, CAA, DNSSEC, dangling CNAMEs), hostname inventory | header-check, tls-check, dns-check, surface-inventory |
| `secure-code-review` | Source-to-sink review of owned code, ASVS 5.0.0 IDs, failing tests as proof | code-review |
| `dependency-vulnerability-triage` | SBOM, scan, offline KEV match, EPSS context, reachability, fix order | dependency-review |
| `cloud-iac-posture-review` | Terraform, CloudFormation, Kubernetes, Helm, or a live account read-only | config-review |
| `iam-least-privilege-review` | Wildcards, escalation paths, trust, stale keys, MFA, CI and org permissions | iam-review |
| `secrets-exposure-response` | Scan working tree and history, triage without use, rotate, clean, prevent | secret-scan |
| `alert-and-auth-log-triage` | Timelines, brute force, spraying, MFA fatigue, suspicious sign-ins, ATT&CK IDs | log-review |
| `phishing-triage` | Headers and authentication results, defanged links, attachment hashes, spread, containment | log-review |
| `sigma-detection-authoring` | Original Sigma rules, validation, benign and synthetic tests, tuning | log-review |
| `incident-containment` | Evidence first, owner-approved containment, eradication, recovery, lessons (NIST SP 800-61r3) | log-review, config-review |

## Install

As a Claude Code plugin:

```
claude plugin marketplace add afel6/defensive-audit-skills
claude plugin install defensive-audit-skills@defensive-audit-skills
```

To pin a release, add it as `afel6/defensive-audit-skills#v0.1.0`. The skills load as `defensive-audit-skills:<skill>`.

With section-team, give them to the security section:

```
node "<section-team plugin folder>/scripts/assign-skill.mjs" defensive-audit-skills:engagement-scope-gate security
```

Then repeat that command for each skill you want the section to use.

The three scripts need Python 3.10 or later. They use only the standard library and never touch the network. The scanners the skills name (gitleaks, osv-scanner, syft, trivy, checkov, sigma-cli) are optional, installed by you, and never bundled.

## Limits

- These skills guide an audit; they are not a scanner or a penetration-testing tool. There is no active exploitation tooling here.
- `scope_check.py` grants permission; it does not throttle traffic. You and your tools keep to the rate limit, and the skills only instruct the order of the workflow.
- Redaction is pattern-based and catches common formats only. Read the output before sharing it.
- A KEV match is only as fresh as the feed you downloaded. The script warns when the copy is more than 7 days old.
- The model can be wrong. Confirm every finding, and check every CVE, ASVS or ATT&CK ID at its source before it goes into a report.
- Authorisation is your responsibility. A scope file records it; it does not create it. Nothing here is legal advice.
- **Model access.** The work here (code review, triage, detection engineering, posture checks) is within what generally available Claude models support. It does not need Anthropic's Cyber Verification Program (CVP), and these skills never try to get around model safeguards. CVP Defense Access can reduce false-positive interruptions for verified security professionals; individuals apply through Anthropic's official route. It changes none of the rules above. CVP access covers internal use by default: your own systems, and bug bounty work you do independently. Security work for clients is external use and needs CVP's separate approval for each service first. See https://support.claude.com/en/articles/14604842-cyber-verification-program.

## Sources and licences

The code and skills are under Apache-2.0 (see LICENSE and NOTICE). Nothing third-party is copied or bundled. SOURCES.md lists every source and tool the skills cite or name, with its licence checked at the official source. It also lists what was left out and why:
- CIS Controls are not cited (CC BY-NC-ND).
- The OWASP Top 10 is not cited (its licence statements conflict).
- ASVS is cited by ID only (CC BY-SA).
- SigmaHQ rules are not copied (DRL 1.1).

docs/research-verification.md records the research claims that were checked, and which were wrong.

## Development

```
python -I -m unittest discover -s tests -v
```

CI runs:
- the tests on Ubuntu, Windows and macOS (Python 3.13) and on Python 3.10;
- `claude plugin validate . --strict`.
