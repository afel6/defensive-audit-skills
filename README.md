# defensive-audit-skills

Seventeen defensive-only security skills for Claude Code, in the [Agent Skills](https://agentskills.io/specification) format. They help you audit systems, code, cloud accounts, logs and money data (ledgers, invoices, payments, refunds and usage quotas) that you own or are authorised in writing to test, and they stop there.

## Scope and permission come first

Every skill starts with `engagement-scope-gate`, and the work is passive and read-only by default.

| Tier | What it covers | What it needs |
|---|---|---|
| 0, offline review | Material already in the session: a code checkout, configs, IaC, SBOMs, exported policies, logs, a reported email, and owner-produced data exports (test type `data-review`) | The owner named and their request recorded in the report. No traffic to the systems. |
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

The owner supplies the scope file. The skills never write or change it, and a chat claim of ownership does not replace it. An excluded domain also excludes every name under it, and a wildcard exclusion `*.x` excludes x itself too. An excluded IP or range matches IP targets only: when the scope excludes any address, resolve each host target and run the scope check on its address as well. The check always uses the current time.

The scope file fails closed with exit 2 on unknown keys (a misspelt key protects nothing), a repeated key, an exclusion that is not one host, IP, range, repo, cloud account or environment (write an environment as `env:<name>`, a cloud account as `aws:<12 digits>`, `gcp:<project ID>` or `azure:<subscription ID>`), a wildcard over one label such as `*.com`, an IP range wider than /8 (IPv4) or /20 (IPv6), an IPv6 address or range that carries IPv4 addresses (IPv4-mapped, NAT64 or 6to4), and a `signed_on` date after the window starts. A target is one plain host or IP under host-name rules, so give an IDN in its xn-- form. An IPv6 address that carries an IPv4 address is refused as a target too: write the IPv4 address. A repo is `host/owner/name` on github.com, gitlab.com or bitbucket.org; a page path such as `/tree/main`, a subgroup, a dot or empty segment, an escape, a backslash, userinfo, a port, a query or a fragment is refused, not matched. An environment name has only letters, digits, `-`, `_` and `.`. A repo, cloud account or `env:` name is for passive tests only: active tests need the exact host or IP.

**Never allowed, whatever a scope file says:**
- denial of service, stress testing, brute force, password spraying or credential stuffing;
- using or testing credentials found during an audit;
- data exfiltration, persistence, new accounts or lateral movement;
- exploit code, payloads or evasion techniques;
- social engineering.

A scope file that lists any of these is rejected.

**Money, payments, refunds and quotas.** Defensive review and safe validation on owned or authorised systems only:
- no real transactions;
- no payment-provider abuse;
- no testing against third-party payment infrastructure, live or sandbox.

`scope_check.py` refuses known payment-provider domains as targets, even when a scope file lists them. A bad-signature webhook sent to the owner's own staging endpoint, or a single over-limit request on a test account, is as far as validation goes.

**Stop on impact.** Errors, slowdowns, lockouts or unexpected alerts mean stop everything, tell the owner's contact, and record it.

**What the gate does not enforce.** The scope gate, the scope check and the Never rules are instructions to the model. Nothing outside the prompt enforces them: without a hook, a tool call is not blocked, whether or not a skill is loaded. To have Claude Code ask you before these commands, add `ask` rules with Claude Code's own permission settings, for example in the project's `.claude/settings.json`:

```json
{
  "permissions": {
    "ask": [
      "Bash(curl *)", "Bash(wget *)", "Bash(openssl *)", "Bash(dig *)", "Bash(nslookup *)",
      "Bash(aws *)", "Bash(gcloud *)", "Bash(az *)", "Bash(kubectl *)",
      "PowerShell(Invoke-WebRequest *)", "PowerShell(Invoke-RestMethod *)", "PowerShell(curl.exe *)",
      "PowerShell(Resolve-DnsName *)", "PowerShell(Test-NetConnection *)",
      "PowerShell(aws *)", "PowerShell(gcloud *)", "PowerShell(az *)", "PowerShell(kubectl *)",
      "WebFetch", "WebSearch"
    ]
  }
}
```

A rule matches a command as Claude writes it, so the same program run by its full path or through `sh -c` is not covered: it is a prompt, not a sandbox. Add a rule for any other network tool you use. Claude Code's permission documentation lists an explicit ask rule among the actions no mode auto-approves, so it still prompts in auto and `bypassPermissions` modes, while `dontAsk` mode denies the call instead.

**Secrets, personal data and financial data.** Never paste them in full anywhere. `redact.py` masks them in evidence and leaves a fingerprint that ties findings together within one redactor run; redact the evidence for one finding in one run (fingerprints never match across runs), and the owner is told so they can rotate. That includes card numbers that pass the Luhn check and IBANs that pass the mod-97 check.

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
| `ownership-authorisation-review` | Object- and function-level authorisation, tenant isolation, a read-only two-test-account check | code-review, safe-validation |
| `money-handling-review` | Integer minor units, rounding, double-entry ledger, atomic balances, idempotency; `money_check.py` | code-review, data-review |
| `invoice-integrity-review` | Numbering, line, tax and total arithmetic, immutability, credit notes; `invoice_check.py` | code-review, data-review |
| `payment-integration-review` | Server-side amounts, webhook signatures, event de-duplication, fulfilment after success; `payment_check.py` | code-review, data-review |
| `refund-controls-review` | Refund limits, idempotency, original payment method, approval; `refund_check.py` | code-review, data-review |
| `quota-enforcement-review` | Atomic counters, every path enforced, fail closed, metering matches billing; `quota_check.py` | code-review, data-review |

## Install

As a Claude Code plugin:

```
claude plugin marketplace add afel6/defensive-audit-skills
claude plugin install defensive-audit-skills@defensive-audit-skills
```

To pin a release, add it as `afel6/defensive-audit-skills#v0.2.1`. The skills load as `defensive-audit-skills:<skill>`.

With section-team, give them to the security section:

```
node "<section-team plugin folder>/scripts/assign-skill.mjs" defensive-audit-skills:engagement-scope-gate security
```

Then repeat that command for each skill you want the section to use.

The eight scripts need Python 3.10 or later. They use only the standard library and never touch the network. The money checkers read JSON exports you produce from your own systems. The scanners the skills name (gitleaks, osv-scanner, syft, trivy, checkov, sigma-cli) are optional, installed by you, and never bundled.

## Limits

- These skills guide an audit; they are not a scanner or a penetration-testing tool. There is no active exploitation tooling here.
- `scope_check.py` grants permission; it does not throttle traffic. You and your tools keep to the rate limit, and the skills only instruct the order of the workflow.
- Redaction is pattern-based and catches common formats only. Read the output before sharing it.
- The payment-provider list in `scope_check.py` is not complete; the rule still holds for providers it does not name.
- The money checkers check the export they are given; they cannot see what the export leaves out.
- A KEV match is only as fresh as the feed you downloaded. The script warns when the copy is more than 7 days old.
- The model can be wrong. Confirm every finding, and check every CVE, ASVS or ATT&CK ID at its source before it goes into a report.
- Authorisation is your responsibility. A scope file records it; it does not create it. Nothing here is legal advice.
- **Model access.** The work here (code review, triage, detection engineering, posture checks) is within what generally available Claude models support. It does not need Anthropic's Cyber Verification Program (CVP), and these skills never try to get around model safeguards. CVP Defense Access can reduce false-positive interruptions for verified security professionals; individuals apply through Anthropic's official route. It changes none of the rules above. CVP access covers internal use by default: your own systems, and bug bounty work you do independently. Security work for clients is external use and needs CVP's separate approval for each service first. See https://support.claude.com/en/articles/14604842-cyber-verification-program.

## Security reports

To report a guardrail bypass, unsafe instructions in a skill or a checker that fails open, follow [SECURITY.md](SECURITY.md). Do not put the details in a public issue.

## Sources and licences

The code and skills are under Apache-2.0 (see LICENSE and NOTICE). Nothing third-party is bundled; the only third-party wording reproduced is MITRE CWE entry names and a few ATT&CK technique and tactic names, with MITRE's notices in NOTICE. SOURCES.md lists the sources and tools the skills link to or rely on, with the licence or terms read at each official source (where a site refuses automated reads, SOURCES.md says so). It also lists what was left out and why:
- CIS Controls are not cited (CC BY-NC-ND).
- The OWASP Top 10 is not cited (its licence statements conflict).
- ASVS and the OWASP API Security Top 10 2023 are cited by ID only (CC BY-SA 4.0).
- MITRE CWE entries are cited by ID and name, and ATT&CK techniques by ID with a few technique and tactic names, under MITRE's terms of use (notices in NOTICE).
- ISO 4217 and ISO 13616 are named only; no ISO code list or table is included.
- SigmaHQ rules are not copied (DRL 1.1); the Sigma skill says what an adapted rule must keep.

docs/research-verification.md records the research claims that were checked, and which were wrong.

## Build standard

The 0.2.0 release was built to a locked spec, [docs/SPEC_LOCK.md](docs/SPEC_LOCK.md). Its traceability matrix maps every requirement to a skill, a test and an evidence anchor, and `tests/test_traceability.py` checks every row.

Every skill was checked with the maintainer's `how-to-build-a-skill` standard. That standard was first applied in 0.2.0; the 0.1.x skills were built without it and failed its checker. Section 7 of the spec lists each finding and its disposition. Two of its checks assume a different repo layout (tests under `scripts/tests`, and a root `install.py`): SBC-10 fails on the 8 scripts for that layout reason, and SBC-12 is not run. Both are recorded with equivalent evidence, never as passes, and CI runs every other check with `--strict`.

## Development

```
python -I -m unittest discover -s tests -v
```

CI runs:
- the tests on Ubuntu, Windows and macOS (Python 3.13) and on Python 3.10, including the Windows checks in `tests/test_windows.py` (paths with spaces and non-ASCII characters, CRLF input, a cp1252 console, LF checkout);
- `claude plugin validate . --strict`.
