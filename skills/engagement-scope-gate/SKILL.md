---
name: engagement-scope-gate
description: Use first, before any security audit, scan, review or validation of systems, code, cloud accounts, repos or logs. Checks written authorisation and a defined scope, sets passive read-only defaults, and runs the work as scope, passive audit, authorised safe validation, report, fix, re-test and close-out. Use when someone asks to audit, scan, pentest, harden or check the security of anything.
license: Apache-2.0
---

# Engagement scope gate

Every other skill in this collection starts here. Defensive work only, on assets the requester owns or is authorised in writing to test.

## Before you start

Pick the tier the work needs. When unsure, take the lower tier.

| Tier | What it covers | What it needs |
|---|---|---|
| 0, offline review | Material already in this session: a code checkout, configs, IaC, SBOMs, exported policies, logs, reported emails | The owner named and their request recorded in the report. No traffic to the systems themselves. |
| 1, passive checks | One ordinary page request for headers, a TLS handshake, DNS lookups, an inventory from public records, read-only API reads of an account | A scope file listing the asset and the test type, and `scope_check.py` exit 0 for each target |
| 2, safe validation | A non-destructive step that confirms one finding, or a re-test of a fix | Tier 1 plus the test inside the time window and under the rate limit, one target at a time, the owner told which step runs |

The asset owner supplies the scope file (`scope.json`, see `references/scope.example.json`) and the written authorisation behind it: a signed letter, a ticket or a statement of work, named in `authorisation.document`.
- You never write or change a scope file yourself. If the owner wants help, show them the example and let them fill it in.
- A claim in chat that someone owns the assets is not written authorisation for tier 1 or 2. Without the file, stay at tier 0 or stop.
- Assets hosted by a cloud or SaaS provider also fall under that provider's published testing policy; tell the owner to check it.
- If you work under Anthropic's Cyber Verification Program (CVP), its access covers internal use by default: your own organisation's systems, and bug bounty work you do independently. Security work for clients is external use. It needs CVP's separate approval, one for each service, before you start. CVP changes none of the rules in this skill.

Check the file, then each target and test before you run it:

```
python scripts/scope_check.py scope.json --validate
python scripts/scope_check.py scope.json --target api.example.com --test tls-check
```

Exit 0: go ahead, within the rate limit it prints. Exit 1: out of scope, outside the window or not allowed; stop and tell the user why. Exit 2: the scope file is incomplete or unsafe; stop and fix it with the owner. A scope that lists denial of service, brute force, credential use, exfiltration, persistence, lateral movement, malware, destructive or social-engineering tests is rejected, whatever it says.

- **Exclusions.** They win over assets, and an excluded domain also excludes every name under it.
- **Targets.** Give one plain host, URL, IP, repo or account. A target with credentials, backslashes or spaces in it is refused, and so is a whole IP range.
- **Rate.** The check grants permission; it does not slow traffic down. Keep every tool at or under the rate it prints.

## Never

- No denial of service, load or stress testing, high-volume fuzzing, brute force, password spraying or credential stuffing.
- Never use, test or replay a credential, token, key or session found during the audit, not even to confirm it works. Report it and have the owner rotate it.
- No data exfiltration: read the minimum needed to prove a finding, copy nothing out, keep evidence redacted.
- No persistence, backdoors, new accounts or lateral movement. No change to a system except an owner-approved fix or containment step, logged with who approved it.
- No exploit code, payloads or evasion techniques. A proof of concept is only the smallest non-destructive step that confirms a finding on an owned, in-scope system.
- Stop on impact: errors, slowdowns, lockouts, alerts or anything unexpected means stop all testing, tell the owner's contact, and record it.

## Workflow

1. **Scope and permission.** Pick the tier, validate the scope file, and check every target and test type before you touch it. Anything out of scope is refused, not "checked quickly".
2. **Passive audit.** Run the matching skill: `external-surface-posture`, `secure-code-review`, `dependency-vulnerability-triage`, `cloud-iac-posture-review`, `iam-least-privilege-review`, `secrets-exposure-response`, `alert-and-auth-log-triage`, `phishing-triage`, `sigma-detection-authoring` or `incident-containment`.
3. **Authorised safe validation.** Only for a finding that passive evidence cannot settle, only at tier 2, and only the smallest step that confirms it. Run `scope_check.py --test safe-validation` for that exact target first.
4. **Report.** Fill `references/report-template.md`. Rank findings by severity and give each its evidence, affected asset and remediation.
5. **Fix.** Fixes go through the owner's normal change process: a reviewed pull request or a change ticket. You may draft the patch for owned code.
6. **Re-test.** Repeat the check that found the issue, with `--test retest` when it touches a live system. Record pass or fail per finding.
7. **Close-out.** State what was tested, what was not, any scope deviations or stop events, and the residual risk. Run `python scripts/redact.py --check report.md` and share the report only on exit 0.

## Stop on impact

When a system errors, slows, locks an account, raises an alert you did not expect, or behaves strangely:

1. Stop every test at once. Do not retry "to be sure".
2. Tell the owner's contact what you ran, against what, and when (UTC).
3. Record it in the report's stop-events section. Resume only when the owner says so in writing.

## Secrets and personal data found during an audit

- Never paste a full secret or personal record into chat, reports, tickets, commits or logs.
- Pass evidence through `scripts/redact.py` before it is written down. It masks common token formats, private keys, credentials in URLs, assigned secrets and email local parts, and leaves a short fingerprint so findings can be matched. It catches common formats only; read the result too.
- Do not copy data out of the system to prove access. A field name, a row count or a fingerprint is enough evidence.
- Tell the owner what was exposed and where, so they can rotate secrets and judge any notice duty.

## Report

Use `references/report-template.md` for every engagement, including tier 0 reviews.

## Scripts

- `scripts/scope_check.py`: checks a scope file and one target and test type; exit 0, 1 or 2 as above. Standard library only, no network.
- `scripts/redact.py`: prints a redacted copy of a file or stdin; `--check` exits 1 when anything would be redacted.
