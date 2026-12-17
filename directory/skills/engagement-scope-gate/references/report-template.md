# Security audit report: <engagement id>

Before sharing this file, inspect the complete report and manually redact any secrets, personal data or financial data. No automated redaction helper is included in this directory edition.

## 1. Scope and authorisation

| Item | Value |
|---|---|
| Engagement | <id> |
| Asset owner and approver | <name, role> |
| Authorisation document | <reference to written authorisation, or "tier 0: owner's request in this session, <date>"> |
| Tier(s) used | <0 offline review / 1 passive checks / 2 safe validation> |
| Assets in scope | <list> |
| Excluded | <list> |
| Test types allowed | <list> |
| Window (UTC) | <start> to <end> |

## 2. Summary

<Three to five sentences: what was reviewed, the most serious findings, and what to fix first.>

| Severity | Count |
|---|---|
| Critical | |
| High | |
| Medium | |
| Low | |
| Info | |

## 3. Findings (highest severity first)

Severity basis: how bad the impact would be, how easy the issue is to reach (internet-facing, authentication needed or not), and outside signals such as a listing in CISA's Known Exploited Vulnerabilities catalog. Give the advisory's own score when it has one. Never raise or lower a severity without saying why.

### F-01: <short title>

| Field | Value |
|---|---|
| Severity | <Critical / High / Medium / Low / Info>, because <one line> |
| Affected asset | <host, repo path, account, resource> |
| Found by | <test type, tier, tool or manual review, time UTC> |
| Evidence | <redacted excerpt, file:line, header, config key; no secrets, no personal data> |
| Reference | <for example an ASVS ID such as v5.0.0-1.2.3, an ATT and CK technique ID, a CVE ID; only IDs you checked> |
| Remediation | <specific change, owner, suggested deadline> |
| Status | <open / fixed / verified / risk accepted by <name>> |

## 4. Fix and re-test

| Finding | Fix (PR or ticket) | Re-test (how, when) | Result |
|---|---|---|---|
| F-01 | | | met / not met |

## 5. Close-out

- **Tested:** <each asset and test type actually run>
- **Not tested:** <in-scope assets or tests skipped, and why; everything out of scope>
- **Scope deviations:** <none, or what and who approved it>
- **Stop events:** <none, or time, what was running, impact, owner's decision>
- **Secrets or personal data found:** <kind and location only, the owner was told on <date>, rotation status>
- **Residual risk:** <what stays open and who accepted it>
- **Limits:** <tools' and reviewer's blind spots, for example "pattern-based secret scan", "no runtime testing">
