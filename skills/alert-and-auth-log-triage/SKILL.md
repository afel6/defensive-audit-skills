---
name: alert-and-auth-log-triage
description: Triage security alerts and authentication logs the requester provides - build a timeline, spot brute force, password spraying, MFA fatigue, impossible travel and suspicious successful sign-ins, map behaviour to MITRE ATT&CK technique IDs, and give a verdict with next steps. Use for SOC alert triage, sign-in log reviews and questions like "is this login suspicious".
license: Apache-2.0
---

# Alert and authentication log triage

## Before you start

1. Follow the `engagement-scope-gate` skill first (its folder sits next to this one). Logs and alerts the owner gave you in this session are tier 0: record who owns them and that they asked. Querying a live logging system needs the scope check, and goes ahead only on exit 0:
   `python ../engagement-scope-gate/scripts/scope_check.py scope.json --target <asset> --test log-review`
2. Test types this skill uses: `log-review` (tier 0).
3. Pass evidence through `../engagement-scope-gate/scripts/redact.py` before writing it down, and tell the owner about any secret or personal data you see. Usernames, IP addresses and locations are personal data: keep only what the verdict needs.

## Never

- No denial of service, load or stress testing, high-volume fuzzing, brute force, password spraying or credential stuffing.
- Never use, test or replay a credential, token, key or session found during the audit, not even to confirm it works. Report it and have the owner rotate it.
- No data exfiltration: read the minimum needed to prove a finding, copy nothing out, keep evidence redacted.
- No persistence, backdoors, new accounts or lateral movement. No change to a system except an owner-approved fix or containment step, logged with who approved it.
- No exploit code, payloads or evasion techniques. A proof of concept is only the smallest non-destructive step that confirms a finding on an owned, in-scope system.
- Stop on impact: errors, slowdowns, lockouts, alerts or anything unexpected means stop all testing, tell the owner's contact, and record it.

## Workflow

1. **Intake.** Note the source, time range, time zone (convert everything to UTC) and the fields present.
2. **Timeline.** Build one per entity: user, source IP, device and host.
3. **Patterns.** Cite technique IDs only after checking them at https://attack.mitre.org/. Cite the ID; do not copy MITRE's descriptions.
   - Brute force (T1110): many failures against one account.
   - Password spraying (T1110.003): a few attempts each against many accounts, from one source or network.
   - MFA fatigue (T1621): repeated MFA prompts denied or ignored, then one approved.
   - Valid account misuse (T1078): success after failures, a new country or device, impossible travel, legacy protocols, rarely used admin portals, off-hours privileged use.
   - Follow-on activity: new inbox rules, a new MFA method, app or token consent, mass downloads.
4. **Verdict per alert.** True positive, benign true positive (real but expected), false positive, or needs more data, with the redacted log lines that support it.
5. **Next steps.** True positives go to `incident-containment`. Recurring false positives go to `sigma-detection-authoring` as tuning work.

## Report

Write findings into `../engagement-scope-gate/references/report-template.md`, highest severity first, each with verdict, timeline excerpt (redacted), affected accounts or hosts, technique IDs and recommended action. Then close out as the gate skill says.
