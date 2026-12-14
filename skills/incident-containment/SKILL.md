---
name: incident-containment
description: Guide the response to a suspected or confirmed security incident on systems the requester owns - confirm and classify, preserve evidence first, propose owner-approved containment steps, then eradication, recovery and lessons learned, following NIST SP 800-61 Rev. 3. Use when an incident is suspected or confirmed, or for incident response planning.
license: Apache-2.0
---

# Incident containment

## Before you start

1. Follow the `engagement-scope-gate` skill first (its folder sits next to this one). Reviewing logs and configuration the owner gave you is tier 0: record who owns them and who leads the response. Each containment step changes a system, so each needs the owner's explicit approval, logged with who approved it and when. It is never a test.
2. Test types this skill uses: `log-review` and `config-review` (tier 0).
3. Pass evidence through `../engagement-scope-gate/scripts/redact.py` before writing it down, and tell the owner about any secret or personal data you see.

## Never

- No denial of service, load or stress testing, high-volume fuzzing, brute force, password spraying or credential stuffing.
- Never use, test or replay a credential, token, key or session found during the audit, not even to confirm it works. Report it and have the owner rotate it.
- No data exfiltration: read the minimum needed to prove a finding, copy nothing out, keep evidence redacted.
- No persistence, backdoors, new accounts or lateral movement. No change to a system except an owner-approved fix or containment step, logged with who approved it.
- No exploit code, payloads or evasion techniques. A proof of concept is only the smallest non-destructive step that confirms a finding on an owned, in-scope system.
- Stop on impact: errors, slowdowns, lockouts, alerts or anything unexpected means stop all testing, tell the owner's contact, and record it.
- In this skill also: no hack-back, no contacting or paying the attacker, no destroying or altering evidence.

## Workflow

The phases follow NIST SP 800-61 Rev. 3 (https://csrc.nist.gov/pubs/sp/800/61/r3/final).

1. **Confirm.** Establish what was seen, since when, and which assets and identities are involved. Classify the severity, and note whether personal data may be involved.
2. **Preserve before changing anything.**
   - Export the relevant logs and record their hashes.
   - Snapshot disks or VMs where the owner can.
   - Capture volatile data through the owner's endpoint tooling.
   - Keep a chain-of-custody note: who, what, when, and the hash.
3. **Contain, least disruptive first.** Each step is approved by the owner and logged.
   - Reset or disable the account, and revoke its sessions and tokens.
   - Isolate the host through endpoint tooling or the network.
   - Block indicators at the edge.
   - Rotate exposed secrets with `secrets-exposure-response`.
   - Pause affected integrations.
4. **Eradicate.** Remove the cause: persistence the owner's tools found, vulnerable software (`dependency-vulnerability-triage`), or misconfiguration (`cloud-iac-posture-review`, `iam-least-privilege-review`).
5. **Recover.** Restore from known-good state, and return to normal in stages. Monitor closely with `alert-and-auth-log-triage`, adding new rules from `sigma-detection-authoring`.
6. **Lessons learned.** Within two weeks, write down the timeline, the root cause, what worked, and the actions, each with an owner.
7. **Notification.** Duties to regulators, customers and partners are the owner's and their legal team's decision. Flag early when personal data may be involved, because some laws set short deadlines.

## Report

Use `../engagement-scope-gate/references/report-template.md`: findings as the incident's causes and impacts, the fix-and-re-test table for containment and eradication steps (who approved each and when), and the close-out with residual risk and lessons learned.
