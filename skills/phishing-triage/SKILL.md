---
name: phishing-triage
description: Triage a reported suspicious email that the requester's organisation received - read headers and authentication results, defang and assess links and attachments without opening them, find other recipients from the owner's mail logs, and recommend containment. Use when someone reports a phishing email or asks whether a message is malicious.
license: Apache-2.0
---

# Phishing triage

## Before you start

1. Follow the `engagement-scope-gate` skill first (its folder sits next to this one). A reported message (.eml file or full headers) and mail logs the owner gave you are tier 0: record who owns them and that they asked. Querying a live mail system needs the scope check, and goes ahead only on exit 0:
   `python ../engagement-scope-gate/scripts/scope_check.py scope.json --target <asset> --test log-review`
2. Test types this skill uses: `log-review` (tier 0).
3. Pass evidence through `../engagement-scope-gate/scripts/redact.py` before writing it down, and tell the owner about any secret or personal data you see. Recipient addresses are personal data.

## Never

- No denial of service, load or stress testing, high-volume fuzzing, brute force, password spraying or credential stuffing.
- Never use, test or replay a credential, token, key or session found during the audit, not even to confirm it works. Report it and have the owner rotate it.
- No data exfiltration: read the minimum needed to prove a finding, copy nothing out, keep evidence redacted.
- No persistence, backdoors, new accounts or lateral movement. No change to a system except an owner-approved fix or containment step, logged with who approved it.
- No exploit code, payloads or evasion techniques. A proof of concept is only the smallest non-destructive step that confirms a finding on an owned, in-scope system.
- Stop on impact: errors, slowdowns, lockouts, alerts or anything unexpected means stop all testing, tell the owner's contact, and record it.
- In this skill also: never click, fetch, preview or resolve the message's links; never open or run its attachments; never reply to, forward to or contact the sender; never send test emails.

## Workflow

1. **Get the original.** Ask for the .eml file or the full headers, not a forward that strips them.
2. **Headers.**
   - From, Reply-To and Return-Path, and whether they match.
   - Display-name tricks, such as an executive's name on an outside address.
   - The `Received` chain, especially the first external hop.
   - `Authentication-Results`: SPF, DKIM and DMARC, pass or fail, and alignment with the From domain.
   - The message date against the received times.
3. **Links.**
   - Extract every link and defang it in all notes (`hxxps://example[.]com`).
   - Compare the shown text with the real target.
   - Look for lookalike domains (swapped characters, extra words, new TLDs) and for shorteners.
   - Check reputation only through the owner's own security tools.
4. **Attachments.** Record the name, type, size and SHA-256 hash of a saved copy (`sha256sum` or `certutil -hashfile <file> SHA256`), without opening it. Red flags: macros, password-protected archives, HTML attachments, double extensions.
5. **Spread.** From the owner's mail logs, find who else received it and who clicked, replied or entered credentials.
6. **Verdict.** Phishing, spam, legitimate or unclear, with reasons. The ATT&CK technique is Phishing, T1566 (.001 attachment, .002 link); check the ID at https://attack.mitre.org/.
7. **Containment for the owner.**
   - Block the sender, domain and URLs at the mail gateway and web proxy.
   - Remove the message from mailboxes.
   - Reset passwords and revoke sessions for users who entered credentials, then watch their sign-ins with `alert-and-auth-log-triage`.

## Report

Write the result into `../engagement-scope-gate/references/report-template.md`: verdict, header evidence, defanged indicators, attachment hashes, affected recipients (redacted) and containment steps. Then close out as the gate skill says.
