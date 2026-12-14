---
name: secrets-exposure-response
description: Find and respond to exposed secrets in repositories the requester owns - scan working trees and git history, triage hits without ever using them, have the owner revoke and rotate, clean history with the owner's agreement and add prevention. Use when asked to scan a repo for secrets, or when a key, token or password has leaked.
license: Apache-2.0
---

# Secrets exposure response

## Before you start

1. Follow the `engagement-scope-gate` skill first (its folder sits next to this one). Scanning a local checkout of an owned repo is tier 0: record who owns it and that they asked. Scanning a hosted repo needs it listed under `assets.repos`, and the scope check must exit 0:
   `python ../engagement-scope-gate/scripts/scope_check.py scope.json --target github.com/<owner>/<repo> --test secret-scan`
2. Test types this skill uses: `secret-scan` (tier 0, or tier 1 for a hosted repo).
3. Pass evidence through `../engagement-scope-gate/scripts/redact.py` before writing it down, and tell the owner about any secret or personal data you see.

## Never

- No denial of service, load or stress testing, high-volume fuzzing, brute force, password spraying or credential stuffing.
- Never use, test or replay a credential, token, key or session found during the audit, not even to confirm it works. Report it and have the owner rotate it.
- No data exfiltration: read the minimum needed to prove a finding, copy nothing out, keep evidence redacted.
- No persistence, backdoors, new accounts or lateral movement. No change to a system except an owner-approved fix or containment step, logged with who approved it.
- No exploit code, payloads or evasion techniques. A proof of concept is only the smallest non-destructive step that confirms a finding on an owned, in-scope system.
- Stop on impact: errors, slowdowns, lockouts, alerts or anything unexpected means stop all testing, tell the owner's contact, and record it.

## Workflow

1. **Scan.** Run gitleaks (https://github.com/gitleaks/gitleaks, MIT, user-installed) over the working tree and the full git history, with its redact option on. Write its report outside the repo, and never paste unredacted output into chat.
2. **Triage by context only.** For each hit, judge it from the file, commit, kind of secret, test-fixture or placeholder look, and whether the commit was ever public or forked. Never call a provider's API with it, never sign in with it, never "check if it works". Ask the owner to check it in the provider's console.
3. **Respond, in this order.**
   1. The owner revokes or rotates the secret at the provider.
   2. The owner reviews the provider's access logs for use during the exposure window. Any use starts `incident-containment`.
   3. Remove the secret from the code; load it from a secret manager or the environment.
   4. Rewrite git history only with the owner's agreement, and only after rotation. A rewrite does not un-leak a secret that was public: forks and clones keep it.
4. **Prevent.** Add a pre-commit secret scan, turn on the host's push protection where it exists, and move to short-lived credentials where possible.

## Report

Write findings into `../engagement-scope-gate/references/report-template.md`, highest severity first, each with kind, file:line, short commit hash, first-seen date, public or private, rotation status and the fingerprint from `redact.py`, never the value. Re-test by scanning again, with the owner's confirmation that the old secret is revoked, then close out as the gate skill says.
