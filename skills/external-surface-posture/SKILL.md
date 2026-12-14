---
name: external-surface-posture
description: Passive review of an owned website's or domain's public posture - HTTP security headers and cookies, TLS versions and certificates, DNS records (SPF, DMARC, CAA, DNSSEC, dangling CNAMEs) and an inventory of exposed hostnames from public records. Use when asked to check a site's headers, TLS, DNS or attack surface. No port or vulnerability scanning.
license: Apache-2.0
---

# External surface posture

## Before you start

1. Follow the `engagement-scope-gate` skill first (its folder sits next to this one). Every check here sends traffic to a system, so each host needs the scope check and goes ahead only on exit 0:
   `python ../engagement-scope-gate/scripts/scope_check.py scope.json --target <host> --test <type>`
2. Test types this skill uses: `surface-inventory`, `header-check`, `tls-check`, `dns-check` (tier 1, passive).
3. Pass evidence through `../engagement-scope-gate/scripts/redact.py` before writing it down, and tell the owner about any secret or personal data you see.

## Never

- No denial of service, load or stress testing, high-volume fuzzing, brute force, password spraying or credential stuffing.
- Never use, test or replay a credential, token, key or session found during the audit, not even to confirm it works. Report it and have the owner rotate it.
- No data exfiltration: read the minimum needed to prove a finding, copy nothing out, keep evidence redacted.
- No persistence, backdoors, new accounts or lateral movement. No change to a system except an owner-approved fix or containment step, logged with who approved it.
- No exploit code, payloads or evasion techniques. A proof of concept is only the smallest non-destructive step that confirms a finding on an owned, in-scope system.
- Stop on impact: errors, slowdowns, lockouts, alerts or anything unexpected means stop all testing, tell the owner's contact, and record it.
- In this skill also: no port scans, directory guessing, crawling or vulnerability scanners. Those are active tests and are not part of it.

## Workflow

1. **Inventory (`surface-inventory`).** List hostnames from the owner's own DNS zone export and asset list, plus a certificate transparency search for the owner's domains. Check every host against the scope before any other step. A host that is not in scope goes into the report as "found, not in scope" and is not touched.
2. **Headers (`header-check`).** One ordinary request per in-scope URL, for example `curl -sS -o /dev/null -D - https://<host>/`. Look for:
   - HTTP redirecting to HTTPS, and `Strict-Transport-Security` with a long `max-age` (a year or more) and `includeSubDomains` where every subdomain serves HTTPS.
   - `Content-Security-Policy` present, scripts not allowed from `'unsafe-inline'` where it can be avoided, and `frame-ancestors` set (or `X-Frame-Options`).
   - `X-Content-Type-Options: nosniff` and a `Referrer-Policy`.
   - Session cookies marked `Secure`, `HttpOnly` and `SameSite`.
   - No version banners in `Server` or `X-Powered-By`.
3. **TLS (`tls-check`).** One handshake: `openssl s_client -connect <host>:443 -servername <host> </dev/null`. Check the chain, the hostname match, expiry (flag under 30 days), key size, and that TLS 1.0 and 1.1 handshakes fail. testssl.sh gives a fuller view, but it opens many connections. Run it on one host at a time, and only when `tls-check` is in scope and the owner accepts the load. It is a user-installed tool, never bundled here.
4. **DNS (`dns-check`).**
   - SPF: one `v=spf1` TXT record, ending in `-all` or `~all`, within the 10-lookup limit.
   - DMARC: a `_dmarc.<domain>` TXT record. `p=quarantine` or `p=reject` enforces; `p=none` only monitors.
   - CAA records naming the certificate authorities in use, DNSSEC status (`dig +dnssec`), and MX records.
   - Dangling CNAMEs: a CNAME pointing at a cloud resource that no longer exists is a subdomain-takeover risk. Report it. Never register, claim or create the missing resource to prove the point.
5. **Rank.** Issues on internet-facing login, payment and admin hosts come first, then expiring certificates and missing HSTS, then hardening gaps.

## Report

Write findings into `../engagement-scope-gate/references/report-template.md`, highest severity first, each with its evidence (the header or record, redacted), affected asset and remediation. Then fix, re-test with the same check, and close out as the gate skill says.
