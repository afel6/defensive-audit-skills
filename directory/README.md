# Defensive Audit Skills — directory edition

This is the light directory edition of [Defensive Audit Skills](https://github.com/afel6/defensive-audit-skills), prepared for the Anthropic Claude plugin directory. It contains skills only: defensive security reviews that put written scope and authorisation first, remain passive by default, and use safe validation only when authorised.

## Included skills

- `alert-and-auth-log-triage` — triage security alerts and authentication logs.
- `cloud-iac-posture-review` — review cloud and infrastructure-as-code posture.
- `dependency-vulnerability-triage` — assess dependency vulnerabilities and prioritise fixes.
- `engagement-scope-gate` — establish authorisation, scope, safe workflow and reporting.
- `external-surface-posture` — passively review HTTP, TLS, DNS and exposed-hostname posture.
- `iam-least-privilege-review` — review identity and access permissions.
- `incident-containment` — guide owner-approved incident containment and recovery.
- `invoice-integrity-review` — review invoice numbering, arithmetic, integrity and access.
- `money-handling-review` — review money calculations, ledgers and balance handling.
- `ownership-authorisation-review` — review object-level and function-level authorisation.
- `payment-integration-review` — review payment amounts, webhooks and fulfilment controls.
- `phishing-triage` — triage reported suspicious email without opening attachments or links.
- `quota-enforcement-review` — review quota enforcement, counters and metering.
- `refund-controls-review` — review refund limits, idempotency and approvals.
- `secrets-exposure-response` — identify exposed secrets and guide safe rotation and response.
- `secure-code-review` — review owned source code for security issues.
- `sigma-detection-authoring` — author and validate original Sigma detections.

## Deliberately excluded

This bundle includes only each skill's `SKILL.md` and the Markdown report template. Helper scripts, hooks, executable code, MCP configuration, commands, agents, tests, evals, marketplace files, assets and runtime state are not included. Where the full edition uses a helper, this edition directs the reviewer to perform the check manually with the owner's authorised tooling.

The root plugin is unchanged by this bundle. For the complete repository and full edition, see [afel6/defensive-audit-skills](https://github.com/afel6/defensive-audit-skills).
