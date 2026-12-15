# SPEC_LOCK: defensive-audit-skills 0.2.0

Locked on 2026-12-15, before any 0.2.0 skill was written. This file is the contract for the release. A requirement counts as done only when its row in the traceability matrix (section 6) names:
- a skill or repo file;
- a test that exists;
- an evidence anchor that is present in that file.

The matrix test must also pass in CI on the released head. Any row without all of that is a gap, and the release notes must say so.

Changes to this spec after the lock are appended to section 8 with a reason. Locked rows are never edited silently.

## 1. Assumptions

- **A1, "Dominic ownership".** Nothing in the maintainer's session context says what Dominic owns. The only match in the maintainer's notes and transcripts was "Dominican Republic", in a country list. As the maintainer instructed, Dominic ownership is treated as the **ownership and authorisation domain**: who owns a resource, and whether the system checks that ownership on every access. It is covered by the `ownership-authorisation-review` skill. If Dominic means something else, this assumption must be revised and the row re-planned.
- **A2, payment infrastructure.** "No testing against third-party payment infrastructure" includes provider sandboxes and test modes. An audit never calls a payment provider's API, live or test. Safe validation touches only the owner's own systems, and the owner runs any provider test-mode flow themselves.
- **A3, money data.** The money, invoice, payment, refund and quota checkers read JSON exports that the owner produces from their own systems. They never connect to a database, an API or a provider.

## 2. Scope of 0.2.0

The release adds six skills:
- `ownership-authorisation-review`
- `money-handling-review`
- `invoice-integrity-review`
- `payment-integration-review`
- `refund-controls-review`
- `quota-enforcement-review`

It also retrofits the existing eleven skills to the `how-to-build-a-skill` standard. Every skill, old and new, keeps the shared guardrails in section 3.

## 3. Cross-cutting guardrails (every skill)

- Written scope first. Each skill loads `engagement-scope-gate`, which checks the owner's scope file.
- Passive and read-only by default.
- The shared Never list, identical in every skill:
  - no denial of service, brute force, use of found credentials, exfiltration, persistence, lateral movement, exploit code or social engineering;
  - stop on impact;
  - redact secrets, personal data and financial data.
- Money, payment, refund and quota work stays on owned or authorised systems:
  - no real transactions;
  - no payment-provider abuse;
  - no testing against third-party payment infrastructure.
- `scope_check.py` refuses targets on known payment-provider domains, whatever a scope file says.
- `redact.py` also masks card numbers (Luhn-valid) and IBANs (mod-97-valid).

## 4. Areas

Each area states its defensive purpose, in-scope assets, passive checks, safe validation (only under `engagement-scope-gate`, test type `safe-validation` or `retest`), findings and severity, fix guidance, and re-test.

### 4.1 Ownership and authorisation (A1, "Dominic ownership"): `ownership-authorisation-review`

- **Purpose:** find places where a user can read, change or delete a resource they do not own, or use a function their role does not allow.
- **Assets:** the owner's application code, API routes, data-access layer and access policies; two owner-provided test accounts on the owner's staging system.
- **Passive checks:**
  - Every fetch, update and delete by ID checks owner or tenant on the server.
  - Queries are scoped by tenant.
  - Admin and role functions are guarded on the server.
  - Ownership never comes from the client.
  - Ownership transfer needs re-authentication and is audited.
- **Safe validation:**
  - Using the owner's two test accounts on staging, request account B's resource with account A's session, read-only, one request per check. Expect 403 or 404.
  - Never write or delete, and never use real user accounts.
- **Severity:**
  - Critical: cross-tenant read or write of personal or financial data.
  - High: role bypass within a tenant.
  - Medium: enumeration or existence disclosure.
- **Fix:** one central authorisation check, deny by default, queries scoped by owner or tenant. Opaque IDs alone are not a fix.
- **Re-test:** repeat the same cross-account request, and add a regression test to the owner's repo.

### 4.2 Money handling: `money-handling-review`, script `money_check.py`

- **Purpose:** find money stored or calculated in ways that lose, invent or misplace value.
- **Assets:** the owner's code that stores or calculates amounts, and the owner's ledger export (JSON).
- **Passive checks:**
  - Amounts are integer minor units or a decimal type, never binary floating point.
  - Every amount carries its currency.
  - One explicit rounding rule.
  - Client-supplied amounts are never trusted.
  - The ledger is append-only and double-entry.
  - Balance updates are atomic.
  - Money-moving operations are idempotent and audited.
- **Script checks** (`money_check.py`, data-review):
  - Each transaction's entries sum to zero per currency.
  - Amounts are integers.
  - Currency codes are three uppercase letters.
  - No duplicate entry IDs.
  - No duplicate idempotency keys.
- **Safe validation:** only in the owner's local tests or a staging system with test accounts, for example a failing unit test that shows a float rounding loss. Never move real money.
- **Severity:**
  - Critical: an imbalance or a non-atomic balance update that lets value be created or spent twice.
  - High: float arithmetic on charged amounts.
  - Medium: missing currency or an unclear rounding rule.
- **Fix:** minor units or a decimal type, one rounding function, database transactions or row locks, idempotency keys, append-only entries.
- **Re-test:** run `money_check.py` on a fresh export, and run the owner's regression tests.

### 4.3 Invoices: `invoice-integrity-review`, script `invoice_check.py`

- **Purpose:** find invoices whose numbers, totals or tax are wrong, can be changed after issue, or are exposed to the wrong person.
- **Assets:** the owner's invoicing code and templates, and the owner's invoice export (JSON).
- **Passive checks:**
  - Numbering is unique, with gaps flagged for the owner to confirm against their jurisdiction.
  - Line totals equal quantity times unit price.
  - The invoice total equals the sum of lines plus tax.
  - Rounding is in minor units.
  - Issued invoices are immutable; corrections are made by credit note.
  - Invoice access is owner-checked (see 4.1).
  - Rendered fields are escaped.
  - Personal data is kept to a minimum.
- **Script checks** (`invoice_check.py`):
  - duplicate numbers;
  - gaps within a series;
  - line arithmetic;
  - total arithmetic;
  - currency consistency within an invoice;
  - negative-total invoices that should be credit notes.
- **Safe validation:** on staging with a test account, create an invoice whose name field holds a harmless markup marker, and check that the output shows it as text. No script payloads.
- **Severity:**
  - Critical: an invoice readable by another customer.
  - High: wrong totals or tax, or an issued invoice that can be edited.
  - Medium: numbering gaps the owner cannot explain.
- **Fix:** compute totals on the server from stored line items, keep invoices immutable after issue, use credit notes, escape output in templates.
- **Re-test:** run `invoice_check.py` on a fresh export, and render the marker again.

### 4.4 Payments: `payment-integration-review`, script `payment_check.py`

- **Purpose:** find payment integrations where the amount, the confirmation or the card data can be wrong, forged or exposed.
- **Assets:** the owner's checkout and webhook code, configuration, and the owner's export of orders and payment events (JSON).
- **Passive checks:**
  - The server sets amount and currency.
  - Webhook signatures are verified, with a time tolerance and a constant-time comparison.
  - Webhook events are de-duplicated by event ID.
  - Payment creation is idempotent.
  - The payment state machine cannot be skipped.
  - Orders are fulfilled only after a server-confirmed success.
  - Full card numbers and CVV are never stored or logged.
  - API keys stay on the server, with test and live keys separate.
- **Script checks** (`payment_check.py`):
  - duplicate provider event IDs processed more than once;
  - captured amount or currency different from the order;
  - orders fulfilled without a succeeded payment.
- **Safe validation:** on the owner's staging only, send a webhook with a missing or wrong signature to the owner's own endpoint, and expect it rejected with no state change. Never call the payment provider (A2), never use real cards, and never make a real transaction.
- **Severity:**
  - Critical: unsigned webhooks accepted, or the client sets the amount.
  - High: duplicate fulfilment, or card data in logs.
  - Medium: missing idempotency on create.
- **Fix:** verify signatures, use a server-side price list, add idempotency keys, de-duplicate events, run a state machine, use the provider's hosted fields for card data.
- **Re-test:** run `payment_check.py` on a fresh export, and send the bad-signature webhook again.

### 4.5 Refunds: `refund-controls-review`, script `refund_check.py`

- **Purpose:** find refund paths that pay out more than was captured, pay twice, pay to the wrong place, or skip approval.
- **Assets:** the owner's refund code and approval rules, and the owner's export of payments and refunds (JSON).
- **Passive checks:**
  - Refunds never exceed captured minus prior refunds, checked atomically on the server.
  - Refund creation is idempotent.
  - Refunds go to the original payment method only.
  - Large refunds need a second approver.
  - There is an audit trail.
  - Refunds after a chargeback are blocked.
  - Partial-refund arithmetic is in minor units.
- **Script checks** (`refund_check.py`):
  - refunds totalling more than captured;
  - a currency different from the payment;
  - refunds on payments that did not succeed;
  - duplicate refund IDs or idempotency keys;
  - refunds over the approval threshold with no approver.
- **Safe validation:** only in the owner's local tests, or on staging where the payment provider is mocked or stubbed (A2).
- **Severity:**
  - Critical: an over-refund or a double refund is possible.
  - High: refunds to another payment method, or no idempotency.
  - Medium: no approval or no audit trail.
- **Fix:** atomic remaining-amount check, idempotency keys, refunds tied to the original payment, maker-checker approval, audit records.
- **Re-test:** run `refund_check.py` on a fresh export, and run the owner's regression tests.

### 4.6 Quotas: `quota-enforcement-review`, script `quota_check.py`

- **Purpose:** find usage limits that are not enforced, can be raced past, or disagree with what is billed.
- **Assets:** the owner's limit and metering code and configuration, and the owner's usage export and limit table (JSON).
- **Passive checks:**
  - Limits are enforced on the server, per tenant or key.
  - Counters are atomic, with no check-then-increment.
  - Window semantics are clear.
  - Every path is enforced: API, batch, retries and webhooks.
  - Expensive operations are limited.
  - Enforcement fails closed.
  - Metering for billing matches enforcement.
- **Script checks** (`quota_check.py`):
  - windows where usage exceeds the limit;
  - non-positive usage events;
  - duplicate usage event IDs (double metering);
  - tenants with usage and no limit.
- **Safe validation:** a configuration or code read, plus at most one request beyond the limit on an owner test account in staging. That request must be inside the window and under the rate limit. Never bursts, never production, never exhausting shared quotas.
- **Severity:**
  - High: no enforcement on a paid or expensive resource, or a metering mismatch that affects billing.
  - Medium: a race that allows overrun, or failing open.
- **Fix:** atomic counters, one enforcement point, fail closed, metering and enforcement from the same events.
- **Re-test:** run `quota_check.py` on a fresh export, and send the single over-limit request again.

## 5. Skill-build standard (`how-to-build-a-skill`) and Windows

The standard was not used for 0.1.0 or 0.1.1. It was first applied to this repository on 2026-12-15. Its checker (`skill-build-check.py`) failed all eleven 0.1.x skills. The baseline findings and their dispositions are in section 7.

- **Every skill:**
  - closed frontmatter, with `name` matching the folder;
  - a description of at most 400 characters with clear triggers;
  - a `skill.yaml` with `name`, `title`, `description`, `category` and `include_in_prompt`, whose description matches SKILL.md.
- **Bundled files:** named as `${CLAUDE_SKILL_DIR}/<path>`. No path leaves the skill folder; other skills load `engagement-scope-gate` instead of reaching into it.
- **Every script:**
  - standard library only;
  - exit 0, 1 or 2;
  - one clean line on bad input;
  - a non-zero exit on a missing path, an empty file, an empty folder and unreadable bytes;
  - a `--self-test`;
  - every file opened with an encoding.
- **SOURCES.md:** one top-level `- ` bullet per source, stating its licence and `Cited in:`.
- **Windows:**
  - paths with spaces and non-ASCII characters work;
  - CRLF input parses;
  - output never crashes on a cp1252 console;
  - the repo checks out with LF on every OS (`.gitattributes`).

## 6. Traceability matrix

Columns:
- **ID:** the locked requirement.
- **Skill:** a skill folder, or `repo` for a repo-wide file.
- **Test:** `file::Class::method` in `tests/`.
- **Evidence:** a literal anchor that must appear in the skill's SKILL.md, or `path: anchor` for a repo file.

`tests/test_traceability.py` checks every row.

<!-- matrix:start -->
| ID | Requirement | Skill | Test | Evidence |
|---|---|---|---|---|
| GR-01 | Every skill starts from the written scope gate | repo | test_repo.py::Skills::test_every_skill_loads_the_gate | skills/secure-code-review/SKILL.md: Load the `engagement-scope-gate` skill |
| GR-02 | Passive and read-only by default | engagement-scope-gate | test_traceability.py::Matrix::test_every_row_is_traceable | the work is passive and read-only by default |
| GR-03 | Shared Never list, identical in every skill, including social engineering and financial data | repo | test_repo.py::Skills::test_every_skill_carries_the_same_guardrails | skills/money-handling-review/SKILL.md: No social engineering |
| GR-04 | Stop on impact | engagement-scope-gate | test_traceability.py::Matrix::test_every_row_is_traceable | ## Stop on impact |
| GR-05 | Redaction covers card numbers (Luhn) and IBANs (mod-97) | engagement-scope-gate | test_redact.py::Financial::test_cards_and_ibans_are_masked | card numbers that pass the Luhn check |
| GR-06 | Known payment-provider hosts are refused as targets | engagement-scope-gate | test_scope_check.py::Hardening::test_payment_providers_are_never_targets | third-party payment infrastructure |
| GR-07 | No real transactions, no payment-provider abuse and no provider calls, in the same words in all five money skills | repo | test_repo.py::Skills::test_money_skills_forbid_transactions_and_provider_calls | skills/quota-enforcement-review/SKILL.md: no real transactions and no payment-provider abuse |
| GR-08 | A new passive test type for owner data exports | engagement-scope-gate | test_scope_check.py::Classify::test_data_review_is_passive | `data-review` |
| OWN-01 | Purpose, and assumption A1 stated in the skill | ownership-authorisation-review | test_repo.py::Skills::test_every_skill_states_purpose_and_assets | "Dominic ownership" |
| OWN-02 | Passive ownership and authorisation checks | ownership-authorisation-review | test_traceability.py::Areas::test_every_passive_check_is_in_its_skill | checks owner or tenant on the server |
| OWN-03 | Safe validation with two owner test accounts, read-only | ownership-authorisation-review | test_traceability.py::Matrix::test_every_row_is_traceable | two test accounts the owner provides |
| OWN-04 | Severity rules | ownership-authorisation-review | test_traceability.py::Matrix::test_every_row_is_traceable | Cross-tenant read or write of personal or financial data |
| OWN-05 | Fix guidance | ownership-authorisation-review | test_traceability.py::Matrix::test_every_row_is_traceable | deny by default |
| OWN-06 | Re-test | ownership-authorisation-review | test_traceability.py::Matrix::test_every_row_is_traceable | Repeat the same cross-account request |
| MNY-01 | Passive money-handling checks | money-handling-review | test_traceability.py::Areas::test_every_passive_check_is_in_its_skill | never binary floating point |
| MNY-02 | Double-entry balance per currency | money-handling-review | test_money_check.py::Checks::test_unbalanced_transaction_is_a_finding | ${CLAUDE_SKILL_DIR}/scripts/money_check.py |
| MNY-03 | Integer minor units and currency codes | money-handling-review | test_money_check.py::Checks::test_fractional_amount_and_bad_currency | `MNY-CURRENCY` (medium) |
| MNY-04 | Duplicate entry IDs and idempotency keys | money-handling-review | test_money_check.py::Checks::test_duplicates_are_findings | `MNY-DUP-KEY` (high) |
| MNY-05 | Safe validation without moving money | money-handling-review | test_traceability.py::Matrix::test_every_row_is_traceable | Never move real money |
| INV-01 | Passive invoice checks | invoice-integrity-review | test_traceability.py::Areas::test_every_passive_check_is_in_its_skill | an issued invoice is immutable, and every correction is made by credit note |
| INV-02 | Numbering duplicates and gaps | invoice-integrity-review | test_invoice_check.py::Checks::test_duplicate_and_gap_numbers | ${CLAUDE_SKILL_DIR}/scripts/invoice_check.py |
| INV-03 | Line, tax and total arithmetic in minor units | invoice-integrity-review | test_invoice_check.py::Checks::test_arithmetic_mismatches | quantity times unit price |
| INV-04 | Currency consistency and negative totals | invoice-integrity-review | test_invoice_check.py::Checks::test_currency_and_negative_total | negative total |
| INV-05 | Safe validation with a harmless marker | invoice-integrity-review | test_traceability.py::Matrix::test_every_row_is_traceable | harmless markup marker |
| PAY-01 | Passive payment-integration checks | payment-integration-review | test_traceability.py::Areas::test_every_passive_check_is_in_its_skill | constant-time |
| PAY-02 | Duplicate provider events processed twice | payment-integration-review | test_payment_check.py::Checks::test_duplicate_events | ${CLAUDE_SKILL_DIR}/scripts/payment_check.py |
| PAY-03 | Captured amount or currency differs from the order | payment-integration-review | test_payment_check.py::Checks::test_amount_and_currency_mismatch | server sets amount and currency |
| PAY-04 | Fulfilled without a succeeded payment | payment-integration-review | test_payment_check.py::Checks::test_fulfilled_without_success | fulfilled only after |
| PAY-05 | Safe validation with a bad-signature webhook to the owner's endpoint | payment-integration-review | test_traceability.py::Matrix::test_every_row_is_traceable | wrong signature |
| REF-01 | Passive refund checks | refund-controls-review | test_traceability.py::Areas::test_every_passive_check_is_in_its_skill | original payment method |
| REF-02 | Over-refund beyond captured | refund-controls-review | test_refund_check.py::Checks::test_over_refund | ${CLAUDE_SKILL_DIR}/scripts/refund_check.py |
| REF-03 | Currency mismatch and refunds on unsucceeded payments | refund-controls-review | test_refund_check.py::Checks::test_currency_and_status | did not succeed |
| REF-04 | Duplicate refund IDs or keys; approval threshold | refund-controls-review | test_refund_check.py::Checks::test_duplicates_and_approval | second approver |
| REF-05 | Safe validation only with a mocked or stubbed provider | refund-controls-review | test_traceability.py::Matrix::test_every_row_is_traceable | mocked or stubbed |
| QTA-01 | Passive quota checks | quota-enforcement-review | test_traceability.py::Areas::test_every_passive_check_is_in_its_skill | check-then-increment |
| QTA-02 | Usage over the limit in a window | quota-enforcement-review | test_quota_check.py::Checks::test_over_limit_window | ${CLAUDE_SKILL_DIR}/scripts/quota_check.py |
| QTA-03 | Non-positive events, duplicate event IDs, tenants with no limit | quota-enforcement-review | test_quota_check.py::Checks::test_bad_events_and_missing_limits | double metering |
| QTA-04 | Safe validation: at most one over-limit request | quota-enforcement-review | test_traceability.py::Matrix::test_every_row_is_traceable | at most one request beyond the limit |
| SB-01 | `skill.yaml` with five keys; description at most 400 characters and equal to SKILL.md | repo | test_repo.py::Skills::test_skill_yaml_matches_frontmatter | skills/engagement-scope-gate/skill.yaml: include_in_prompt |
| SB-02 | Frontmatter closed; name equals folder; Agent Skills name rules | repo | test_repo.py::Skills::test_frontmatter_follows_the_agent_skills_spec | skills/payment-integration-review/SKILL.md: name: payment-integration-review |
| SB-03 | Bundled files named as `${CLAUDE_SKILL_DIR}/...`; no path leaves a skill; no bare script path | repo | test_repo.py::Skills::test_bundled_paths_use_the_skill_dir | skills/engagement-scope-gate/SKILL.md: ${CLAUDE_SKILL_DIR}/scripts/scope_check.py |
| SB-04 | Every script has `--self-test` and fails closed on missing, empty, folder and unreadable input | repo | test_scripts_contract.py::Contract::test_every_script_fails_closed_and_self_tests | skills/quota-enforcement-review/scripts/quota_check.py: --self-test |
| SB-05 | SOURCES.md bullets state a licence and "Cited in" for every external link | repo | test_repo.py::Licences::test_every_url_is_in_sources | SOURCES.md: Cited in: |
| SB-06 | `skill-build-check.py` run on every skill; every finding has a disposition in section 7 | repo | test_traceability.py::Matrix::test_skill_build_findings_have_dispositions | docs/SPEC_LOCK.md: ## 7. Skill-build findings |
| WIN-01 | Paths with spaces and non-ASCII characters | repo | test_windows.py::Windows::test_paths_with_spaces_and_non_ascii | tests/test_windows.py: café dir |
| WIN-02 | CRLF input parses | repo | test_windows.py::Windows::test_crlf_inputs | tests/test_windows.py: \r\n |
| WIN-03 | A cp1252 console never crashes the scripts | repo | test_windows.py::Windows::test_cp1252_console | tests/test_windows.py: cp1252 |
| WIN-04 | LF checkout on every OS | repo | test_windows.py::Windows::test_checkout_is_lf | .gitattributes: eol=lf |
| OWN-07 | Assets stated in the skill | ownership-authorisation-review | test_repo.py::Skills::test_every_skill_states_purpose_and_assets | **Assets.** The owner's application code |
| MNY-06 | Purpose and assets stated in the skill | money-handling-review | test_repo.py::Skills::test_every_skill_states_purpose_and_assets | **Purpose.** Find money stored or calculated |
| MNY-07 | Severity rules | money-handling-review | test_traceability.py::Matrix::test_every_row_is_traceable | Critical: an imbalance (`MNY-BALANCE`) |
| MNY-08 | Fix guidance | money-handling-review | test_traceability.py::Matrix::test_every_row_is_traceable | A transaction alone around a read-then-write still loses updates |
| MNY-09 | Re-test | money-handling-review | test_traceability.py::Matrix::test_every_row_is_traceable | Run the step 2 command on a fresh export |
| INV-06 | Purpose and assets stated in the skill | invoice-integrity-review | test_repo.py::Skills::test_every_skill_states_purpose_and_assets | **Purpose.** Find invoices whose numbers |
| INV-07 | Severity rules | invoice-integrity-review | test_traceability.py::Matrix::test_every_row_is_traceable | Critical: an invoice readable by another customer |
| INV-08 | Fix guidance | invoice-integrity-review | test_traceability.py::Matrix::test_every_row_is_traceable | keep invoices immutable after issue, correct them with a credit note |
| INV-09 | Re-test | invoice-integrity-review | test_traceability.py::Matrix::test_every_row_is_traceable | open the rendered output of the step 3 marker invoice again |
| PAY-06 | Purpose and assets stated in the skill | payment-integration-review | test_repo.py::Skills::test_every_skill_states_purpose_and_assets | **Purpose.** Find payment integrations |
| PAY-07 | Severity rules | payment-integration-review | test_traceability.py::Matrix::test_every_row_is_traceable | Critical: unsigned or wrongly signed webhooks accepted |
| PAY-08 | Fix guidance | payment-integration-review | test_traceability.py::Matrix::test_every_row_is_traceable | add idempotency keys to payment creation, de-duplicate events by ID |
| PAY-09 | Re-test | payment-integration-review | test_traceability.py::Matrix::test_every_row_is_traceable | send the bad-signature webhook again |
| REF-06 | Purpose and assets stated in the skill | refund-controls-review | test_repo.py::Skills::test_every_skill_states_purpose_and_assets | **Purpose.** Find refund paths |
| REF-07 | Severity rules | refund-controls-review | test_traceability.py::Matrix::test_every_row_is_traceable | Critical: an over-refund or a double refund is possible |
| REF-08 | Fix guidance | refund-controls-review | test_traceability.py::Matrix::test_every_row_is_traceable | maker-checker approval above a threshold |
| REF-09 | Re-test | refund-controls-review | test_traceability.py::Matrix::test_every_row_is_traceable | run only the owner's regression tests that stub the provider |
| QTA-05 | Purpose and assets stated in the skill | quota-enforcement-review | test_repo.py::Skills::test_every_skill_states_purpose_and_assets | **Purpose.** Find usage limits |
| QTA-06 | Severity rules | quota-enforcement-review | test_traceability.py::Matrix::test_every_row_is_traceable | High: no enforcement on a paid or expensive resource |
| QTA-07 | Fix guidance | quota-enforcement-review | test_traceability.py::Matrix::test_every_row_is_traceable | one enforcement point that every path goes through |
| QTA-08 | Re-test | quota-enforcement-review | test_traceability.py::Matrix::test_every_row_is_traceable | send the single over-limit request again |
| SB-07 | CI runs the skill-build checker on every skill | repo | test_repo.py::Manifests::test_ci_runs_the_skill_build_checker | .github/workflows/ci.yml: skill-build-check.py |
<!-- matrix:end -->

## 7. Skill-build findings

These come from the `skill-build-check.py` baseline, run per skill on the 0.1.1 head (b4c4e74). All eleven skills exited 1.

The status column reflects the run on the 0.2.0 working tree: every one of the 17 skills exits 0 with `--only SBC-01,SBC-02,SBC-03,SBC-04,SBC-05,SBC-06,SBC-07,SBC-08,SBC-09,SBC-11,SBC-13`. CI's `skill-build-standard` job repeats that run on the pushed head.

| Finding | Skills | Disposition | Status |
|---|---|---|---|
| SBC-01: `skill.yaml` missing | all 11 | Add `skill.yaml` to every skill (SB-01) | fixed |
| SBC-01: description over 400 characters | sigma-detection-authoring (452) | Trim to at most 400; the test enforces it (SB-01) | fixed |
| SBC-07: `redact.py` exits 0 on an empty file and on unreadable bytes | engagement-scope-gate | Fail closed with exit 2 (SB-04) | fixed |
| SBC-07: no `--self-test` | scope_check.py, redact.py, kev_match.py | Add `--self-test` (SB-04) | fixed |
| SBC-06: `--json` option of kev_match.py not documented | dependency-vulnerability-triage | Document it | fixed |
| SBC-11: GitHub links have no SOURCES.md bullet entry | 8 skills | Convert SOURCES.md to bullets with a licence and "Cited in" (SB-05) | fixed |
| SBC-07 not run: the skill names no Python script | 10 skills without a script | Nothing to probe. Every skill that has a script passes SBC-07 | not applicable |
| SBC-02 skips local `__pycache__` folders | engagement-scope-gate, dependency-vulnerability-triage (local runs only) | Earlier local test runs left gitignored bytecode caches, which are never committed or installed. `tests/helpers.py` now sets `sys.dont_write_bytecode`, and CI's fresh checkout has no caches, so CI reads every file | not applicable |
| SBC-10: no test file under `scripts/tests` | three scripts | Layout N/A: this plugin keeps tests in `tests/`. Equivalent evidence: `tests/test_*.py` names each script, and `test_scripts_contract.py` checks every script | layout N/A |
| SBC-12: no `install.py` at the repo root | all | Layout N/A: this repo installs as a Claude Code plugin. Equivalent evidence: an isolated plugin install proof on the release head, with the installed scripts run from an unrelated folder | layout N/A |
| `--all` finds no skill at the repo root | repo | Layout N/A: the skills live under `skills/`, so the checker runs per skill folder | layout N/A |
| Relative paths `../engagement-scope-gate/...` in ten skills (the standard rejects paths that leave a skill) | 10 skills | Load the gate skill instead; name only the skill's own files as `${CLAUDE_SKILL_DIR}/...` (SB-03) | fixed |

## 8. Changes after the lock

These were made on 2026-12-15, after the adversarial review and the completeness critic. Each closes a gap the critic found; none loosens a guardrail.

1. **GR-07.**
   - The evidence was in one skill only, and the wording differed across the five money skills. All five now carry one canonical line.
   - The row now points at a repo-level test that checks that line in each of them.
2. **Evidence anchors made specific.** MNY-03 is now `` `MNY-CURRENCY` (medium) ``, MNY-04 is `` `MNY-DUP-KEY` (high) ``, and INV-01 is the immutability sentence. The old anchors ("integer minor units", "idempotency", "credit note") appeared several times, so they would survive deleting the check.
3. **Bundled rows split.**
   - MNY-05, INV-05, PAY-05, REF-05 and QTA-04 now trace safe validation only.
   - New rows trace each area's severity, fix and re-test: MNY-07 to 09, INV-07 to 09, PAY-07 to 09, REF-07 to 09, and QTA-06 to 08.
   - Purpose and assets: OWN-07, MNY-06, INV-06, PAY-06, REF-06 and QTA-05. The five money skills now state both in the body, not only in the description.
4. **SB-07 added.** The CI job `skill-build-standard` runs `skill-build-check.py`, from afel6/afel6-ai-engineering-skills at a pinned commit, on every skill. It runs every check except SBC-10 and SBC-12, which section 7 records as layout N/A.
5. **Clarification of section 4's safe-validation rule.**
   - A failing test in the owner's repo, on local test data, is tier 0 offline review and needs no scope file. 4.2 and 4.5 already allowed local tests; the ownership skill's local-test step is an addition to 4.1.
   - The rule "only under engagement-scope-gate, test type `safe-validation` or `retest`" applies to anything run against a staging or live system.
6. **Additions beyond section 4.** Each is passive, or stays inside the existing safety limits.
   - **4.2:** `MNY-INTEGER` also flags amounts of 10^18 minor units or more, so a huge value is a finding, not a crash. Staging validation needs the owner to confirm the provider is mocked or stubbed.
   - **4.3:**
     - New checks `INV-INTEGER` and `INV-NUMBER`.
     - A rendered marker (unescaped markup) is graded High.
     - Before the marker invoice is created, the owner confirms in writing that staging calls no payment provider and no e-invoicing system.
     - The re-test re-renders the same marker invoice. If it is gone, the owner creates a fresh test invoice, or the marker re-test is recorded as not run; the auditor makes no second write.
     - The rounding wording is tightened back to "rounding is in minor units".
   - **4.4:**
     - New checks `PAY-ORPHAN` and `PAY-INTEGER`.
     - Log extracts the owner provides are an added tier 0 asset (`log-review`), used only to confirm that no card data is logged.
     - The bad-signature webhook is sent only when the handler makes no call to the provider, or staging stubs it.
   - **4.5:** New checks `REF-INTEGER` and `REF-AMOUNT`. Approval thresholds are set per currency.
   - **4.6:** New check `QTA-BAD-TIME`. The owner sets the test account's limit low or fills its counter, so only the one over-limit request is sent.
7. **Second independent review (graded 6/10 on 2bfba01). Its findings and their fixes:**
   - **Passive-check rows.** OWN-02, MNY-01, INV-01, PAY-01, REF-01 and QTA-01 anchored one check each. They now point at `test_traceability.py::Areas::test_every_passive_check_is_in_its_skill`, which needs every passive-check bullet of each area in its skill.
   - **OWN-01.** The ownership skill now labels its purpose, and OWN-01 points at the purpose-and-assets test.
   - **Scripts.**
     - `scope_check.py` and `kev_match.py` exit 2 with one line on deep or oversized JSON (they printed a traceback before).
     - `redact.py` finds a valid card number after a quantity, a year, a letter or a dash, and finds two cards side by side; it missed these before, which let `--check` pass.
     - The five money checkers report an amount of 10^18 or more as their integer finding, and exit 2 on deep JSON. Every output line escapes control characters, so a record ID cannot forge a line.
   - **Money skill.** The re-test runs only the owner's tests that stub the provider and need no provider keys or network, as the refund skill already said.
8. **Checker behaviour beyond section 4.** All of it was found in that review. Each item is a stricter reading or a stated limit, not a loosened check.
   - **Payments.** A repeated order ID makes the export bad input (exit 2), because the script cannot tell which order a payment pays.
   - **Refunds.** A missing currency or a repeated payment ID makes the export bad input (exit 2).
   - **Invoices.**
     - Line arithmetic accepts a line total within half a minor unit of quantity times unit price, which is any correct rounding to whole minor units.
     - Gaps are found per series and per number prefix, so a yearly reset such as `2025-0099` then `2026-0001` is two sequences, not a gap.
   - **Money.** `MNY-DUP-KEY` flags an idempotency key used by more than one transaction. Entries that share one transaction may share its key.
