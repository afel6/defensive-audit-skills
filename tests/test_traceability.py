"""SPEC_LOCK traceability: every locked requirement names a skill or repo file, a test that exists, and an evidence
anchor that is present in that file; the row set is pinned, so a deleted row fails; every skill-build finding has a
disposition, and only a fixed one counts as done. A row that fails here is a gap, not done."""
import re
import unittest

from helpers import ROOT, SKILLS

SPEC = ROOT / "docs" / "SPEC_LOCK.md"
TESTS = ROOT / "tests"
AREAS = ("GR", "OWN", "MNY", "INV", "PAY", "REF", "QTA", "SB", "WIN")
# Every requirement ID in section 6. A row is added or removed only together with a section 8 entry and this set.
EXPECTED_ROWS = {
    *(f"GR-{n:02d}" for n in range(1, 24)), *(f"OWN-{n:02d}" for n in range(1, 8)),
    *(f"MNY-{n:02d}" for n in range(1, 12)), *(f"INV-{n:02d}" for n in range(1, 11)),
    *(f"PAY-{n:02d}" for n in range(1, 12)), *(f"REF-{n:02d}" for n in range(1, 13)),
    *(f"QTA-{n:02d}" for n in range(1, 11)), *(f"SB-{n:02d}" for n in range(1, 17)),
    *(f"WIN-{n:02d}" for n in range(1, 5)),
}
# The first cell of every section 7 row, in order.
EXPECTED_SBC_FINDINGS = [
    "SBC-01: `skill.yaml` missing",
    "SBC-01: description over 400 characters",
    "SBC-07: `redact.py` exits 0 on an empty file and on unreadable bytes",
    "SBC-07: no `--self-test`",
    "SBC-06: `--json` option of kev_match.py not documented",
    "SBC-11: GitHub links have no SOURCES.md bullet entry",
    "SBC-07 not run: the skill names no Python script",
    "SBC-02 skips local `__pycache__` folders",
    "SBC-10: no test file under `scripts/tests`",
    "SBC-10 on a skill with no script",
    "SBC-12: no `install.py` at the repo root",
    "`--all` finds no skill at the repo root",
    "Relative paths `../engagement-scope-gate/...` in ten skills (the standard rejects paths that leave a skill)",
]
# Only a fixed finding is done. N/A, a FAIL kept for a layout reason and a check not run stay open items.
DONE = "fixed"
NOT_DONE = {"N/A", "FAIL (layout)", "not run"}
CHANGELOG = ROOT / "CHANGELOG.md"


def spec_text():
    return SPEC.read_text(encoding="utf-8")


def table_rows(block):
    rows = []
    for line in block.splitlines():
        if not line.startswith("| ") or set(line) <= set("|- "):
            continue
        rows.append([cell.strip() for cell in line.strip().strip("|").split(" | ")])
    return rows[1:]  # drop the header row


def matrix_rows():
    block = spec_text().split("<!-- matrix:start -->", 1)[1].split("<!-- matrix:end -->", 1)[0]
    return table_rows(block)


def evidence_file(skill, evidence):
    if skill == "repo":
        path, _, anchor = evidence.partition(": ")
        return ROOT / path, anchor
    return SKILLS / skill / "SKILL.md", evidence


# One phrase per passive-check bullet of each SPEC_LOCK section 4 area, as it appears in the skill: deleting any
# single check from a skill fails this test, not only the check its matrix row anchors.
PASSIVE_CHECKS = {
    "ownership-authorisation-review": [
        "checks owner or tenant on the server", "Queries are scoped by tenant",
        "Admin and role functions are guarded on the server", "Ownership never comes from the client",
        "Ownership transfer needs re-authentication and is written to an audit log"],
    "money-handling-review": [
        "never binary floating point", "every amount carries its currency", "one explicit rounding rule",
        "client-supplied amounts are never trusted", "the ledger is append-only and double-entry",
        "balance updates are atomic", "every money-moving operation has an idempotency key"],
    "invoice-integrity-review": [
        "invoice numbers are unique, and any gap is flagged", "each line total is quantity times unit price",
        "the invoice total is the sum of the lines plus tax", "rounding is in minor units",
        "an issued invoice is immutable, and every correction is made by credit note",
        "checks on the server that the caller owns the invoice", "every rendered field (page, PDF, email) is escaped",
        "the invoice holds only the personal data it needs"],
    "payment-integration-review": [
        "The server sets amount and currency", "a time tolerance on the signed timestamp and a constant-time comparison",
        "Webhook events are de-duplicated by event ID", "Payment creation is idempotent",
        "The payment state machine cannot be skipped", "Orders are fulfilled only after a server-confirmed success",
        "Full card numbers and CVV are never stored or logged",
        "API keys and signing secrets stay on the server, out of code and client bundles, with test and live keys separate"],
    "refund-controls-review": [
        "Refunds never exceed captured minus prior refunds, checked atomically on the server",
        "Refund creation is idempotent", "Refunds go to the original payment method only",
        "Large refunds need a second approver", "There is an audit trail",
        "Refunds after a chargeback or an open dispute on the same payment are blocked",
        "Partial-refund arithmetic is in integer minor units"],
    "quota-enforcement-review": [
        "Limits are enforced on the server, per tenant or key", "Counters are atomic", "Window semantics are clear",
        "Every path is enforced", "Expensive operations have their own limits", "Enforcement fails closed",
        "Metering for billing comes from the same events as enforcement"],
}


class Areas(unittest.TestCase):
    def test_every_passive_check_is_in_its_skill(self):
        for skill, phrases in PASSIVE_CHECKS.items():
            text = (SKILLS / skill / "SKILL.md").read_text(encoding="utf-8")
            for phrase in phrases:
                with self.subTest(skill=skill, check=phrase):
                    self.assertIn(phrase, text)


class Matrix(unittest.TestCase):
    def test_every_row_is_traceable(self):
        rows = matrix_rows()
        ids = [row[0] for row in rows]
        self.assertEqual(len(ids), len(set(ids)), "duplicate requirement IDs")
        self.assertEqual(set(ids), EXPECTED_ROWS)
        self.assertEqual({re.sub(r"-\d+$", "", i) for i in ids}, set(AREAS))
        for row in rows:
            with self.subTest(requirement=row[0]):
                self.assertEqual(len(row), 5, row)
                rid, requirement, skill, test, evidence = row
                self.assertTrue(requirement and evidence, rid)
                if skill != "repo":
                    self.assertTrue((SKILLS / skill / "SKILL.md").is_file(), f"{rid}: skill {skill} does not exist")
                test_file, cls, method = test.split("::")
                source = (TESTS / test_file).read_text(encoding="utf-8")
                self.assertIn(f"\nclass {cls}(", source, f"{rid}: class {cls} not in {test_file}")
                body = source.split(f"\nclass {cls}(", 1)[1].split("\nclass ", 1)[0]
                self.assertIn(f"    def {method}(self", body, f"{rid}: {cls} has no method {method}")
                path, anchor = evidence_file(skill, evidence)
                self.assertTrue(path.is_file(), f"{rid}: {path} does not exist")
                text = path.read_text(encoding="utf-8")
                self.assertIn(anchor, text, f"{rid}: evidence {anchor!r} not in {path.name}")
                # A skill row's anchor must be unique, so deleting the step it traces fails here. A row that names the
                # skill's script is the exception: the skill runs that script in more than one step on purpose.
                if skill != "repo" and not anchor.startswith("${CLAUDE_SKILL_DIR}/scripts/"):
                    self.assertEqual(text.count(anchor), 1, f"{rid}: evidence {anchor!r} is not unique in {path}")

    def test_skill_build_findings_have_dispositions(self):
        block = spec_text().split("\n## 7. Skill-build findings\n", 1)[1].split("\n## 8.", 1)[0]
        rows = table_rows(block)
        self.assertEqual([row[0] for row in rows], EXPECTED_SBC_FINDINGS)
        self.assertIn("Only `fixed` counts as done", block)
        notes = CHANGELOG.read_text(encoding="utf-8").split("\n## ", 2)[1]
        for finding, skills, disposition, status in rows:
            with self.subTest(finding=finding):
                self.assertTrue(skills and disposition, finding)
                self.assertIn(status, NOT_DONE | {DONE}, f"{finding}: status {status!r} is not in the vocabulary")
                check = re.match(r"SBC-\d{2}", finding)
                if status != DONE and check:
                    self.assertIn(check.group(), notes, f"{finding}: the release notes must list it as not done")


if __name__ == "__main__":
    unittest.main()
