"""SPEC_LOCK traceability: every locked requirement names a skill or repo file, a test that exists, and an evidence
anchor that is present in that file; every skill-build finding has a closed disposition. A row that fails here is a
gap, not done."""
import re
import unittest

from helpers import ROOT, SKILLS

SPEC = ROOT / "docs" / "SPEC_LOCK.md"
TESTS = ROOT / "tests"
AREAS = ("GR", "OWN", "MNY", "INV", "PAY", "REF", "QTA", "SB", "WIN")
CLOSED = {"fixed", "layout N/A", "not applicable"}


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
        self.assertGreaterEqual(len(rows), 48)
        ids = [row[0] for row in rows]
        self.assertEqual(len(ids), len(set(ids)), "duplicate requirement IDs")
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
                self.assertIn(anchor, path.read_text(encoding="utf-8"), f"{rid}: evidence {anchor!r} not in {path.name}")

    def test_skill_build_findings_have_dispositions(self):
        block = spec_text().split("\n## 7. Skill-build findings\n", 1)[1].split("\n## 8.", 1)[0]
        rows = table_rows(block)
        self.assertGreaterEqual(len(rows), 10)
        for finding, skills, disposition, status in rows:
            with self.subTest(finding=finding):
                self.assertTrue(skills and disposition, finding)
                self.assertIn(status, CLOSED, f"{finding}: status {status!r} is not closed")


if __name__ == "__main__":
    unittest.main()
