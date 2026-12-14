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
