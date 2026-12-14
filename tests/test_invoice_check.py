"""Tests for invoice_check.py: numbering, arithmetic, currency and sign checks over an owner's invoice export."""
import json
import re
import tempfile
import unittest
from pathlib import Path

from helpers import FIXTURES, SKILLS, load, run

SCRIPT = SKILLS / "invoice-integrity-review" / "scripts" / "invoice_check.py"
ic = load(SCRIPT)
LINE = re.compile(r"^(CRITICAL|HIGH|MEDIUM) INV-[A-Z-]+ .+: .+$")


def invoice(number, series="F", kind="invoice", currency="EUR", lines=None, tax=200, **override):
    """A correct invoice unless `override` changes it; subtotal and total follow the integer line totals."""
    lines = [{"quantity": 2, "unit_price": 500, "total": 1000}] if lines is None else lines
    subtotal = sum(line["total"] for line in lines if type(line["total"]) is int)
    data = {"number": number, "series": series, "type": kind, "currency": currency, "lines": lines,
            "subtotal": subtotal, "tax": tax, "total": subtotal + tax}
    data.update(override)
    return data


def write(folder, payload, name="invoices.json"):
    path = Path(folder) / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def findings(*invoices):
    """Run the CLI with --json on an export built in a temporary folder; return (exit code, findings)."""
    with tempfile.TemporaryDirectory() as tmp:
        code, out, _ = run(SCRIPT, write(tmp, {"invoices": list(invoices)}), "--json")
    return code, json.loads(out)["findings"]


def checks_on(found, record):
    return {f["check"] for f in found if f["record"] == record}


class Checks(unittest.TestCase):
    def test_duplicate_and_gap_numbers(self):
        yearly = [invoice(n, series="INV") for n in ("2025-0001", "2025-0002", "2025-0003", "2026-0001", "2026-0003")]
        code, found = findings(
            invoice("F-0001"), invoice("F-0002"), invoice("F-0002"), invoice("F-0005"),
            invoice("0001", series="A"), invoice("0001", series="B"),
            invoice("Счёт-0001", series="Счёт"), invoice("Счёт-0002", series="Счёт"),
            *yearly, invoice("Y-2025-0099", series="Y"), invoice("Y-2026-0001", series="Y"),
            invoice("Z-1", series="Z"), invoice("Z-0001", series="Z"),
        )
        self.assertEqual(code, 1)
        self.assertIn("INV-DUP-NUMBER", checks_on(found, "F-0002"))
        self.assertNotIn("INV-DUP-NUMBER", checks_on(found, "F-0001"))
        self.assertNotIn("INV-DUP-NUMBER", checks_on(found, "0001"))  # same number, different series
        # F-1 and F-0001 hold one sequence number: fail closed, never drop one silently.
        self.assertEqual(checks_on(found, "Z-0001"), {"INV-DUP-NUMBER"})
        self.assertEqual(checks_on(found, "Z-1"), set())
        # A yearly reset starts a new sequence: the gap inside 2026 is found, the year boundary is not a gap.
        gaps = {f["record"]: f for f in found if f["check"] == "INV-GAP"}
        self.assertEqual(set(gaps), {"F-0005", "2026-0003"})
        self.assertEqual(gaps["F-0005"]["severity"], "MEDIUM")
        self.assertIn("3 to 4", gaps["F-0005"]["message"])
        self.assertIn("so 2 is missing", gaps["2026-0003"]["message"])
        for record in ("2026-0001", "Y-2026-0001", "Счёт-0002"):
            self.assertEqual(checks_on(found, record), set(), record)

    def test_arithmetic_mismatches(self):
        big = 999_999_999_999_999_999
        code, found = findings(
            invoice("L-0001", lines=[{"quantity": 3, "unit_price": 500, "total": 1499}]),
            invoice("L-0002", lines=[{"quantity": 1, "unit_price": 4.99, "total": 499}]),  # major vs minor units
            invoice("L-0003", lines=[{"quantity": "1.25", "unit_price": 399, "total": 500}]),  # 498.75 is 499
            invoice("S-0001", subtotal=999, total=1199),
            invoice("T-0001", total=1201),
            invoice("I-0001", lines=[{"quantity": 1, "unit_price": 500, "total": 499.5}]),
            invoice("I-0002", subtotal="1000", tax=True),
            invoice("N-0001", lines=[{"quantity": q, "unit_price": 500, "total": 1000}
                                     for q in ("two", True, "1e3", "NaN", float("nan"), " 2", None)]),
            # Decimal quantities and sub-unit prices rounded to a whole minor unit are correct, not findings.
            invoice("D-0001", lines=[{"quantity": 1.5, "unit_price": 7500, "total": 11250},
                                     {"quantity": "1.25", "unit_price": 399, "total": 499},
                                     {"quantity": 1000, "unit_price": 0.25, "total": 250},
                                     {"quantity": 1, "unit_price": "0.4", "total": 0},
                                     {"quantity": "0.5", "unit_price": 5, "total": 2},  # half-even
                                     {"quantity": "0.5", "unit_price": 5, "total": 3},  # half-up
                                     {"quantity": "-1.5", "unit_price": 3, "total": -4}]),
            invoice("D-0002", lines=[{"quantity": big, "unit_price": big, "total": big * big},
                                     {"quantity": "123456789012345678.5", "unit_price": 2,
                                      "total": 246913578024691357}]),
            invoice("G-0001"),
        )
        self.assertEqual(code, 1)
        for record in ("L-0001", "L-0002", "L-0003"):
            self.assertEqual(checks_on(found, record), {"INV-LINE-MATH"}, record)
        self.assertIn("INV-SUBTOTAL", checks_on(found, "S-0001"))
        self.assertEqual(checks_on(found, "T-0001"), {"INV-TOTAL"})
        # A wrong-typed value is one finding, never a crash and never a cascade of arithmetic findings.
        self.assertEqual(checks_on(found, "I-0001"), {"INV-INTEGER"})
        self.assertEqual(checks_on(found, "I-0002"), {"INV-INTEGER"})
        self.assertEqual(len([f for f in found if f["record"] == "I-0002"]), 2)
        self.assertEqual(checks_on(found, "N-0001"), {"INV-NUMBER"})
        self.assertEqual(len([f for f in found if f["record"] == "N-0001"]), 7)
        for record in ("D-0001", "D-0002", "G-0001"):
            self.assertEqual(checks_on(found, record), set(), record)
        self.assertTrue(all(f["severity"] == "HIGH" for f in found if f["check"] != "INV-GAP"))

    def test_currency_and_negative_total(self):
        negative = [{"quantity": 1, "unit_price": -1000, "total": -1000}]
        code, found = findings(
            invoice("C-0001", currency="eur"),
            invoice("C-0002", currency="EURO"),
            invoice("C-0003", currency=None),
            invoice("C-0004", lines=[{"quantity": 1, "unit_price": 1000, "total": 1000, "currency": "USD"}]),
            invoice("C-0005", lines=[{"quantity": 1, "unit_price": 1000, "total": 1000, "currency": "EUR"}]),
            invoice("N-0001", lines=negative, tax=-200),
            invoice("N-0002", kind="credit_note", lines=negative, tax=-200),
        )
        self.assertEqual(code, 1)
        for record in ("C-0001", "C-0002", "C-0003", "C-0004"):
            self.assertEqual(checks_on(found, record), {"INV-CURRENCY"}, record)
        self.assertEqual(checks_on(found, "C-0005"), set())
        self.assertEqual(checks_on(found, "N-0001"), {"INV-NEGATIVE"})
        self.assertEqual(checks_on(found, "N-0002"), set())
        self.assertTrue(all(f["severity"] == "MEDIUM" for f in found))


class Cli(unittest.TestCase):
    def test_clean_export_exits_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(SCRIPT, write(tmp, {"invoices": [invoice("F-0001"), invoice("F-0002")]}))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.strip(), "findings: 0 (critical 0, high 0, medium 0)")

    def test_findings_exit_1_with_one_line_each(self):
        with tempfile.TemporaryDirectory() as tmp:
            export = {"invoices": [invoice("Счёт-0001"), invoice("Счёт-0001"), invoice("Счёт-0002", total=1)]}
            code, out, _ = run(SCRIPT, write(tmp, export))
        self.assertEqual(code, 1)
        lines = out.strip().splitlines()
        self.assertEqual(lines[-1], "findings: 2 (critical 0, high 2, medium 0)")
        self.assertEqual(len(lines), 3)
        for line in lines[:-1]:
            self.assertRegex(line, LINE)
        self.assertIn("INV-DUP-NUMBER", out)
        self.assertIn("INV-TOTAL", out)

    def test_control_characters_are_escaped(self):
        # Export data must not recolour, rewrite or hide finding lines on the auditor's terminal.
        with tempfile.TemporaryDirectory() as tmp:
            export = {"invoices": [invoice("E-1\u001b[31mRED", total=1), invoice("E-2‮\r\nfake", total=1)]}
            code, out, _ = run(SCRIPT, write(tmp, export))
        self.assertEqual(code, 1)
        out = out.replace("\r\n", "\n")  # the console's own line ends on Windows
        for raw in ("\x1b", "‮", "\r"):
            self.assertNotIn(raw, out)
        self.assertIn("E-1\\x1b[31mRED", out)
        self.assertEqual(len(out.strip().splitlines()), 3)

    def test_json_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCRIPT, write(tmp, {"invoices": [invoice("F-0001"), invoice("F-0003")]}), "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(set(data), {"findings", "counts"})
        self.assertEqual(data["counts"], {"critical": 0, "high": 0, "medium": 1, "total": 1})
        self.assertEqual(set(data["findings"][0]), {"severity", "check", "record", "message"})
        self.assertEqual(data["findings"][0]["check"], "INV-GAP")

    def test_windows_inputs(self):
        # CRLF line ends, a byte-order mark and a folder name with a space and non-ASCII characters.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "café dir"
            folder.mkdir()
            path = folder / "invoices.json"
            text = json.dumps({"invoices": [invoice("F-0001")]}, indent=2).replace("\n", "\r\n")
            path.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
            code, _, err = run(SCRIPT, path)
        self.assertEqual((code, err), (0, ""))

    def test_bad_input_exits_2_with_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.json"
            empty.write_text("", encoding="utf-8")
            garbage = Path(tmp) / "garbage.json"
            garbage.write_bytes(b"\xff\xfe\x80 not utf-8")
            broken = Path(tmp) / "broken.json"
            broken.write_text("{", encoding="utf-8")
            cases = {
                "missing path": [FIXTURES / "missing.json"],
                "empty file": [empty],
                "folder": [Path(tmp)],
                "non-UTF-8 bytes": [garbage],
                "invalid JSON": [broken],
                "no argument": [],
            }
            shapes = {
                "not an object": [],
                "no invoices list": {"items": []},
                "no invoices": {"invoices": []},
                "invoice not an object": {"invoices": ["F-0001"]},
                "lines not a list": {"invoices": [{**invoice("F-0001"), "lines": {"total": 1}}]},
                "unknown type": {"invoices": [invoice("F-0001", kind="quote")]},
                "no number": {"invoices": [invoice(None)]},
            }
            for label, payload in shapes.items():
                cases[label] = [write(tmp, payload, f"{len(cases)}.json")]
            for label, args in cases.items():
                code, out, err = run(SCRIPT, *args)
                self.assertEqual(code, 2, label)
                self.assertEqual(out, "", label)
                self.assertEqual(len(err.strip().splitlines()), 1, f"{label}: {err!r}")
                self.assertNotIn("Traceback", err, label)

    def test_self_test(self):
        code, out, _ = run(SCRIPT, "--self-test")
        self.assertEqual(code, 0, out)
        self.assertRegex(out.strip(), r"^self-test: (\d+) of \1 cases passed$")


if __name__ == "__main__":
    unittest.main()
