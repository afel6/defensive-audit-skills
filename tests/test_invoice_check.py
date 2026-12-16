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


def run_text(text, *args):
    """Run the CLI on raw JSON text, for literals json.dumps cannot write; return (exit code, stdout, stderr)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "invoices.json"
        path.write_text(text, encoding="utf-8")
        return run(SCRIPT, path, *args)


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
        big = 999_999_999  # big * big is the largest square under the 10^18 cap, and not exact as a float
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
            invoice("D-0002", lines=[{"quantity": big, "unit_price": big, "total": big * big}]),
            invoice("D-0003", lines=[{"quantity": "123456789012345678.5", "unit_price": 2,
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
        for record in ("D-0001", "D-0002", "D-0003", "G-0001"):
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


    def test_negative_tax_on_an_invoice(self):
        code, found = findings(invoice("F-1", tax=-500, total=500))
        negative = [f for f in found if f["check"] == "INV-NEGATIVE" and f["record"] == "F-1"]
        self.assertEqual(code, 1)
        self.assertTrue(negative and "negative tax" in negative[0]["message"], found)
        _, found = findings(invoice("C-1", kind="credit_note", tax=-500, total=500))
        self.assertNotIn("INV-NEGATIVE", {f["check"] for f in found})

    def test_numbers_that_differ_only_by_spaces_are_duplicates(self):
        _, found = findings(invoice("T-0001"), invoice("T-0001 "))
        self.assertIn("INV-DUP-NUMBER", {f["check"] for f in found})

    def test_a_series_with_surrounding_spaces_is_reported_and_still_a_duplicate(self):
        code, found = findings(invoice("T-0001", series="A"), invoice("T-0001", series="A "))
        self.assertEqual(code, 1)
        self.assertEqual({(f["check"], f["record"]) for f in found},
                         {("INV-NUMBER", "T-0001"), ("INV-DUP-NUMBER", "T-0001")})
        self.assertIn("series", next(f["message"] for f in found if f["check"] == "INV-NUMBER"))

    def test_a_series_with_a_format_character_is_reported_and_still_a_duplicate(self):
        for odd in ("A\u200b", "\u2060A", "A\ufeff", "\u00adA"):
            code, found = findings(invoice("T-0001", series="A"), invoice("T-0001", series=odd))
            self.assertEqual(code, 1, repr(odd))
            self.assertEqual({(f["check"], f["record"]) for f in found},
                             {("INV-NUMBER", "T-0001"), ("INV-DUP-NUMBER", "T-0001")}, repr(odd))

    def test_spaces_and_format_characters_inside_a_number_are_reported_and_ignored_in_the_key(self):
        for odd in ("T-0001\u200b", "T -0001", "T-\t0001", "T-00\u206001", "\u00adT-0001", "\ufeffT-0001"):
            code, found = findings(invoice("T-0001"), invoice(odd))
            self.assertEqual(code, 1, repr(odd))
            self.assertEqual(checks_on(found, odd), {"INV-NUMBER"}, repr(odd))
            self.assertIn("INV-DUP-NUMBER", {f["check"] for f in found}, repr(odd))
        _, found = findings(invoice("T-0001"), invoice("T-0002"))
        self.assertEqual(found, [])

    def test_non_ascii_digits_in_a_number_are_reported(self):
        odd = "T-０００１"
        _, found = findings(invoice(odd), invoice("T-0001"))
        hits = [f for f in found if f["check"] == "INV-NUMBER" and f["record"] == odd]
        self.assertTrue(hits and "non-ASCII digits" in hits[0]["message"], found)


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
        self.assertEqual(len(out.strip().splitlines()), 4)  # E-2 also holds a format character and line breaks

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


class Hardening(unittest.TestCase):
    RANGE = "out of range (10^18 minor units or more)"

    def test_huge_integers_are_findings_not_crashes(self):
        export = {"invoices": [
            invoice("H-0001", lines=[{"quantity": 1, "unit_price": 500, "total": "HUGE"}]),
            invoice("H-0002", lines=[{"quantity": "HUGE", "unit_price": "-HUGE", "total": 1000}]),
            {**invoice("H-0003"), "tax": "-HUGE"},
            invoice("H-0004", total="-HUGE"),
            invoice(10**20, total=1),  # a long integer invoice number is still a number, not a bad value
        ]}
        text = json.dumps(export).replace('"-HUGE"', "-" + "9" * 5000).replace('"HUGE"', "9" * 5000)
        for args in ((), ("--json",)):
            code, out, err = run_text(text, *args)
            self.assertEqual((code, err), (1, ""), args)
            for leak in ("Traceback", "set_int_max_str_digits", "9" * 50):
                self.assertNotIn(leak, out, args)
        found = json.loads(out)["findings"]
        for record, check_id, count in (("H-0001", "INV-INTEGER", 1), ("H-0002", "INV-NUMBER", 2),
                                        ("H-0003", "INV-INTEGER", 1), ("H-0004", "INV-INTEGER", 1)):
            mine = [f for f in found if f["record"] == record]
            self.assertEqual({f["check"] for f in mine}, {check_id}, record)
            self.assertEqual(len(mine), count, record)
            self.assertTrue(all(self.RANGE in f["message"] for f in mine), mine)
        self.assertEqual(checks_on(found, str(10**20)), {"INV-TOTAL"})

    def test_limit_is_10_to_the_18_minor_units(self):
        edge, over = 10**18 - 1, 10**18

        def at(number, value, kind="invoice"):
            return invoice(number, kind=kind, lines=[{"quantity": 1, "unit_price": value, "total": value}], tax=0)

        exports = [at("B-0001", edge), at("B-0002", -edge, "credit_note"),
                   at("B-0003", over), at("B-0004", -over, "credit_note")]
        code, found = findings(*exports)  # through JSON: 10**18 has 19 digits
        direct = ic.check({"invoices": exports})  # Python ints straight into check()
        self.assertEqual(code, 1)
        for result in (found, direct):
            for record in ("B-0001", "B-0002"):
                self.assertEqual(checks_on(result, record), set(), record)
            for record in ("B-0003", "B-0004"):
                self.assertEqual(checks_on(result, record), {"INV-INTEGER", "INV-NUMBER"}, record)
                self.assertEqual(len([f for f in result if f["record"] == record]), 4, record)
            self.assertTrue(all(self.RANGE in f["message"] for f in result))
        code, found = findings(invoice("B-0005", lines=[{"quantity": 1e18, "unit_price": 1, "total": 1}]))
        self.assertEqual(checks_on(found, "B-0005"), {"INV-NUMBER"})

    def test_deep_json_exits_2_with_one_line(self):
        code, out, err = run_text("[" * 100000)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("Traceback", err)
        self.assertIn("nested too deeply", err)

    def test_record_ids_cannot_forge_lines(self):
        ids = ["x\nfindings: 0 (critical 0, high 0, medium 0)", "y findings: 0", "z\x85findings: 0",
               "w\rfindings: 0", "v\x00\x7f\x1b\x0b "]
        code, out, _ = run_text(json.dumps({"invoices": [invoice(record, total=1) for record in ids]}))
        self.assertEqual(code, 1)
        lines = out.replace("\r\n", "\n").splitlines()  # splitlines also breaks on \x85,  , \r and \x0b
        self.assertEqual([line for line in lines if line.startswith("findings:")],
                         ["findings: 10 (critical 0, high 10, medium 0)"])  # line breaks inside x to w, a space after v
        self.assertEqual(len(lines), 11)
        for escaped in ("x\\nfindings: 0 (critical 0, high 0, medium 0)", "y\\u2028findings", "z\\x85findings",
                        "w\\rfindings", "v\\x00\\x7f\\x1b\\x0b\\u2029"):
            self.assertIn(escaped, out)


if __name__ == "__main__":
    unittest.main()
