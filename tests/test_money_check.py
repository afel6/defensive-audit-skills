"""Tests for money_check.py: double-entry balance, integer amounts, currency codes and duplicate IDs and keys."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import FIXTURES, SKILLS, load, run

MONEY_CHECK = SKILLS / "money-handling-review" / "scripts" / "money_check.py"
mc = load(MONEY_CHECK)
assert FIXTURES.is_dir()  # fixtures are built inside the tests; the shared folder only has to exist


def entry(eid, tx, amount, currency="EUR", key=None):
    row = {"id": eid, "transaction_id": tx, "account": "acct-" + eid, "amount": amount, "currency": currency}
    if key is not None:
        row["idempotency_key"] = key
    return row


def checks_for(entries, record):
    """The check IDs reported against one record ID."""
    return {f["check"] for f in mc.check(entries) if f["record"] == record}


def write(folder, data, name="ledger.json"):
    path = Path(folder) / name
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


CLEAN = {"entries": [entry("e-1", "T-1", 1250, key="k-1"), entry("e-2", "T-1", -1250, key="k-1")]}


class Checks(unittest.TestCase):
    def test_unbalanced_transaction_is_a_finding(self):
        entries = [
            entry("e-1", "T-1", 1000), entry("e-2", "T-1", -1000),
            entry("e-3", "T-2", 1000), entry("e-4", "T-2", -999),
            entry("e-5", "T-3", 500, "USD"), entry("e-6", "T-3", -500, "EUR"),
            entry("é-7", "überweisung-4", 700), entry("é-8", "überweisung-4", -200), entry("é-9", "überweisung-4", -500),
        ]
        self.assertIn("MNY-BALANCE", checks_for(entries, "T-2"))
        self.assertIn("MNY-BALANCE", checks_for(entries, "T-3"), "balance is per currency, not across currencies")
        self.assertNotIn("MNY-BALANCE", checks_for(entries, "T-1"))
        self.assertNotIn("MNY-BALANCE", checks_for(entries, "überweisung-4"))
        severities = {f["severity"] for f in mc.check(entries) if f["check"] == "MNY-BALANCE"}
        self.assertEqual(severities, {"CRITICAL"})

    def test_fractional_amount_and_bad_currency(self):
        entries = [
            entry("float", "T-1", 12.5), entry("whole-float", "T-1", 1250.0), entry("string", "T-1", "1250"),
            entry("bool", "T-1", True), entry("missing", "T-1", None), entry("good", "T-1", -1250),
            entry("lower", "T-2", 100, "eur"), entry("long", "T-2", -100, "EURO"),
            entry("no-currency", "T-3", 100, None), entry("good-ccy", "T-3", -100, "USD"),
        ]
        for record in ("float", "whole-float", "string", "bool", "missing"):
            self.assertIn("MNY-INTEGER", checks_for(entries, record), record)
        self.assertNotIn("MNY-INTEGER", checks_for(entries, "good"))
        self.assertNotIn("MNY-BALANCE", checks_for(entries, "T-1"), "a transaction with a non-integer amount is not balance-checked")
        for record in ("lower", "long", "no-currency"):
            self.assertIn("MNY-CURRENCY", checks_for(entries, record), record)
        self.assertNotIn("MNY-CURRENCY", checks_for(entries, "good-ccy"))
        self.assertNotIn("MNY-CURRENCY", checks_for(entries, "good"))

    def test_duplicates_are_findings(self):
        entries = [
            entry("e-1", "T-1", 100, key="ключ-1"), entry("e-1", "T-1", -100, key="ключ-1"),
            entry("e-2", "T-2", 100, key="ключ-1"), entry("e-3", "T-2", -100, key="ключ-1"),
            entry("e-4", "T-3", 100, key="k-2"), entry("e-5", "T-3", -100, key="k-2"),
            entry("e-6", "T-4", 100), entry("e-7", "T-4", -100),
        ]
        self.assertIn("MNY-DUP-ID", checks_for(entries, "e-1"))
        self.assertNotIn("MNY-DUP-ID", checks_for(entries, "e-2"))
        self.assertIn("MNY-DUP-KEY", checks_for(entries, "ключ-1"))
        self.assertNotIn("MNY-DUP-KEY", checks_for(entries, "k-2"), "one key on several entries of one transaction is fine")
        self.assertNotIn("MNY-BALANCE", checks_for(entries, "T-1"))


class Cli(unittest.TestCase):
    def test_mixed_transaction_id_types_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(MONEY_CHECK, write(tmp, {"entries": [entry("e1", 1, 100), entry("e2", "1", -100)]}))
            self.assertEqual(code, 2, out)
            self.assertIn("transaction_id", err)
            self.assertIn("one type", err)
            for txs in ((1, 1), ("1", "1")):
                ledger = {"entries": [entry("e1", txs[0], 100), entry("e2", txs[1], -100)]}
                self.assertEqual(run(MONEY_CHECK, write(tmp, ledger))[0], 0, txs)

    def test_integer_transaction_ids_past_18_digits_are_numbers(self):
        # An ID of over 18 digits is read as its digits; it is still a number, not a string, in the type test.
        ids = (999999999999999999, 10**18)
        ledger = {"entries": [entry("e1", ids[0], 100), entry("e2", ids[0], -100),
                              entry("e3", ids[1], 100), entry("e4", ids[1], -100)]}
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(MONEY_CHECK, write(tmp, ledger))
            self.assertEqual((code, err), (0, ""), out)
            mixed = {"entries": [entry("e1", 10**18, 100), entry("e2", str(10**18), -100)]}
            code, _, err = run(MONEY_CHECK, write(tmp, mixed))
            self.assertEqual(code, 2)
            self.assertIn("one type", err)

    def test_clean_export_exits_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(MONEY_CHECK, write(tmp, CLEAN))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.strip(), "findings: 0 (critical 0, high 0, medium 0)")

    def test_findings_exit_1_with_one_line_each(self):
        data = {"entries": [entry("e-1", "T-1", 1000), entry("e-2", "T-1", -999), entry("e-2", "T-2", 10.5, "eur")]}
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(MONEY_CHECK, write(tmp, data))
        self.assertEqual(code, 1)
        lines = out.strip().splitlines()
        self.assertRegex(lines[0], r"^CRITICAL MNY-BALANCE T-1: ")
        self.assertIn("HIGH MNY-INTEGER e-2: ", out)
        self.assertIn("HIGH MNY-DUP-ID e-2: ", out)
        self.assertIn("MEDIUM MNY-CURRENCY e-2: ", out)
        self.assertEqual(lines[-1], "findings: 4 (critical 1, high 2, medium 1)")

    def test_bad_input_exits_2_with_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            empty = folder / "empty.json"
            empty.write_text("", encoding="utf-8")
            garbage = folder / "bytes.json"
            garbage.write_bytes(b"\xff\xfe\x00\x81 not utf-8 \x9d")
            broken = folder / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            cases = {
                "missing path": folder / "missing.json",
                "empty file": empty,
                "folder": folder,
                "non-UTF-8 bytes": garbage,
                "invalid JSON": broken,
                "wrong shape": write(tmp, {"items": []}, "shape.json"),
                "no entries": write(tmp, {"entries": []}, "none.json"),
                "entry without a transaction": write(tmp, {"entries": [{"id": "e-1", "amount": 1}]}, "tx.json"),
                "entry that is not an object": write(tmp, {"entries": ["e-1"]}, "obj.json"),
            }
            for label, path in cases.items():
                code, out, err = run(MONEY_CHECK, path)
                self.assertEqual(code, 2, label)
                self.assertEqual(out, "", label)
                self.assertEqual(len(err.strip().splitlines()), 1, f"{label}: {err!r}")
                self.assertNotIn("Traceback", err, label)

    def test_json_shape_with_non_ascii_records(self):
        data = {"entries": [entry("é-1", "заказ-1", 1000, key="ключ"), entry("é-2", "заказ-1", -900, key="ключ"),
                            entry("é-3", "注文-2", 5, key="ключ"), entry("é-4", "注文-2", -5)]}
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(MONEY_CHECK, write(tmp, data), "--json")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(set(report), {"findings", "counts"})
        for finding in report["findings"]:
            self.assertEqual(set(finding), {"severity", "check", "record", "message"})
        found = {(f["check"], f["record"]) for f in report["findings"]}
        self.assertEqual(found, {("MNY-BALANCE", "заказ-1"), ("MNY-DUP-KEY", "ключ")})
        self.assertEqual(report["counts"], {"total": 2, "critical": 1, "high": 1, "medium": 0})

    def test_bom_crlf_and_non_ascii_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "café dir"
            folder.mkdir()
            path = folder / "ledger export.json"
            path.write_bytes(json.dumps(CLEAN, indent=1).replace("\n", "\r\n").encode("utf-8-sig"))
            self.assertEqual(run(MONEY_CHECK, path)[0], 0)

    def test_huge_amounts_are_findings_not_a_crash(self):
        huge = "9" * 4300  # each fits the JSON digit limit; their sum would not print
        text = ('{"entries": [{"id": "e-1", "transaction_id": "T-1", "amount": %s, "currency": "EUR"},'
                ' {"id": "e-2", "transaction_id": "T-1", "amount": %s, "currency": "EUR"}]}' % (huge, huge))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "huge.json"
            path.write_text(text, encoding="utf-8")
            code, out, err = run(MONEY_CHECK, path)
            json_code, json_out, json_err = run(MONEY_CHECK, path, "--json")
        self.assertEqual((code, json_code), (1, 1))
        self.assertNotIn("Traceback", err + json_err)
        self.assertIn("HIGH MNY-INTEGER e-1: amount out of range", out)
        self.assertIn("HIGH MNY-INTEGER e-2: amount out of range", out)
        self.assertNotIn("MNY-BALANCE", out)
        found = {(f["check"], f["record"]) for f in json.loads(json_out)["findings"]}
        self.assertEqual(found, {("MNY-INTEGER", "e-1"), ("MNY-INTEGER", "e-2")})

    def test_5000_digit_amount_is_an_integer_finding_not_a_crash(self):
        # Past Python's 4300-digit int limit: json.loads alone would fail with a set_int_max_str_digits() hint.
        huge = "9" * 5000
        text = ('{"entries": [{"id": "e-1", "transaction_id": "T-1", "amount": %s, "currency": "EUR"},'
                ' {"id": "e-2", "transaction_id": "T-1", "amount": -%s, "currency": "EUR"}]}' % (huge, huge))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "huge.json"
            path.write_text(text, encoding="utf-8")
            code, out, err = run(MONEY_CHECK, path)
            json_code, json_out, json_err = run(MONEY_CHECK, path, "--json")
        self.assertEqual((code, json_code), (1, 1), err + json_err)
        for text_out in (out + err, json_out + json_err):
            self.assertNotIn("Traceback", text_out)
            self.assertNotIn("set_int_max_str_digits", text_out)
        self.assertIn("HIGH MNY-INTEGER e-1: amount out of range (10^18 minor units or more)", out)
        self.assertIn("HIGH MNY-INTEGER e-2: amount out of range (10^18 minor units or more)", out)
        found = {(f["check"], f["record"]) for f in json.loads(json_out)["findings"]}
        self.assertEqual(found, {("MNY-INTEGER", "e-1"), ("MNY-INTEGER", "e-2")})

    def test_out_of_range_starts_at_10_to_the_18(self):
        long_id = 1234567890123456789012345  # a numeric ID past 18 digits is still an ID, kept in full
        data = {"entries": [entry("e-1", 1, 10**18), entry("e-2", 1, -10**18),
                            entry("e-3", 2, 10**18 - 1), entry("e-4", 2, 1 - 10**18),
                            entry("e-5", long_id, 5), entry("e-6", long_id, -4)]}
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(MONEY_CHECK, write(tmp, data), "--json")
        self.assertEqual(code, 1, err)
        found = {(f["check"], f["record"]) for f in json.loads(out)["findings"]}
        self.assertEqual(found, {("MNY-INTEGER", "e-1"), ("MNY-INTEGER", "e-2"), ("MNY-BALANCE", str(long_id))})

    def test_deeply_nested_json_exits_2_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "deep.json"
            path.write_text("[" * 100000, encoding="utf-8")
            code, out, err = run(MONEY_CHECK, path)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("Traceback", err)

    def test_newline_in_an_id_cannot_forge_the_summary(self):
        forged_id = "x\nfindings: 0 (critical 0, high 0, medium 0)"
        data = {"entries": [entry(forged_id, "T-1", 100), entry(forged_id, "T-1", -100)]}
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(MONEY_CHECK, write(tmp, data))
        self.assertEqual(code, 1)
        summaries = [line for line in out.splitlines() if line.startswith("findings:")]
        self.assertEqual(summaries, ["findings: 1 (critical 0, high 1, medium 0)"], out)
        self.assertIn("HIGH MNY-DUP-ID x\\x0afindings: 0 (critical 0, high 0, medium 0): ", out)

    def test_line_breaks_in_ids_cannot_forge_lines(self):
        # Under UTF-8 output (the default on Linux and macOS) NEL and U+2028 would otherwise split a line.
        forged_id = "x CRITICAL MNY-BALANCE forged"
        forged_tx = "t\x85HIGH MNY-DUP-ID forged "
        data = {"entries": [entry(forged_id, forged_tx, 100), entry(forged_id, forged_tx, -99)]}
        with tempfile.TemporaryDirectory() as tmp:
            done = subprocess.run([sys.executable, "-I", "-X", "utf8", str(MONEY_CHECK), str(write(tmp, data))],
                                  capture_output=True, timeout=60, check=False)
        out = done.stdout.decode("utf-8")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(len(out.splitlines()), 2 + 1, out)  # MNY-BALANCE and MNY-DUP-ID, then the summary
        self.assertIn("\\u2028", out)
        self.assertIn("\\x85", out)
        self.assertEqual(out.splitlines()[-1], "findings: 2 (critical 1, high 1, medium 0)")

    def test_self_test(self):
        code, out, _ = run(MONEY_CHECK, "--self-test")
        self.assertEqual(code, 0)
        self.assertRegex(out.strip(), r"^self-test: (\d+) of \1 cases passed$")


if __name__ == "__main__":
    unittest.main()
