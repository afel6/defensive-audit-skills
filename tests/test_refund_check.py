"""Tests for refund_check.py: each check fires on a bad record and stays quiet on a good one, and the CLI fails closed."""
import json
import tempfile
import unittest
from pathlib import Path

from helpers import FIXTURES, SKILLS, load, run  # noqa: F401  (FIXTURES unused: fixtures are built in each test)

SCRIPT = SKILLS / "refund-controls-review" / "scripts" / "refund_check.py"
rc = load(SCRIPT)

PAID = {"id": "pay-é1", "status": "succeeded", "captured": 10000, "currency": "EUR"}


def export(payments, refunds, **extra):
    return {"payments": payments, "refunds": refunds, **extra}


def refund(rid, amount, payment_id="pay-é1", currency="EUR", **extra):
    return {"id": rid, "payment_id": payment_id, "amount": amount, "currency": currency, **extra}


def pairs(data):
    return {(f["check"], f["record"]) for f in rc.check(data)}


class Checks(unittest.TestCase):
    def test_over_refund(self):
        over = pairs(export([PAID], [refund("r-1", 6000), refund("r-2", 5000)]))
        self.assertIn(("REF-OVER", "pay-é1"), over)
        exact = pairs(export([PAID], [refund("r-1", 6000), refund("r-2", 4000)]))
        self.assertNotIn(("REF-OVER", "pay-é1"), exact)
        # A negative amount never offsets other refunds in the sum.
        masked = pairs(export([PAID], [refund("r-1", 8000), refund("r-2", 3000), refund("r-3", -2000)]))
        self.assertIn(("REF-OVER", "pay-é1"), masked)
        self.assertIn(("REF-AMOUNT", "r-3"), masked)
        self.assertNotIn(("REF-AMOUNT", "r-1"), masked)
        # Minor units of different currencies are never added: a USD refund on a JPY payment is REF-CURRENCY only.
        yen = {"id": "支払-1", "status": "succeeded", "captured": 1000, "currency": "JPY"}
        mixed = pairs(export([yen], [refund("r-usd", 500, "支払-1", "USD"), refund("r-jpy", 600, "支払-1", "JPY")]))
        self.assertIn(("REF-CURRENCY", "r-usd"), mixed)
        self.assertNotIn(("REF-OVER", "支払-1"), mixed)
        same = pairs(export([yen], [refund("r-a", 500, "支払-1", "JPY"), refund("r-b", 600, "支払-1", "JPY")]))
        self.assertIn(("REF-OVER", "支払-1"), same)

    def test_currency_and_status(self):
        failed = {"id": "pay-2", "status": "failed", "captured": 10000, "currency": "EUR"}
        found = pairs(export([PAID, failed], [
            refund("r-usd", 100, currency="USD"),
            refund("r-failed", 100, payment_id="pay-2"),
            refund("r-unknown", 100, payment_id="pay-404"),
            refund("r-good", 100),
        ]))
        self.assertIn(("REF-CURRENCY", "r-usd"), found)
        self.assertIn(("REF-STATUS", "r-failed"), found)
        self.assertIn(("REF-STATUS", "r-unknown"), found)
        self.assertNotIn(("REF-CURRENCY", "r-unknown"), found)
        self.assertNotIn(("REF-CURRENCY", "r-good"), found)
        self.assertNotIn(("REF-STATUS", "r-good"), found)
        self.assertNotIn(("REF-STATUS", "r-usd"), found)

    def test_duplicates_and_approval(self):
        big = dict(PAID, captured=10**9)
        big_yen = {"id": "pay-jpy", "status": "succeeded", "captured": 10**9, "currency": "JPY"}
        found = pairs(export([big, big_yen], [
            refund("r-1", 100, idempotency_key="k-1"),
            refund("r-1", 100, idempotency_key="k-2"),
            refund("r-3", 100, idempotency_key="k-1"),
            refund("r-4", 100),
            refund("r-5", 100, idempotency_key=None),
            refund("r-6", 100),
            refund("r-over", 5001),
            refund("r-blank", 5001, approved_by="  "),
            refund("r-at", 5000),
            refund("r-approved", 9000, approved_by="ops-lead"),
            refund("r-yen", 9000, "pay-jpy", "JPY"),
        ], approval_threshold={"EUR": 5000}))
        self.assertIn(("REF-DUP", "r-1"), found)
        self.assertIn(("REF-DUP", "r-3"), found)
        for clean in ("r-4", "r-5", "r-6"):
            self.assertNotIn(("REF-DUP", clean), found)
        self.assertIn(("REF-APPROVAL", "r-over"), found)
        self.assertIn(("REF-APPROVAL", "r-blank"), found)
        self.assertNotIn(("REF-APPROVAL", "r-at"), found)  # the limit itself is allowed: only over it needs approval
        self.assertNotIn(("REF-APPROVAL", "r-approved"), found)
        self.assertNotIn(("REF-APPROVAL", "r-yen"), found)  # the EUR limit never applies to yen minor units
        yen_limit = pairs(export([big_yen], [refund("r-yen", 9000, "pay-jpy", "JPY")], approval_threshold={"JPY": 5000}))
        self.assertIn(("REF-APPROVAL", "r-yen"), yen_limit)
        no_threshold = pairs(export([big], [refund("r-over", 5001)]))
        self.assertNotIn(("REF-APPROVAL", "r-over"), no_threshold)


class Amounts(unittest.TestCase):
    def test_non_integer_amounts_are_findings(self):
        found = pairs(export([PAID], [
            refund("r-float", 10.5), refund("r-str", "1000"), refund("r-bool", True), refund("r-none", None),
            refund("r-int", 1000),
        ], approval_threshold={"EUR": 1}))
        for bad in ("r-float", "r-str", "r-bool", "r-none"):
            self.assertIn(("REF-INTEGER", bad), found)
        self.assertNotIn(("REF-INTEGER", "r-int"), found)

    def test_non_positive_amounts_are_findings(self):
        found = pairs(export([PAID], [refund("r-zero", 0), refund("r-neg", -50), refund("r-pos", 1)]))
        self.assertIn(("REF-AMOUNT", "r-zero"), found)
        self.assertIn(("REF-AMOUNT", "r-neg"), found)
        self.assertNotIn(("REF-AMOUNT", "r-pos"), found)

    def test_non_integer_captured_skips_the_sum(self):
        floaty = dict(PAID, captured=100.0)
        found = pairs(export([floaty], [refund("r-1", 5000)]))
        self.assertIn(("REF-INTEGER", "pay-é1"), found)
        self.assertNotIn(("REF-OVER", "pay-é1"), found)


class Shape(unittest.TestCase):
    def test_wrong_shapes_are_refused(self):
        bad = [
            [],
            {"payments": {}, "refunds": []},
            {"payments": [], "refunds": None},
            export(["not an object"], []),
            export([{"status": "succeeded"}], []),
            export([{"id": ["x"]}], []),
            export([PAID, PAID], []),
            export([PAID], [{"id": "r-1", "amount": 1}]),
            export([PAID], [refund("r-1", 1, idempotency_key={"k": 1})]),
            export([PAID], [], approval_threshold=50.0),
            export([PAID], [], approval_threshold=True),
            export([PAID], [], approval_threshold=5000),
            export([PAID], [], approval_threshold=[5000]),
            export([PAID], [], approval_threshold={"EUR": 50.0}),
            export([PAID], [], approval_threshold={"EUR": True}),
            export([{k: v for k, v in PAID.items() if k != "currency"}], []),
            export([dict(PAID, currency="")], []),
            export([dict(PAID, currency=978)], []),
            export([PAID], [{k: v for k, v in refund("r-1", 1).items() if k != "currency"}]),
            export([PAID], [refund("r-1", 1, currency="  ")]),
            export([PAID], [refund("r-1", 1, currency=None)]),
        ]
        for data in bad:
            with self.assertRaises(ValueError, msg=repr(data)):
                rc.check(data)


def write(folder, name, content):
    path = Path(folder) / name
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


CLEAN = json.dumps(export([PAID], [refund("r-1", 4000)]), indent=1)
# Text mode on a Windows pipe writes cp1252, which the helper cannot decode as UTF-8: keep text-mode IDs ASCII here.
OVER = json.dumps(export([dict(PAID, id="pay-1")], [refund("r-1", 6000, "pay-1"), refund("r-2", 5000, "pay-1")]))


class Cli(unittest.TestCase):
    def test_clean_export_exits_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in (("lf.json", CLEAN), ("crlf.json", CLEAN.replace("\n", "\r\n")),
                                  ("bom.json", b"\xef\xbb\xbf" + CLEAN.encode("utf-8"))):
                code, out, err = run(SCRIPT, write(tmp, name, content))
                self.assertEqual(code, 0, name + err)
                self.assertEqual(out.strip(), "findings: 0 (critical 0, high 0, medium 0)")

    def test_findings_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCRIPT, write(tmp, "over.json", OVER))
        self.assertEqual(code, 1)
        lines = out.strip().splitlines()
        self.assertRegex(lines[0], r"^CRITICAL REF-OVER \S+: ")
        self.assertEqual(lines[-1], "findings: 1 (critical 1, high 0, medium 0)")

    def test_bad_input_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = {
                "missing path": [Path(tmp) / "missing.json"],
                "empty file": [write(tmp, "empty.json", "")],
                "folder": [tmp],
                "non-UTF-8 bytes": [write(tmp, "bytes.json", b"\xff\xfe\x00\x81 not text")],
                "invalid JSON": [write(tmp, "broken.json", "{\"payments\": [")],
                "wrong shape": [write(tmp, "list.json", "[]")],
                "no currency": [write(tmp, "nocur.json", json.dumps(export(
                    [{"id": "p1", "status": "succeeded", "captured": 1000}],
                    [{"id": "r1", "payment_id": "p1", "amount": 100}])))],
                "no path": [],
            }
            for label, args in cases.items():
                code, out, err = run(SCRIPT, *args)
                self.assertEqual(code, 2, label)
                self.assertEqual(out, "", label)
                self.assertEqual(len(err.strip().splitlines()), 1, f"{label}: {err!r}")
                self.assertNotIn("Traceback", err, label)

    def test_json_shape_and_non_ascii_ids(self):
        data = export([PAID], [refund("remboursement-é", 100, currency="USD"),
                               refund("退款-2", 100, payment_id="pay-404")])
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCRIPT, write(tmp, "mixed.json", json.dumps(data, ensure_ascii=False)), "--json")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(set(report), {"findings", "counts"})
        for finding in report["findings"]:
            self.assertEqual(set(finding), {"severity", "check", "record", "message"})
        records = {(f["check"], f["record"]) for f in report["findings"]}
        self.assertIn(("REF-CURRENCY", "remboursement-é"), records)
        self.assertIn(("REF-STATUS", "退款-2"), records)
        self.assertEqual(report["counts"], {"critical": 0, "high": 2, "medium": 0, "total": 2})

    def test_text_output_survives_ids_outside_the_console_code_page(self):
        data = export([PAID], [refund("退款-1", 100, payment_id="pay-404")])
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(SCRIPT, write(tmp, "cjk.json", json.dumps(data, ensure_ascii=False)))
        self.assertEqual(code, 1)
        self.assertIn("HIGH REF-STATUS ", out)
        self.assertNotIn("Traceback", err)

    def test_self_test(self):
        code, out, _ = run(SCRIPT, "--self-test")
        self.assertEqual(code, 0)
        self.assertRegex(out.strip(), r"^self-test: (\d+) of \1 cases passed$")


if __name__ == "__main__":
    unittest.main()
