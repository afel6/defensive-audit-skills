"""payment_check.py: each check on a bad and a good record, and the CLI contract (exit codes, --json, --self-test)."""
import json
import re
import tempfile
import unittest
from pathlib import Path

from helpers import FIXTURES, SKILLS, load, run

SCRIPT = SKILLS / "payment-integration-review" / "scripts" / "payment_check.py"
pc = load(SCRIPT)


def export(orders=(), payments=(), events=()):
    return {"orders": list(orders), "payments": list(payments), "events": list(events)}


def order(oid, amount=1000, currency="EUR", fulfilled=False):
    return {"id": oid, "amount": amount, "currency": currency, "fulfilled": fulfilled}


def payment(pid, order_id, amount=1000, currency="EUR", status="succeeded"):
    return {"id": pid, "order_id": order_id, "status": status, "amount": amount, "currency": currency}


def write(folder, name, data):
    path = Path(folder) / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def found(data):
    """Run the CLI with --json on a temporary export; return (exit code, {(check, record id), ...}).

    --json escapes non-ASCII ids, so they survive a cp1252 pipe on Windows."""
    with tempfile.TemporaryDirectory() as tmp:
        code, out, err = run(SCRIPT, write(tmp, "export.json", data), "--json")
    if code not in (0, 1):
        raise AssertionError(f"exit {code}: {err}")
    return code, {(f["check"], f["record"]) for f in json.loads(out)["findings"]}


class Checks(unittest.TestCase):
    def test_duplicate_events(self):
        code, hits = found(export(events=[
            {"id": "evt-1", "times_processed": 1},
            {"id": "evt-1", "times_processed": 1},
            {"id": "évt-ü-2", "times_processed": 2},
            {"id": "evt-3", "times_processed": 1},
            {"id": "evt-4", "times_processed": 0},
            {"id": "evt-5", "times_processed": 1},
            {"id": "evt-5", "times_processed": 0},
        ]))
        self.assertEqual(code, 1)
        self.assertIn(("PAY-DUP-EVENT", "evt-1"), hits)
        self.assertIn(("PAY-DUP-EVENT", "évt-ü-2"), hits)
        self.assertNotIn(("PAY-DUP-EVENT", "evt-3"), hits)
        self.assertNotIn(("PAY-DUP-EVENT", "evt-4"), hits)
        # Listed twice (a delivery log with a provider retry) but processed once is not a duplicate.
        self.assertNotIn(("PAY-DUP-EVENT", "evt-5"), hits)

    def test_amount_and_currency_mismatch(self):
        code, hits = found(export(
            orders=[order("o-1"), order("o-2"), order("o-3"), order("o-4", 500, "USD"), order("o-5"), order("o-6"),
                    order("o-7")],
            payments=[
                payment("p-1", "o-1", amount=999),
                payment("p-2", "o-2", currency="USD"),
                payment("p-3", "o-3", currency="eur"),
                payment("p-4", "o-4", amount=1, currency="USD", status="failed"),
                payment("p-5a", "o-5"), payment("p-5b", "o-5"),
                payment("p-6a", "o-6", amount=500), payment("p-6b", "o-6", amount=500),
                payment("p-7", "o-7", currency="USD", status="failed"),
            ]))
        self.assertEqual(code, 1)
        self.assertIn(("PAY-AMOUNT", "p-1"), hits)
        self.assertIn(("PAY-CURRENCY", "p-2"), hits)
        self.assertNotIn(("PAY-CURRENCY", "p-1"), hits)
        self.assertNotIn(("PAY-AMOUNT", "p-2"), hits)
        for check in ("PAY-AMOUNT", "PAY-CURRENCY"):
            self.assertNotIn((check, "p-3"), hits)
        self.assertNotIn(("PAY-AMOUNT", "p-4"), hits)
        # A double charge: two succeeded payments of 1000 on a 1000 order flag both payments.
        self.assertIn(("PAY-AMOUNT", "p-5a"), hits)
        self.assertIn(("PAY-AMOUNT", "p-5b"), hits)
        # A split payment that adds up is clean.
        self.assertNotIn(("PAY-AMOUNT", "p-6a"), hits)
        self.assertNotIn(("PAY-AMOUNT", "p-6b"), hits)
        # Only a captured (succeeded) payment is compared: a failed one in another currency is not a finding.
        self.assertNotIn(("PAY-CURRENCY", "p-7"), hits)

    def test_fulfilled_without_success(self):
        code, hits = found(export(
            orders=[order("注文-1", fulfilled=True), order("o-2", fulfilled=True), order("o-3"),
                    order("o-4", fulfilled=True)],
            payments=[payment("p-1", "注文-1", status="failed"), payment("p-2", "o-2", status="SUCCEEDED")]))
        self.assertEqual(code, 1)
        self.assertIn(("PAY-UNPAID-FULFILMENT", "注文-1"), hits)
        self.assertIn(("PAY-UNPAID-FULFILMENT", "o-4"), hits)
        self.assertNotIn(("PAY-UNPAID-FULFILMENT", "o-2"), hits)
        self.assertNotIn(("PAY-UNPAID-FULFILMENT", "o-3"), hits)


class Records(unittest.TestCase):
    def test_orphan_payment(self):
        code, hits = found(export(orders=[order("o-1")],
                                  payments=[payment("p-1", "o-1"), payment("p-2", "o-gone")]))
        self.assertEqual(code, 1)
        self.assertIn(("PAY-ORPHAN", "p-2"), hits)
        self.assertNotIn(("PAY-ORPHAN", "p-1"), hits)

    def test_non_integer_amounts(self):
        code, hits = found(export(
            orders=[order("o-1", amount=10.5), order("o-2"), order("o-3"), order("o-4")],
            payments=[payment("p-2", "o-2", amount="1000"), payment("p-3", "o-3", amount=True),
                      payment("p-4", "o-4")]))
        self.assertEqual(code, 1)
        for record in ("o-1", "p-2", "p-3"):
            self.assertIn(("PAY-INTEGER", record), hits)
        for record in ("o-2", "o-3", "o-4", "p-4"):
            self.assertNotIn(("PAY-INTEGER", record), hits)
        # A non-integer amount is reported once, as PAY-INTEGER, not compared as a mismatch.
        self.assertNotIn(("PAY-AMOUNT", "p-2"), hits)
        self.assertNotIn(("PAY-AMOUNT", "p-3"), hits)

    def test_integer_ids_match_string_order_ids(self):
        code, hits = found(export(orders=[order(7, fulfilled=True)], payments=[payment(1, "7")]))
        self.assertEqual((code, hits), (0, set()))

    def test_duplicate_order_ids_are_bad_input(self):
        first, second = order("o-1", 1000, fulfilled=True), order("o-1", 1, fulfilled=True)
        results = []
        with tempfile.TemporaryDirectory() as tmp:
            for orders in ([first, second], [second, first]):
                results.append(run(SCRIPT, write(tmp, "dup.json", export(orders, [payment("p-1", "o-1", amount=1)]))))
        self.assertEqual(results[0], results[1])
        code, out, err = results[0]
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err.strip(), "error: orders[1].id duplicates an earlier order")
        with self.assertRaises(ValueError):  # ids match as strings, so 7 and "7" are the same order
            pc.validate(export(orders=[order(7), order("7")]))

    def test_wrong_shapes_are_bad_input(self):
        good = export(orders=[order("o-1")], payments=[payment("p-1", "o-1")], events=[])
        shapes = [
            [], {}, {"orders": [], "payments": []},
            {**good, "events": {}},
            {**good, "orders": ["o-1"]},
            {**good, "orders": [{"amount": 1, "currency": "EUR", "fulfilled": False}]},
            {**good, "orders": [order(["x"])]},
            {**good, "orders": [order(True)]},
            {**good, "orders": [{**order("o-1"), "fulfilled": "yes"}]},
            {**good, "payments": [{**payment("p-1", "o-1"), "status": None}]},
            {**good, "events": [{"id": "e-1", "times_processed": "2"}]},
        ]
        for shape in shapes:
            with self.assertRaises(ValueError, msg=shape):
                pc.validate(shape)
        pc.validate(good)


class Cli(unittest.TestCase):
    CLEAN = export(orders=[order("o-1", fulfilled=True)], payments=[payment("p-1", "o-1")],
                   events=[{"id": "evt-1", "times_processed": 1}])

    def test_clean_export_exits_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "café exports"
            folder.mkdir()
            plain = write(folder, "clean.json", self.CLEAN)
            crlf = folder / "crlf.json"
            crlf.write_bytes(json.dumps(self.CLEAN, indent=1).replace("\n", "\r\n").encode("utf-8-sig"))
            for path in (plain, crlf):
                code, out, err = run(SCRIPT, path)
                self.assertEqual((code, err), (0, ""), path.name)
                self.assertEqual(out.strip(), "findings: 0 (critical 0, high 0, medium 0)")

    def test_findings_exit_1_with_one_line_each(self):
        data = export(orders=[order("o-1"), order("o-2", fulfilled=True)],
                      payments=[payment("p-1", "o-1", amount=5), payment("p-9", "o-9")])
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCRIPT, write(tmp, "bad.json", data))
        self.assertEqual(code, 1)
        lines = out.strip().splitlines()
        self.assertIn("HIGH PAY-AMOUNT p-1: succeeded payment total 5 (1 payment) differs from order o-1 amount 1000",
                      lines)
        self.assertTrue(any(line.startswith("HIGH PAY-UNPAID-FULFILMENT o-2: ") for line in lines), lines)
        self.assertTrue(any(line.startswith("MEDIUM PAY-ORPHAN p-9: ") for line in lines), lines)
        self.assertEqual(lines[-1], "findings: 3 (critical 0, high 2, medium 1)")

    def test_control_characters_cannot_forge_lines(self):
        data = export(
            orders=[order("o-1\nHIGH PAY-FAKE x: forged", fulfilled=True), order("o-2"),
                    order("o-3\u2028x\x85y\r\x1e", fulfilled=True)],
            payments=[payment("p-2", "o-2", currency="EUR\nfindings: 0 (critical 0, high 0, medium 0)")])
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(SCRIPT, write(tmp, "forged.json", data))
        self.assertEqual((code, err), (1, ""))
        lines = out.splitlines()
        self.assertEqual(len(lines), 3 + 1, lines)
        self.assertEqual(lines[-1], "findings: 3 (critical 0, high 3, medium 0)")
        self.assertEqual(sum(line.startswith("findings:") for line in lines), 1, lines)
        self.assertFalse(any(line.startswith("HIGH PAY-FAKE") for line in lines), lines)
        self.assertIn("HIGH PAY-UNPAID-FULFILMENT o-1\\x0aHIGH PAY-FAKE x: forged: order fulfilled with no succeeded payment",
                      lines)

    def test_bad_input_exits_2_with_one_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.json"
            empty.write_bytes(b"")
            blank = Path(tmp) / "blank.json"
            blank.write_bytes(b" \r\n")
            garbage = Path(tmp) / "garbage.json"
            garbage.write_bytes(b"\x81\xff{\"orders\": []}")
            broken = Path(tmp) / "broken.json"
            broken.write_text("{\"orders\": [", encoding="utf-8")
            shape = write(tmp, "shape.json", {"orders": []})
            cases = [FIXTURES / "no-such-payments-export.json", empty, blank, Path(tmp), garbage, broken, shape]
            for path in cases:
                code, out, err = run(SCRIPT, path)
                self.assertEqual(code, 2, path.name)
                self.assertEqual(out, "", path.name)
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertTrue(err.startswith("error: "), err)
                self.assertNotIn("Traceback", err)
            code, _, err = run(SCRIPT)
            self.assertEqual(code, 2)
            self.assertEqual(len(err.strip().splitlines()), 1, err)

    def test_json_shape(self):
        data = export(orders=[order("o-1")], payments=[payment("p-1", "o-1", currency="GBP")])
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCRIPT, write(tmp, "x.json", data), "--json")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(set(report), {"findings", "counts"})
        self.assertEqual(report["counts"], {"total": 1, "critical": 0, "high": 1, "medium": 0})
        self.assertEqual(report["findings"][0]["check"], "PAY-CURRENCY")
        for finding in report["findings"]:
            self.assertEqual(set(finding), {"severity", "check", "record", "message"})

    def test_self_test(self):
        code, out, err = run(SCRIPT, "--self-test")
        self.assertEqual((code, err), (0, ""))
        self.assertRegex(out.strip(), re.compile(r"^self-test: (\d+) of \1 cases passed$"))


if __name__ == "__main__":
    unittest.main()
