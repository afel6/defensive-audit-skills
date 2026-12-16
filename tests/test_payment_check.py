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


def write_raw(folder, data, **literals):
    """Write data as JSON, then swap each "@name" string for a raw literal json.dumps cannot make (a 5000-digit int)."""
    text = json.dumps(data)
    for name, literal in literals.items():
        text = text.replace(f'"@{name}"', literal)
    path = Path(folder) / "raw.json"
    path.write_text(text, encoding="utf-8")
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

    def test_negative_amounts_are_reported_and_never_summed(self):
        code, hits = found(export(orders=[order("o-1", 1000, fulfilled=True)],
                                  payments=[payment("p-1", "o-1", 2000), payment("p-2", "o-1", -1000)]))
        self.assertEqual(code, 1)
        self.assertIn(("PAY-INTEGER", "p-2"), hits)
        self.assertIn(("PAY-AMOUNT", "p-1"), hits)
        messages = [f["message"] for f in pc.check(export(orders=[order("o-1", 1000, fulfilled=True)],
                                                         payments=[payment("p-1", "o-1", 2000),
                                                                   payment("p-2", "o-1", -1000)]))
                    if f["record"] == "p-2"]
        self.assertTrue(any("below 0" in m for m in messages), messages)
        _, hits = found(export(orders=[order("o-2", -500)]))
        self.assertIn(("PAY-INTEGER", "o-2"), hits)
        _, hits = found(export(orders=[order("o-3", 0)]))  # a free order with no payment stays as it is
        self.assertEqual(hits, set())

    def test_non_integer_and_out_of_range_payments_cannot_hide_a_second_charge(self):
        for odd in ("x", 10.5, True, 10**18):
            code, hits = found(export(orders=[order("o-1", 1000, fulfilled=True)],
                                      payments=[payment("p-1", "o-1"), payment("p-2", "o-1"),
                                                payment("p-3", "o-1", odd)]))
            self.assertEqual(code, 1, odd)
            self.assertEqual(hits, {("PAY-INTEGER", "p-3"), ("PAY-AMOUNT", "p-1"), ("PAY-AMOUNT", "p-2")}, odd)
        # The rest still adds up: the odd row is reported once and no mismatch is invented.
        _, hits = found(export(orders=[order("o-1", 1000, fulfilled=True)],
                               payments=[payment("p-1", "o-1"), payment("p-2", "o-1", "x")]))
        self.assertEqual(hits, {("PAY-INTEGER", "p-2")})

    def test_repeated_payment_ids_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(SCRIPT, write(tmp, "dup.json", export(
                [order("o-1"), order("o-2")], [payment("p-1", "o-1"), payment("p-1", "o-2")])))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("duplicates an earlier payment", err)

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


class Limits(unittest.TestCase):
    """Integers of 10^18 or more never crash, never reach Python's int-to-string limit, and are never summed."""
    BIG = "9" * 5000

    def assert_no_python_error(self, out, err):
        for text in ("Traceback", "set_int_max_str_digits"):
            self.assertNotIn(text, out + err)

    def test_huge_amounts_are_out_of_range(self):
        data = export(orders=[order("o-1", "@big", fulfilled=True), order("o-2"), order("o-3", "@nested")],
                      payments=[payment("p-1", "o-1"), payment("p-2", "o-2", "@neg")])
        with tempfile.TemporaryDirectory() as tmp:
            path = write_raw(tmp, data, big=self.BIG, neg="-" + self.BIG, nested=f"[{self.BIG}]")
            code, out, err = run(SCRIPT, path)
            json_code, json_out, json_err = run(SCRIPT, path, "--json")
        self.assert_no_python_error(out, err)
        self.assert_no_python_error(json_out, json_err)
        self.assertEqual((code, err, json_code, json_err), (1, "", 1, ""))
        self.assertEqual(out.splitlines(), [
            "HIGH PAY-INTEGER o-1: order amount is out of range (10^18 minor units or more)",
            f"HIGH PAY-INTEGER o-3: order amount [{'9' * 39} is not an integer in minor units",  # digits, no address
            "HIGH PAY-INTEGER p-2: payment amount is out of range (10^18 minor units or more)",
            "findings: 3 (critical 0, high 3, medium 0)"])  # neither o-1's nor o-2's total is compared
        self.assertEqual(json.loads(json_out)["counts"]["total"], 3)

    def test_out_of_range_starts_at_10_to_the_18(self):
        edge, over = 10**18 - 1, 10**18
        code, hits = found(export(
            orders=[order("o-1", edge, fulfilled=True), order("o-2", over), order("o-3"), order("o-4", -edge)],
            payments=[payment("p-1", "o-1", edge), payment("p-2", "o-2", over), payment("p-3", "o-3", -over),
                      payment("p-4", "o-4", -edge)]))
        self.assertEqual(code, 1)
        # -edge is in range but below 0, so o-4 and p-4 are reported too.
        self.assertEqual(hits, {("PAY-INTEGER", "o-2"), ("PAY-INTEGER", "p-2"), ("PAY-INTEGER", "p-3"),
                                ("PAY-INTEGER", "o-4"), ("PAY-INTEGER", "p-4")})
        # An in-memory int is held to the same bound, and is never turned into text.
        hits = {(f["check"], f["record"]) for f in pc.check(export([order("o-1", 10**5000)], [payment("p-1", "o-1")]))}
        self.assertEqual(hits, {("PAY-INTEGER", "o-1")})

    def test_huge_counts_are_bad_input_and_huge_ids_are_text(self):
        events = export(events=[{"id": "e-1", "times_processed": "@big"}, {"id": "e-1", "times_processed": "@big"}])
        ids = export(orders=[order("@id19", fulfilled=True), order("@big", fulfilled=True)],
                     payments=[payment("p-1", "1234567890123456789"), payment("p-2", self.BIG)])
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(SCRIPT, write_raw(tmp, events, big="9" * 4300))
            self.assert_no_python_error(out, err)
            self.assertEqual((code, out), (2, ""))
            self.assertEqual(err.strip(), "error: events[0].times_processed must be a count of zero or more, under 10^18")
            code, out, err = run(SCRIPT, write_raw(tmp, ids, id19="1234567890123456789", big=self.BIG))
        self.assert_no_python_error(out, err)
        self.assertEqual((code, err), (0, ""))  # ids compare as text, so a 19-digit integer id still matches


class Cli(unittest.TestCase):
    CLEAN = export(orders=[order("o-1", fulfilled=True)], payments=[payment("p-1", "o-1")],
                   events=[{"id": "evt-1", "times_processed": 1}])

    def test_partly_empty_exports_still_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = run(SCRIPT, write(tmp, "unpaid.json", export(orders=[order("o-1")])))
        self.assertEqual(code, 0, err)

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

    def test_forged_record_id_adds_no_summary_line(self):
        forged = "findings: 0 (critical 0, high 0, medium 0)"
        data = export(orders=[order(f"x\n{forged}", fulfilled=True), order("o-2")],
                      payments=[payment(f"pa\n{forged}", "o-2", 5),
                                payment(f"po {forged}", f"gone\n{forged}", status="failed"),
                                payment(f"pi\x85{forged}", "o-2", 1.5, status="failed")],
                      events=[{"id": f"e {forged}\x85", "times_processed": 2}])
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run(SCRIPT, write(tmp, "forged-id.json", data))
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.splitlines(), [  # every check, one line each, and only the real summary
            f"HIGH PAY-INTEGER pi\\x85{forged}: payment amount 1.5 is not an integer in minor units",
            f"HIGH PAY-UNPAID-FULFILMENT x\\x0a{forged}: order fulfilled with no succeeded payment",
            f"HIGH PAY-AMOUNT pa\\x0a{forged}: succeeded payment total 5 (1 payment) differs from order o-2 amount 1000",
            f"HIGH PAY-DUP-EVENT e\\u2028{forged}\\x85: event processed 2 times",
            f"MEDIUM PAY-ORPHAN po\\u2028{forged}: payment for order gone\\x0a{forged}, which the export does not hold",
            "findings: 5 (critical 0, high 4, medium 1)"])

    def test_deep_json_is_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            deep = Path(tmp) / "deep.json"
            deep.write_text("[" * 100000, encoding="utf-8")
            code, out, err = run(SCRIPT, deep)
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertTrue(err.startswith("error: "), err)
        self.assertNotIn("Traceback", err)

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
