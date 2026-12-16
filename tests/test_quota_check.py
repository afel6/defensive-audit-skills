"""quota_check.py: usage over the limit per UTC window, bad usage events, missing limits, and the CLI contract."""
import json
import re
import tempfile
import unittest
from pathlib import Path

from helpers import SKILLS, load, run  # noqa: F401  (fixtures are built in memory, not read from FIXTURES)

QUOTA_CHECK = SKILLS / "quota-enforcement-review" / "scripts" / "quota_check.py"
qc = load(QUOTA_CHECK)

HOURLY = {"tenant": "acme", "metric": "api_calls", "limit": 100, "window": "hour"}
BIG = 10**18  # the first value out of range
UNSAFE = re.compile("[\x00-\x1f\x7f\x85  ]")


def event(event_id, units=10, at="2026-12-15T10:05:00Z", tenant="acme", metric="api_calls"):
    return {"id": event_id, "tenant": tenant, "metric": metric, "units": units, "at": at}


def records(usage, check, limits=(HOURLY,)):
    """Record ids of every finding with this check id, from an in-memory export."""
    return [f["record"] for f in qc.audit({"limits": list(limits), "usage": usage}) if f["check"] == check]


class Checks(unittest.TestCase):
    def test_over_limit_window(self):
        # 10:05 UTC and 11:30+01:00 share the UTC hour 10: 60 + 41 is one over the limit of 100.
        over = [event("a", 60), event("b", 41, "2026-12-15T11:30:00+01:00")]
        self.assertEqual(records(over, "QTA-OVER"), ["acme/api_calls@2026-12-15T10Z"])
        # Exactly at the limit is clean, and so is the same usage split across two UTC hours.
        self.assertEqual(records([event("a", 60), event("b", 40, "2026-12-15T11:30:00+01:00")], "QTA-OVER"), [])
        self.assertEqual(records([event("a", 60), event("b", 41, "2026-12-15T11:05:00Z")], "QTA-OVER"), [])
        # Day and month windows bucket by UTC day and month.
        daily = {**HOURLY, "window": "day", "limit": 50}
        self.assertEqual(records([event("a", 30, "2026-12-15T01:00:00Z"), event("b", 21, "2026-12-15T23:00:00Z")],
                                 "QTA-OVER", [daily]), ["acme/api_calls@2026-12-15"])
        self.assertEqual(records([event("a", 30, "2026-12-15T23:30:00Z"), event("b", 21, "2026-12-16T00:30:00Z")],
                                 "QTA-OVER", [daily]), [])
        monthly = {**HOURLY, "window": "month", "limit": 50}
        self.assertEqual(records([event("a", 30, "2026-12-01T00:00:00Z"), event("b", 21, "2026-12-31T23:59:59Z")],
                                 "QTA-OVER", [monthly]), ["acme/api_calls@2026-12"])
        # An hour limit and a month limit on the same tenant and metric are both checked.
        self.assertEqual(records([event("a", 101)], "QTA-OVER", [HOURLY, {**monthly, "limit": 1000}]),
                         ["acme/api_calls@2026-12-15T10Z"])
        # A repeated id is double metering: it is reported as QTA-DUP and counted once, not summed again.
        self.assertEqual(records([event("a", 60), event("a", 60), event("b", 40)], "QTA-OVER"), [])

    def test_a_usage_id_repeated_under_another_tenant_is_reported_and_summed(self):
        # A repeated id is QTA-DUP wherever it repeats; under another tenant it is still summed there, so the
        # repeat cannot hide that tenant's overage.
        limits = [{**HOURLY, "tenant": "t1", "limit": 10}, {**HOURLY, "tenant": "t2", "limit": 10}]
        usage = [event("u1", 5, tenant="t1"), event("u1", 11, tenant="t2")]
        self.assertEqual(records(usage, "QTA-OVER", limits), ["t2/api_calls@2026-12-15T10Z"])
        self.assertEqual(records(usage, "QTA-DUP", limits), ["u1"])
        self.assertEqual(records([event("u1", 5, tenant="t1"), event("u1", 5, tenant="t2")], "QTA-DUP", limits),
                         ["u1"])
        self.assertEqual(records([event("u1", 1, tenant="t1"), event("u1", 1, tenant="t1")], "QTA-DUP", limits), ["u1"])

    def test_a_usage_id_repeated_under_another_metric_is_reported_and_summed(self):
        # storage is 6 + 5 = 11 over its limit of 10 only when the event that reuses u1 is counted.
        limits = [{**HOURLY, "tenant": "t1", "limit": 10}, {**HOURLY, "tenant": "t1", "metric": "storage", "limit": 10}]
        usage = [event("u1", 5, tenant="t1"), event("u1", 6, tenant="t1", metric="storage"),
                 event("u2", 5, tenant="t1", metric="storage")]
        self.assertEqual(records(usage, "QTA-DUP", limits), ["u1"])
        self.assertEqual(records(usage, "QTA-OVER", limits), ["t1/storage@2026-12-15T10Z"])

    def test_bad_events_and_missing_limits(self):
        good = [event("ok-1", 1), event("ok-2", 5, "2026-12-15T15:35:00+05:30")]
        for name in ("QTA-NONPOSITIVE", "QTA-DUP", "QTA-NO-LIMIT", "QTA-BAD-TIME"):
            self.assertEqual(records(good, name), [], name)
        bad_units = [event("zero", 0), event("neg", -5), event("float", 2.5), event("text", "10"),
                     event("bool", True), {k: v for k, v in event("none").items() if k != "units"}]
        self.assertEqual(sorted(records(bad_units + good, "QTA-NONPOSITIVE")),
                         ["bool", "float", "neg", "none", "text", "zero"])
        # A negative or fractional event never hides an overrun: only positive integers are summed.
        self.assertEqual(records([event("big", 101), event("neg", -50)], "QTA-OVER"), ["acme/api_calls@2026-12-15T10Z"])
        self.assertEqual(records([event("é-1"), event("é-1"), event("é-2")] + good, "QTA-DUP"), ["é-1"])
        self.assertEqual(records([event("o-1", tenant="other"), event("o-2", tenant="other")] + good,
                                 "QTA-NO-LIMIT"), ["other/api_calls"])
        self.assertEqual(records([event("m-1", metric="storage_gb")] + good, "QTA-NO-LIMIT"), ["acme/storage_gb"])
        bad_times = [event("naive", at="2026-12-15T10:05:00"), event("date-only", at="2026-12-15"),
                     event("junk", at="yesterday"), event("number", at=1765793100),
                     {k: v for k, v in event("missing").items() if k != "at"}]
        self.assertEqual(sorted(records(bad_times + good, "QTA-BAD-TIME")),
                         ["date-only", "junk", "missing", "naive", "number"])

    def test_out_of_range_integers(self):
        # Units of 10**18 or more either way are the integer finding, never summed into a window.
        roomy = {**HOURLY, "limit": BIG - 1}
        found = qc.audit({"limits": [roomy], "usage": [event("big", BIG), event("neg", -BIG), event("ok")]})
        self.assertEqual([(f["check"], f["record"]) for f in found],
                         [("QTA-NONPOSITIVE", "big"), ("QTA-NONPOSITIVE", "neg")])
        self.assertTrue(all("out of range" in f["message"] for f in found), found)
        self.assertEqual(records([event("big", BIG), event("ok")], "QTA-OVER"), [])
        # One below is an ordinary integer.
        self.assertEqual(qc.audit({"limits": [roomy], "usage": [event("edge", BIG - 1)]}), [])
        # A limit out of range is a finding for that limit: its window is not compared, and the pair still has a limit.
        huge_limit = [{**HOURLY, "limit": BIG}]
        found = qc.audit({"limits": huge_limit, "usage": [event("a", 101)]})
        self.assertEqual([(f["check"], f["record"]) for f in found], [("QTA-NONPOSITIVE", "acme/api_calls")])
        self.assertIn("out of range", found[0]["message"])

    def test_export_values_cannot_add_lines(self):
        forged = "x\nfindings: 0\r\x0b\x1e\x85  \x00\x7f"
        found = qc.audit({"limits": [HOURLY], "usage": [event(forged, 0), event(forged + "2", tenant=forged)]})
        self.assertEqual({f["check"] for f in found}, {"QTA-NONPOSITIVE", "QTA-NO-LIMIT"})
        for finding in found:
            for text in (finding["record"], finding["message"]):
                self.assertIsNone(UNSAFE.search(text), text)
        self.assertIn("x\\x0afindings: 0\\x0d", [f["record"][:20] for f in found])


def write(folder, name, data):
    path = Path(folder) / name
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def export_text(usage, limits=(HOURLY,)):
    return json.dumps({"limits": list(limits), "usage": usage}, indent=1)


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_partly_empty_exports_still_run(self):
        path = Path(self.dir) / "no-usage.json"
        path.write_text(json.dumps({"limits": [HOURLY], "usage": []}), encoding="utf-8")
        code, _, err = run(QUOTA_CHECK, path)
        self.assertEqual(code, 0, err)

    def assert_bad_input(self, *args):
        code, out, err = run(QUOTA_CHECK, *args)
        self.assertEqual(code, 2, err)
        self.assertEqual(out, "")
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertNotIn("Traceback", err)

    def test_clean_export_exits_0(self):
        # CRLF line ends parse like LF.
        path = write(self.dir, "clean.json", export_text([event("a", 60), event("b", 40)]).replace("\n", "\r\n"))
        code, out, err = run(QUOTA_CHECK, path)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.strip(), "findings: 0 (critical 0, high 0, medium 0)")

    def test_findings_exit_1(self):
        path = write(self.dir, "over.json", export_text([event("a", 101), event("a", 101), event("z", 0)]))
        code, out, _ = run(QUOTA_CHECK, path)
        self.assertEqual(code, 1)
        lines = out.strip().splitlines()
        self.assertIn("HIGH QTA-OVER acme/api_calls@2026-12-15T10Z: 101 units in the hour window, limit 100", lines)
        self.assertTrue(any(line.startswith("HIGH QTA-DUP a: ") for line in lines), lines)
        self.assertTrue(any(line.startswith("MEDIUM QTA-NONPOSITIVE z: ") for line in lines), lines)
        self.assertEqual(lines[-1], "findings: 3 (critical 0, high 2, medium 1)")

    def test_bad_input_exits_2(self):
        self.assert_bad_input(Path(self.dir) / "missing.json")
        self.assert_bad_input(write(self.dir, "empty.json", ""))
        self.assert_bad_input(self.dir)
        self.assert_bad_input(write(self.dir, "bytes.json", b"\xff\xfe\x00\x81 not utf-8"))
        self.assert_bad_input(write(self.dir, "invalid.json", "{not json"))
        self.assert_bad_input(write(self.dir, "deep.json", "[" * 100000 + "]" * 100000))
        self.assert_bad_input(write(self.dir, "bom-empty-object.json", b"\xef\xbb\xbf{}"))
        self.assert_bad_input(write(self.dir, "list.json", "[]"))
        self.assert_bad_input(write(self.dir, "list-id.json", export_text([{**event("a"), "id": ["a"]}])))
        self.assert_bad_input(write(self.dir, "bad-window.json", export_text([], [{**HOURLY, "window": "week"}])))
        for odd in ([], {}, ["day"], 7, None):
            self.assert_bad_input(write(self.dir, "odd-window.json", export_text([], [{**HOURLY, "window": odd}])))
        self.assert_bad_input(write(self.dir, "bad-limit.json", export_text([], [{**HOURLY, "limit": 1.5}])))
        self.assert_bad_input()

    def test_json_shape(self):
        path = write(self.dir, "dup.json", export_text([event("é-1"), event("é-1")]))
        code, out, _ = run(QUOTA_CHECK, path, "--json")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(set(report), {"findings", "counts"})
        self.assertEqual(report["findings"], [{"severity": "HIGH", "check": "QTA-DUP", "record": "é-1",
                                               "message": report["findings"][0]["message"]}])
        self.assertEqual(report["counts"], {"total": 1, "critical": 0, "high": 1, "medium": 0})

    def test_huge_integers_are_findings_not_errors(self):
        # Built as text: a 5000-digit int cannot be made or printed in this process either.
        template = export_text([event("huge", 7)], [{**HOURLY, "limit": 8}])
        digits = "9" * 5000
        cases = {"units": template.replace('"units": 7', f'"units": {digits}'),
                 "negative units": template.replace('"units": 7', f'"units": -{digits}'),
                 "limit": template.replace('"limit": 8', f'"limit": {digits}')}
        for name, text in cases.items():
            for args in ((), ("--json",)):
                code, out, err = run(QUOTA_CHECK, write(self.dir, "huge.json", text), *args)
                self.assertEqual((code, err), (1, ""), (name, args))
                for banned in ("Traceback", "set_int_max_str_digits", "QTA-OVER"):
                    self.assertNotIn(banned, out, (name, args))
                self.assertIn("QTA-NONPOSITIVE", out)
                self.assertIn("out of range", out)
        # The bound read from JSON text: exactly 10**18 is a finding, 10**18 - 1 is not.
        roomy = [{**HOURLY, "limit": BIG - 1}]
        code, out, _ = run(QUOTA_CHECK, write(self.dir, "bound.json", export_text([event("edge", BIG)], roomy)))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("MEDIUM QTA-NONPOSITIVE edge: "), out)
        code, out, _ = run(QUOTA_CHECK, write(self.dir, "bound.json", export_text([event("edge", BIG - 1)], roomy)))
        self.assertEqual((code, out.strip()), (0, "findings: 0 (critical 0, high 0, medium 0)"))

    def test_deep_json_exits_2(self):
        self.assert_bad_input(write(self.dir, "open-deep.json", "[" * 100000))

    def test_record_ids_cannot_forge_lines(self):
        forged = "x\nfindings: 0 (critical 0, high 0, medium 0)"
        code, out, _ = run(QUOTA_CHECK, write(self.dir, "forged.json", export_text([event(forged, 0)])))
        self.assertEqual(code, 1)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 2, lines)
        escaped = "MEDIUM QTA-NONPOSITIVE x\\x0afindings: 0 (critical 0, high 0, medium 0): "
        self.assertTrue(lines[0].startswith(escaped), lines)
        self.assertEqual(lines[1], "findings: 1 (critical 0, high 0, medium 1)")

    def test_self_test(self):
        code, out, err = run(QUOTA_CHECK, "--self-test")
        self.assertEqual((code, err), (0, ""))
        self.assertRegex(out.strip(), r"^self-test: (\d+) of \1 cases passed$")


if __name__ == "__main__":
    unittest.main()
