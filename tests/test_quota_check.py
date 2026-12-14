"""quota_check.py: usage over the limit per UTC window, bad usage events, missing limits, and the CLI contract."""
import json
import tempfile
import unittest
from pathlib import Path

from helpers import FIXTURES, SKILLS, load, run  # noqa: F401  (fixtures are built in memory, not read from FIXTURES)

QUOTA_CHECK = SKILLS / "quota-enforcement-review" / "scripts" / "quota_check.py"
qc = load(QUOTA_CHECK)

HOURLY = {"tenant": "acme", "metric": "api_calls", "limit": 100, "window": "hour"}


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

    def test_self_test(self):
        code, out, err = run(QUOTA_CHECK, "--self-test")
        self.assertEqual((code, err), (0, ""))
        self.assertRegex(out.strip(), r"^self-test: (\d+) of \1 cases passed$")


if __name__ == "__main__":
    unittest.main()
