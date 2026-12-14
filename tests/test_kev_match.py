import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from helpers import FIXTURES, KEV_MATCH, load, run

km = load(KEV_MATCH)
FEED = FIXTURES / "kev.sample.json"


class Match(unittest.TestCase):
    def setUp(self):
        self.meta, self.index = km.load_kev(FEED)

    def test_loads_metadata_and_index(self):
        self.assertEqual(self.meta["catalog_version"], "2099.01.10")
        self.assertEqual(sorted(self.index), ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"])

    def test_order_is_ransomware_then_due_date_then_the_rest(self):
        ids = km.parse_ids(["CVE-2099-9999", "cve-2099-0003", "CVE-2099-0002", "CVE-2099-0001", "CVE-2099-0002"])
        rows = km.match(ids, self.index)
        self.assertEqual([r["cve"] for r in rows], ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-9999"])
        self.assertEqual([r["in_kev"] for r in rows], [True, True, True, False])
        self.assertEqual(rows[0]["ransomware"], "Known")
        self.assertIsNone(rows[3]["due_date"])

    def test_malformed_ids_are_named(self):
        with self.assertRaises(ValueError) as caught:
            km.parse_ids(["CVE-2099-0001", "CVE-99-1", "log4shell"])
        self.assertIn("CVE-99-1", str(caught.exception))
        self.assertIn("log4shell", str(caught.exception))

    def test_not_a_feed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.json"
            path.write_text(json.dumps({"items": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                km.load_kev(path)

    def test_age(self):
        now = datetime(2099, 1, 20, tzinfo=timezone.utc)
        self.assertEqual(km.age_days("2099-01-10T12:00:00.000Z", now), 10)
        self.assertIsNone(km.age_days(None, now))


class Cli(unittest.TestCase):
    def test_text_output_flags_stale_catalog(self):
        code, out, _ = run(KEV_MATCH, "--kev", FEED, "CVE-2099-0002", "CVE-2099-0404", "--now", "2099-01-20")
        self.assertEqual(code, 0)
        self.assertIn("released 2099-01-10T12:00:00.000Z (10 days ago)", out)
        self.assertIn("STALE", out)
        self.assertIn("CVE-2099-0002 | IN KEV | ExampleVendor Gadget", out)
        self.assertIn("CVE-2099-0404 | not in KEV", out)

    def test_fresh_catalog_json_and_file_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            ids = Path(tmp) / "cves.txt"
            ids.write_text("CVE-2099-0003\nCVE-2099-0001\n", encoding="utf-8")
            code, out, _ = run(KEV_MATCH, "--kev", FEED, "--cves-file", ids, "--json", "--now", "2099-01-12")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertFalse(report["stale"])
        self.assertEqual([r["cve"] for r in report["results"]], ["CVE-2099-0001", "CVE-2099-0003"])

    def test_errors_exit_2(self):
        self.assertEqual(run(KEV_MATCH, "--kev", FEED, "CVE-1")[0], 2)
        self.assertEqual(run(KEV_MATCH, "--kev", FEED)[0], 2)
        self.assertEqual(run(KEV_MATCH, "--kev", FIXTURES / "missing.json", "CVE-2099-0001")[0], 2)


if __name__ == "__main__":
    unittest.main()
