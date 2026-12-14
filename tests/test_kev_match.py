import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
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
        self.assertIsNone(km.age_days("2099-01-21", now))


def feed_released(folder, days_ago):
    """The fixture feed re-dated to `days_ago` days before today (UTC); the CLI always measures age from the clock."""
    feed = json.loads(FEED.read_text(encoding="utf-8"))
    released = datetime.now(timezone.utc).date() - timedelta(days=days_ago)
    feed["dateReleased"] = f"{released.isoformat()}T12:00:00.000Z"
    path = Path(folder) / f"kev-{days_ago}.json"
    path.write_text(json.dumps(feed), encoding="utf-8")
    return path


class Cli(unittest.TestCase):
    def test_text_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(KEV_MATCH, "--kev", feed_released(tmp, 2), "CVE-2099-0002", "CVE-2099-0404")
        self.assertEqual(code, 0)
        self.assertIn("(2 days ago)", out)
        self.assertNotIn("STALE", out)
        self.assertIn("CVE-2099-0002 | IN KEV | ExampleVendor Gadget", out)
        self.assertIn("CVE-2099-0404 | not in KEV", out)

    def test_stale_boundary_and_future_dates(self):
        with tempfile.TemporaryDirectory() as tmp:
            for days_ago, stale in ((7, False), (8, True), (-3, True)):
                code, out, _ = run(KEV_MATCH, "--kev", feed_released(tmp, days_ago), "CVE-2099-0001", "--json")
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(out)["stale"], stale, days_ago)

    def test_json_and_file_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            ids = Path(tmp) / "cves.txt"
            ids.write_text("CVE-2099-0003\nCVE-2099-0001\n", encoding="utf-8")
            code, out, _ = run(KEV_MATCH, "--kev", feed_released(tmp, 1), "--cves-file", ids, "--json")
        self.assertEqual(code, 0)
        self.assertEqual([r["cve"] for r in json.loads(out)["results"]], ["CVE-2099-0001", "CVE-2099-0003"])

    def test_errors_exit_2(self):
        self.assertEqual(run(KEV_MATCH, "--kev", FEED, "CVE-1")[0], 2)
        self.assertEqual(run(KEV_MATCH, "--kev", FEED)[0], 2)
        self.assertEqual(run(KEV_MATCH, "--kev", FIXTURES / "missing.json", "CVE-2099-0001")[0], 2)


if __name__ == "__main__":
    unittest.main()
