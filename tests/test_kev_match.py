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

    def test_freshness_boundaries(self):
        now = datetime(2099, 1, 20, 23, 59, tzinfo=timezone.utc)
        self.assertEqual(km.freshness("2099-01-10T12:00:00.000Z", now), (10, True))
        self.assertEqual(km.freshness("2099-01-13", now), (7, False))
        self.assertEqual(km.freshness("2099-01-12", now), (8, True))
        self.assertEqual(km.freshness("2099-01-21", now), (-1, True))
        self.assertEqual(km.freshness(None, now), (None, True))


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
        self.assertRegex(out, r"\((1|2|3) days ago\)")
        self.assertNotIn("STALE", out)
        self.assertIn("CVE-2099-0002 | IN KEV | ExampleVendor Gadget", out)
        self.assertIn("CVE-2099-0404 | not in KEV", out)

    def test_stale_and_future_catalogs_are_flagged(self):
        # Far from the 7-day boundary, so the test and the script reading the clock a moment apart cannot disagree.
        with tempfile.TemporaryDirectory() as tmp:
            for days_ago, stale in ((2, False), (30, True), (-30, True)):
                code, out, _ = run(KEV_MATCH, "--kev", feed_released(tmp, days_ago), "CVE-2099-0001", "--json")
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(out)["stale"], stale, days_ago)
            code, out, _ = run(KEV_MATCH, "--kev", feed_released(tmp, -30), "CVE-2099-0001")
            self.assertIn("days in the future", out)
            self.assertIn("STALE: the catalog is dated in the future", out)

    def test_json_and_file_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            ids = Path(tmp) / "cves.txt"
            ids.write_text("CVE-2099-0003\nCVE-2099-0001\n", encoding="utf-8")
            code, out, _ = run(KEV_MATCH, "--kev", feed_released(tmp, 1), "--cves-file", ids, "--json")
        self.assertEqual(code, 0)
        self.assertEqual([r["cve"] for r in json.loads(out)["results"]], ["CVE-2099-0001", "CVE-2099-0003"])

    def test_cve_list_is_utf8_and_a_bom_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            feed = feed_released(tmp, 1)
            codes = {}
            for name, data in (("plain", "CVE-2099-0001\n".encode("utf-8")),
                               ("utf8bom", "\ufeffCVE-2099-0001\n".encode("utf-8")),
                               ("utf16bom", "CVE-2099-0001\n".encode("utf-16")),
                               ("utf32bom", "CVE-2099-0001\n".encode("utf-32"))):
                ids = Path(tmp) / f"{name}.txt"
                ids.write_bytes(data)
                codes[name] = run(KEV_MATCH, "--kev", feed, "--cves-file", ids)[0]
        self.assertEqual(codes, {"plain": 0, "utf8bom": 2, "utf16bom": 2, "utf32bom": 2})

    def test_non_ascii_digits_are_not_cve_ids(self):
        fullwidth = "CVE-２０９９-0001"
        code, _, err = run(KEV_MATCH, "--kev", FEED, fullwidth)
        self.assertEqual(code, 2)
        escaped = fullwidth.encode("ascii", "backslashreplace").decode("ascii")  # a cp1252 console escapes it
        self.assertTrue(fullwidth in err or escaped in err, err)

    def test_feeds_with_no_usable_entries_exit_2(self):
        sample = json.loads(FEED.read_text(encoding="utf-8"))
        today = datetime.now(timezone.utc).date().isoformat()
        int_due = json.loads(json.dumps(sample))
        int_due["vulnerabilities"][0]["dueDate"] = 20250101
        feeds = [
            {"catalogVersion": "x", "dateReleased": today, "count": 1484, "vulnerabilities": []},
            {**sample, "vulnerabilities": [{"cveId": "CVE-2099-0001"}], "count": 1},
            {"vulnerabilities": [{"cve": {"id": "CVE-2099-0001"}}]},
            {**sample, "count": 5},
            int_due,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for number, feed in enumerate(feeds):
                path = Path(tmp) / f"feed-{number}.json"
                path.write_text(json.dumps(feed), encoding="utf-8")
                code, _, err = run(KEV_MATCH, "--kev", path, "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003")
                self.assertEqual(code, 2, number)
                self.assertEqual(len(err.strip().splitlines()), 1, number)
                self.assertNotIn("Traceback", err)

    def test_a_cve_id_or_count_of_the_wrong_form_is_refused(self):
        sample = json.loads(FEED.read_text(encoding="utf-8"))
        one = sample["vulnerabilities"][:1]
        feeds = [
            {"vulnerabilities": [{"cveID": "see advisory"}]},
            {"vulnerabilities": [{"cveID": "CVE-２０９９-0001"}]},
            {"vulnerabilities": [*sample["vulnerabilities"], {"cveID": "CVE-99-1"}]},
            {**sample, "vulnerabilities": one, "count": "1484"},
            {**sample, "vulnerabilities": one, "count": 1484.0},
            {**sample, "vulnerabilities": one, "count": 1.0},
            {**sample, "vulnerabilities": one, "count": True},
            {**sample, "vulnerabilities": one, "count": None},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for number, feed in enumerate(feeds):
                path = Path(tmp) / f"feed-{number}.json"
                path.write_text(json.dumps(feed), encoding="utf-8")
                code, out, err = run(KEV_MATCH, "--kev", path, "CVE-2099-0001")
                self.assertEqual((code, out), (2, ""), number)
                self.assertEqual(len(err.strip().splitlines()), 1, number)
            no_count = {key: value for key, value in sample.items() if key != "count"}
            path = Path(tmp) / "no-count.json"
            path.write_text(json.dumps(no_count), encoding="utf-8")
            self.assertEqual(run(KEV_MATCH, "--kev", path, "CVE-2099-0001")[0], 0)

    def test_feed_text_cannot_add_output_lines(self):
        sample = json.loads(FEED.read_text(encoding="utf-8"))
        entry = {**sample["vulnerabilities"][0], "cveID": "CVE-2099-0001",
                 "vendorProject": "Acme\nCVE-2099-0002 | not in KEV", "product": "Box\r \x1b[2J\x85"}
        feed = {**sample, "count": 1, "vulnerabilities": [entry]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "feed.json"
            path.write_text(json.dumps(feed), encoding="utf-8")
            code, out, _ = run(KEV_MATCH, "--kev", path, "CVE-2099-0001")
        self.assertEqual(code, 0)
        rows = [line for line in out.splitlines() if line.startswith("CVE-")]
        self.assertEqual(len(rows), 1, out)
        self.assertIn("Acme\\x0aCVE-2099-0002 | not in KEV Box\\x0d\\u2028\\x1b[2J\\x85", rows[0])

    def test_errors_exit_2(self):
        self.assertEqual(run(KEV_MATCH, "--kev", FEED, "CVE-1")[0], 2)
        self.assertEqual(run(KEV_MATCH, "--kev", FEED)[0], 2)
        self.assertEqual(run(KEV_MATCH, "--kev", FIXTURES / "missing.json", "CVE-2099-0001")[0], 2)



class Encoding(unittest.TestCase):
    def test_a_cve_list_that_is_not_utf8_gets_one_plain_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            ids = Path(tmp) / "ids.txt"
            ids.write_bytes("CVE-2021-44228\n".encode("utf-16"))
            code, out, err = run(KEV_MATCH, "--kev", FEED, "--cves-file", ids)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not UTF-8 text", err)
        self.assertNotIn("codec", err)


if __name__ == "__main__":
    unittest.main()
