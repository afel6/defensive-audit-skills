import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from helpers import SCOPE_CHECK, SKILLS, load, run

sc = load(SCOPE_CHECK)
EXAMPLE = SKILLS / "engagement-scope-gate" / "references" / "scope.example.json"
RAW = json.loads(EXAMPLE.read_text(encoding="utf-8"))
INSIDE = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)


def scope(**changes):
    raw = copy.deepcopy(RAW)
    raw.update(changes)
    return sc.load_scope(raw)


class LoadScope(unittest.TestCase):
    def assertInvalid(self, raw, fragment):
        with self.assertRaises(sc.ScopeError) as caught:
            sc.load_scope(raw)
        self.assertIn(fragment, str(caught.exception))

    def test_example_is_valid(self):
        loaded = sc.load_scope(RAW)
        self.assertEqual(loaded["engagement_id"], "EXAMPLE-2026-001")
        self.assertIn("safe-validation", loaded["tests"])

    def test_missing_authorisation_is_invalid(self):
        raw = copy.deepcopy(RAW)
        del raw["authorisation"]
        self.assertInvalid(raw, "authorisation is missing")

    def test_each_authorisation_field_is_required(self):
        for field in ("granted_by", "document", "signed_on"):
            raw = copy.deepcopy(RAW)
            raw["authorisation"][field] = " "
            self.assertInvalid(raw, f"authorisation.{field}")

    def test_owner_confirmation_must_be_true(self):
        raw = copy.deepcopy(RAW)
        raw["authorisation"]["asset_owner_confirmed"] = "yes"
        self.assertInvalid(raw, "asset_owner_confirmed")

    def test_signed_on_must_be_a_date(self):
        raw = copy.deepcopy(RAW)
        raw["authorisation"]["signed_on"] = "last week"
        self.assertInvalid(raw, "signed_on must be a date")

    def test_window_needs_time_zone_and_order(self):
        raw = copy.deepcopy(RAW)
        raw["window"]["start"] = "2026-12-15T09:00:00"
        self.assertInvalid(raw, "needs a time zone")
        raw["window"] = {"start": "2026-12-15T17:00:00Z", "end": "2026-12-15T09:00:00Z"}
        self.assertInvalid(raw, "start must be before")

    def test_assets_must_name_something(self):
        raw = copy.deepcopy(RAW)
        raw["assets"] = {"domains": []}
        self.assertInvalid(raw, "assets lists nothing")
        raw["assets"] = {"hosts": ["example.com"]}
        self.assertInvalid(raw, "unknown asset kinds")
        raw["assets"] = {"ips": ["not-an-ip"]}
        self.assertInvalid(raw, "not an IP address")

    def test_forbidden_tests_make_the_scope_invalid(self):
        for banned in ("denial-of-service", "brute-force", "credential-use", "exfiltration", "persistence",
                       "lateral-movement", "password-spray"):
            raw = copy.deepcopy(RAW)
            raw["allowed_tests"] = ["tls-check", banned]
            self.assertInvalid(raw, "never allowed")

    def test_unknown_or_empty_tests_are_invalid(self):
        raw = copy.deepcopy(RAW)
        raw["allowed_tests"] = ["port-knock"]
        self.assertInvalid(raw, "unknown test types")
        raw["allowed_tests"] = []
        self.assertInvalid(raw, "allowed_tests is empty")

    def test_active_tests_need_a_sane_rate_limit(self):
        for rate in (None, 0, -1, 11, True, "1"):
            raw = copy.deepcopy(RAW)
            raw["rate_limit_per_second"] = rate
            self.assertInvalid(raw, "rate_limit_per_second")
        self.assertIsNone(scope(allowed_tests=["tls-check"], rate_limit_per_second=None)["rate"])


class Classify(unittest.TestCase):
    def test_kinds(self):
        cases = {
            "https://API.Staging.Example.com:8443/login": ("domain", "api.staging.example.com"),
            "example.com.": ("domain", "example.com"),
            "203.0.113.4": ("ip", "203.0.113.4"),
            "http://[2001:db8::1]/": ("ip", "2001:db8::1"),
            "203.0.113.0/28": ("range", "203.0.113.0/28"),
            "https://github.com/Example-Org/Example-App.git": ("repo", "github.com/example-org/example-app"),
            "git@github.com:Example-Org/example-app.git": ("repo", "github.com/example-org/example-app"),
            "ssh://git@github.com/Example-Org/example-app.git": ("repo", "github.com/example-org/example-app"),
            "github.com": ("domain", "github.com"),
            "AWS:111122223333": ("cloud", "aws:111122223333"),
            "env:Staging": ("environment", "staging"),
        }
        for target, expected in cases.items():
            self.assertEqual(sc.classify(target), expected, target)


    def test_data_review_is_passive(self):
        self.assertIn("data-review", sc.PASSIVE)
        self.assertNotIn("data-review", sc.ACTIVE)
        loaded = scope(allowed_tests=["data-review"], rate_limit_per_second=None)
        allowed, message = sc.check(loaded, "env:staging", "data-review", INSIDE)
        self.assertTrue(allowed)
        self.assertIn("passive, read-only", message)


class Check(unittest.TestCase):
    def setUp(self):
        self.scope = scope()

    def allowed(self, target, test, now=INSIDE):
        return sc.check(self.scope, target, test, now)[0]

    def test_listed_assets_pass(self):
        for target, test in (("example.com", "header-check"), ("api.staging.example.com", "tls-check"),
                             ("a.b.staging.example.com", "dns-check"), ("203.0.113.14", "safe-validation"),
                             ("github.com/example-org/example-app", "secret-scan"),
                             ("aws:111122223333", "iam-review"), ("env:staging", "config-review")):
            self.assertTrue(self.allowed(target, test), (target, test))

    def test_wildcard_does_not_cover_apex_or_lookalikes(self):
        for target in ("staging.example.com", "evilstaging.example.com", "www.example.com", "example.com.evil.test"):
            self.assertFalse(self.allowed(target, "tls-check"), target)

    def test_exclusions_win(self):
        self.assertFalse(self.allowed("payments.staging.example.com", "tls-check"))
        self.assertFalse(self.allowed("203.0.113.5", "safe-validation"))

    def test_outside_range_or_unlisted_asset_is_refused(self):
        self.assertFalse(self.allowed("203.0.113.16", "tls-check"))
        self.assertFalse(self.allowed("github.com/example-org/other", "secret-scan"))
        self.assertFalse(self.allowed("aws:999999999999", "iam-review"))

    def test_range_targets_are_refused(self):
        allowed, message = sc.check(self.scope, "203.0.113.0/28", "tls-check", INSIDE)
        self.assertFalse(allowed)
        self.assertIn("one address at a time", message)

    def test_window_bounds(self):
        self.assertFalse(self.allowed("example.com", "tls-check", datetime(2026, 12, 15, 8, 59, tzinfo=timezone.utc)))
        self.assertTrue(self.allowed("example.com", "tls-check", datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)))
        self.assertFalse(self.allowed("example.com", "tls-check", datetime(2026, 12, 15, 17, 1, tzinfo=timezone.utc)))

    def test_test_type_must_be_allowed_and_never_forbidden(self):
        narrow = scope(allowed_tests=["tls-check"], rate_limit_per_second=None)
        self.assertFalse(sc.check(narrow, "example.com", "header-check", INSIDE)[0])
        allowed, message = sc.check(self.scope, "example.com", "Brute-Force", INSIDE)
        self.assertFalse(allowed)
        self.assertIn("never allowed", message)

    def test_messages_say_mode_and_rate(self):
        self.assertIn("passive, read-only", sc.check(self.scope, "example.com", "tls-check", INSIDE)[1])
        self.assertIn("at most 1 requests/second", sc.check(self.scope, "203.0.113.4", "retest", INSIDE)[1])


class Hardening(unittest.TestCase):
    def setUp(self):
        self.scope = scope()

    def test_targets_that_are_not_one_plain_host_are_refused(self):
        for target in ("http://evil.test\\@example.com", "https://user:pw@example.com/", "https://evil.test@example.com",
                       "example.com evil.test", "exa\tmple.com", "http://[::1", "http://example.com\uff0fevil"):
            kind, _ = sc.classify(target)
            self.assertEqual(kind, "invalid", target)
            allowed, message = sc.check(self.scope, target, "tls-check", INSIDE)
            self.assertFalse(allowed, target)
            self.assertIn("one plain host", message)

    def test_an_excluded_domain_excludes_its_subdomains(self):
        self.assertFalse(sc.check(self.scope, "api.payments.staging.example.com", "tls-check", INSIDE)[0])
        self.assertTrue(sc.check(self.scope, "notpayments.staging.example.com", "tls-check", INSIDE)[0])

    def test_payment_providers_are_never_targets(self):
        for target in ("api.stripe.com", "https://www.paypal.com/x", "checkout.com", "API.Adyen.com."):
            allowed, message = sc.check(self.scope, target, "tls-check", INSIDE)
            self.assertFalse(allowed, target)
            self.assertIn("third-party payment infrastructure", message)
        raw = copy.deepcopy(RAW)
        raw["assets"]["domains"] = ["example.com", "*.stripe.com"]
        with self.assertRaises(sc.ScopeError) as caught:
            sc.load_scope(raw)
        self.assertIn("third-party payment infrastructure", str(caught.exception))
        self.assertTrue(sc.check(self.scope, "mycheckout.example.com.", "tls-check", INSIDE)[0] is False)
        self.assertFalse(sc.is_payment_provider("notstripe.com"))

    def test_window_end_is_inclusive(self):
        self.assertTrue(sc.check(self.scope, "example.com", "tls-check", datetime(2026, 12, 15, 17, 0, tzinfo=timezone.utc))[0])


def write_scope(folder, raw, encoding="utf-8"):
    path = Path(folder) / "scope.json"
    path.write_text(json.dumps(raw), encoding=encoding)
    return path


def open_now():
    """The example scope with a window around the real current time, for CLI runs (the CLI always uses the clock)."""
    raw = copy.deepcopy(RAW)
    now = datetime.now(timezone.utc)
    raw["window"] = {"start": (now - timedelta(hours=1)).isoformat(), "end": (now + timedelta(hours=1)).isoformat()}
    return raw


class Cli(unittest.TestCase):
    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_scope(tmp, open_now())
            self.assertEqual(run(SCOPE_CHECK, path, "--validate")[0], 0)
            self.assertEqual(run(SCOPE_CHECK, path, "--target", "example.com", "--test", "tls-check")[0], 0)
            code, out, _ = run(SCOPE_CHECK, path, "--target", "other.test", "--test", "tls-check")
            self.assertEqual(code, 1)
            self.assertTrue(out.startswith("OUT OF SCOPE"))
            self.assertEqual(run(SCOPE_CHECK, path, "--target", "example.com")[0], 2)
            self.assertNotEqual(run(SCOPE_CHECK, path, "--target", "example.com", "--test", "tls-check", "--now", "x")[0], 0)

    def test_the_clock_decides_the_window(self):
        raw = copy.deepcopy(RAW)
        now = datetime.now(timezone.utc)
        raw["window"] = {"start": (now - timedelta(hours=3)).isoformat(), "end": (now - timedelta(hours=1)).isoformat()}
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCOPE_CHECK, write_scope(tmp, raw), "--target", "example.com", "--test", "tls-check")
        self.assertEqual(code, 1)
        self.assertIn("outside the window", out)

    def test_malformed_targets_exit_1_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_scope(tmp, open_now())
            for target in ("http://[::1", "http://example.com\uff0fevil"):
                code, out, err = run(SCOPE_CHECK, path, "--target", target, "--test", "tls-check")
                self.assertEqual(code, 1, target)
                self.assertIn("one plain host", out)
                self.assertNotIn("Traceback", err)

    def test_encodings(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run(SCOPE_CHECK, write_scope(tmp, open_now(), "utf-8-sig"), "--validate")[0], 0)
            code, out, _ = run(SCOPE_CHECK, write_scope(tmp, open_now(), "utf-16"), "--validate")
            self.assertEqual(code, 2)
            self.assertIn("save it as UTF-8", out)

    def test_bad_files_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            self.assertEqual(run(SCOPE_CHECK, broken, "--validate")[0], 2)
            code, out, _ = run(SCOPE_CHECK, write_scope(tmp, {**RAW, "allowed_tests": ["denial-of-service"]}), "--validate")
            self.assertEqual(code, 2)
            self.assertIn("never allowed", out)
            self.assertNotIn("cannot read", out, "a scope problem must report its own reason, not a read error")
            self.assertEqual(run(SCOPE_CHECK, Path(tmp) / "missing.json", "--validate")[0], 2)


if __name__ == "__main__":
    unittest.main()
