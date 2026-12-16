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
NAT64_ADDRESS = str(sc.NAT64_PREFIX.network_address + 0xCB007104)  # built here: the text holds no such address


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

    def test_exclusions_are_normalised_or_refused(self):
        for exclusion, target in (("https://payments.staging.example.com/", "payments.staging.example.com"),
                                  ("payments.staging.example.com:443", "payments.staging.example.com"),
                                  ("203.0.113.5:443", "203.0.113.5")):
            loaded = scope(exclusions=[exclusion])
            self.assertIs(sc.check(loaded, target, "safe-validation", INSIDE)[0], False, exclusion)
        for exclusion in ("\uff50\uff41\uff59\uff4d\uff45\uff4e\uff54\uff53.staging.example.com", "exa mple.com",
                          "203.0.113.5-9", "203.0.113.5-203.0.113.9", "111122223333", "example-org/old", "aws:",
                          "gcp:", "staging", "::ffff:cb00:7100/124", "::ffff:cb00:7104", "2002:cb00:7104::1",
                          NAT64_ADDRESS, "env:prod/eu", "https://github.com/example-org/old/tree/main",
                          "github.com/example-org//", "github.com/example-org?tab=repositories", "github.com:443/example-org"):
            raw = copy.deepcopy(RAW)
            raw["exclusions"] = [exclusion]
            self.assertInvalid(raw, "exclusion")

    def test_an_exclusion_with_a_path_on_a_host_that_holds_no_repos_is_refused(self):
        # www.github.com/<owner>/<name> would exclude only the host www.github.com, never the repo it names
        for exclusion in ("www.github.com/example-org/old", "https://www.gitlab.com/group/app",
                          "https://app.example.com/admin", "api.github.com/repos/example-org/old", "203.0.113.5/admin"):
            with self.subTest(exclusion=exclusion):
                raw = copy.deepcopy(RAW)
                raw["exclusions"] = [exclusion]
                self.assertInvalid(raw, "exclusion")

    def test_a_cloud_account_follows_its_provider_grammar(self):
        good = ("aws:111122223333", "AWS:111122223333", "gcp:proj-1", "gcp:my-project-2026",
                "azure:00000000-0000-4000-8000-00000000abcd")
        bad = ("aws:1111-2222-3333", "aws:111122223333/extra", "aws:11112222333", "aws:1111222233334", "aws:arn",
               "aws: 111122223333", "gcp:proj", "gcp:1proj-1", "gcp:proj-1-", "gcp:proj_1", "gcp:proj-1/x",
               "gcp:" + "p" * 31, "azure:not-a-guid", "azure:00000000-0000-4000-8000-00000000abcd/x", "azure:")
        for entry in good:
            with self.subTest(entry=entry):
                self.assertEqual(sc.classify(entry)[0], "cloud")
                scope(assets={"cloud_accounts": [entry]}, exclusions=[entry])
        for entry in bad:
            with self.subTest(entry=entry):
                self.assertEqual(sc.classify(entry)[0], "invalid")
                for raw in ({**RAW, "assets": {"cloud_accounts": [entry]}}, {**RAW, "exclusions": [entry]}):
                    with self.assertRaises(sc.ScopeError):
                        sc.load_scope(raw)

    def test_an_exclusion_with_no_path_or_an_owner_path_still_loads(self):
        for exclusion in ("https://payments.staging.example.com/", "github.com/example-org", "https://gitlab.com/group/"):
            with self.subTest(exclusion=exclusion):
                scope(exclusions=[exclusion])

    def test_exclusions_hold_in_every_written_form(self):
        for exclusion, target, test in (
                ("https://github.com/example-org/old", "github.com/example-org/old", "secret-scan"),
                ("github.com/example-org/old", "https://github.com/example-org/old.git", "secret-scan"),
                ("git@github.com:Example-Org/Old.git", "ssh://git@github.com/example-org/old", "secret-scan"),
                ("github.com/example-org", "github.com/example-org/example-app", "secret-scan"),
                ("*.staging.example.com", "staging.example.com", "tls-check")):
            allowed, message = sc.check(scope(exclusions=[exclusion]), target, test, INSIDE)
            self.assertIs(allowed, False, exclusion)
            self.assertIn("is excluded", message, exclusion)

    def test_ipv6_ranges_that_carry_ipv4_are_invalid(self):
        for entry in ("::ffff:0:0/96", str(sc.NAT64_PREFIX), "2002::/16", "::ffff:cb00:7100/124",
                      "2002:cb00:7100::/40", f"{sc.NAT64_PREFIX.network_address + 0xCB007100}/120"):
            raw = copy.deepcopy(RAW)
            raw["assets"]["ips"] = [entry]
            self.assertInvalid(raw, "carry IPv4")

    def test_ipv6_floor_is_20(self):
        sc.load_scope({**copy.deepcopy(RAW), "assets": {"ips": ["2001:db8::/20"]}})
        for entry in ("2001:db8::/19", "2001:db8::/16"):
            self.assertInvalid({**copy.deepcopy(RAW), "assets": {"ips": [entry]}}, "/20 (IPv6)")
        sc.load_scope({**copy.deepcopy(RAW), "assets": {"ips": ["10.0.0.0/8"]}})
        self.assertInvalid({**copy.deepcopy(RAW), "assets": {"ips": ["10.0.0.0/7"]}}, "/8 (IPv4)")

    def test_unknown_top_level_keys_are_invalid(self):
        raw = copy.deepcopy(RAW)
        raw["exclusion"] = raw.pop("exclusions")
        self.assertInvalid(raw, "unknown keys: exclusion")

    def test_implausible_assets_are_invalid(self):
        for kind, entries in (("domains", ["*.com"]), ("domains", ["*"]), ("ips", ["0.0.0.0/0"]), ("ips", ["::/0"]),
                              ("ips", ["10.0.0.0/7"]), ("ips", ["fc00::/15"])):
            raw = copy.deepcopy(RAW)
            raw["assets"][kind] = entries
            with self.assertRaises(sc.ScopeError, msg=entries):
                sc.load_scope(raw)
        raw = copy.deepcopy(RAW)
        raw["authorisation"]["signed_on"] = "2026-12-16"
        self.assertInvalid(raw, "signed_on is after the window starts")

    def test_example_and_common_entries_still_load(self):
        sc.load_scope(RAW)
        raw = copy.deepcopy(RAW)
        raw["assets"]["domains"] = ["_dmarc.example.com", "*.staging.example.com", "example.com."]
        raw["assets"]["ips"] = ["2001:db8::/48", "203.0.113.0/28", "10.0.0.0/8", "2001:db8::/20"]
        raw["exclusions"] = ["203.0.113.0/30", "env:staging", "github.com/example-org/old", "aws:111122223333"]
        raw["authorisation"]["signed_on"] = "2026-12-15"
        sc.load_scope(raw)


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
            "https://github.com/Example-Org/Old/tree/main": ("invalid", "https://github.com/Example-Org/Old/tree/main"),
            "github.com/example-org/old/pull/3": ("invalid", "github.com/example-org/old/pull/3"),
            "bitbucket.org/example-org/old/src/main/": ("invalid", "bitbucket.org/example-org/old/src/main/"),
            "https://gitlab.com/Group/Sub/App": ("invalid", "https://gitlab.com/Group/Sub/App"),
            "env:prod/eu": ("invalid", "env:prod/eu"),
            "github.com/example-org": ("domain", "github.com"),
            "https://github.com/example-org.git/": ("domain", "github.com"),
            "aws:": ("invalid", "aws:"),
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

    def test_repo_assets_match_by_host_owner_name(self):
        loaded = scope(assets={"repos": ["https://github.com/example-org/example-app", "git@" + "gitlab.com:group/app.git"]})
        self.assertTrue(sc.check(loaded, "github.com/example-org/example-app", "secret-scan", INSIDE)[0])
        self.assertTrue(sc.check(loaded, "https://gitlab.com/Group/App/", "secret-scan", INSIDE)[0])
        for other in ("github.com/example-org/other", "gitlab.com/group/other", "gitlab.com/group/app/sub"):
            self.assertFalse(sc.check(loaded, other, "secret-scan", INSIDE)[0], other)

    def test_ipv6_targets_that_carry_ipv4_are_refused_with_how_to_write_them(self):
        loaded = scope(assets={"ips": ["10.0.0.0/8", "203.0.113.0/28", "2001:db8::/32"]})
        for target, test in (("::ffff:cb00:7104", "tls-check"), ("https://[::ffff:cb00:7104]:8443/", "safe-validation"),
                             ("0:0:0:0:0:ffff:cb00:7104", "dns-check"), ("::FFFF:CB00:7104", "safe-validation"),
                             ("0:0:0:0:0:ffff:" + "10.0.0.1", "safe-validation"), ("::FFFF:" + "10.0.0.0", "tls-check"),
                             ("::ffff:cb00:7105", "safe-validation"), ("2002:cb00:7104::1", "tls-check"),
                             ("http://[2002:cb00:7104::1]/", "tls-check"), (NAT64_ADDRESS, "safe-validation")):
            allowed, message = sc.check(loaded, target, test, INSIDE)
            self.assertIs(allowed, False, target)
            self.assertIn("write the IPv4 address", message, target)
        self.assertTrue(sc.check(loaded, "2001:db8::1", "tls-check", INSIDE)[0])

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

    def test_non_ldh_hosts_are_refused(self):
        for target in ("\uff50\uff41\uff59\uff4d\uff45\uff4e\uff54\uff53.staging.example.com",
                       "payments\uff0estaging.example.com", "payments%2Estaging.example.com", "api%2estripe.com",
                       "$(id).staging.example.com", "a`id`.staging.example.com", "a;id.staging.example.com",
                       "a|b.staging.example.com", "a&&b.staging.example.com", "a>x.staging.example.com",
                       "*.staging.example.com", "b\u00fccher.example", "203.0.113.5-9", "203.0.113.5-203.0.113.9",
                       "3405803781", "example.123", "a.b.c.5-9"):
            self.assertEqual(sc.classify(target)[0], "invalid", target)
            allowed, message = sc.check(self.scope, target, "tls-check", INSIDE)
            self.assertIs(allowed, False, target)
            self.assertIn("one plain host", message)

    def test_underscore_labels_pass(self):
        loaded = scope(assets={"domains": ["example.com", "_dmarc.example.com"]})
        self.assertTrue(sc.check(loaded, "_dmarc.example.com", "dns-check", INSIDE)[0])

    def test_active_tests_need_a_host(self):
        for target, test in (("env:staging", "safe-validation"), ("aws:111122223333", "safe-validation"),
                             ("github.com/example-org/example-app", "safe-validation"), ("env:staging", "retest")):
            allowed, message = sc.check(self.scope, target, test, INSIDE)
            self.assertIs(allowed, False, target)
            self.assertIn("active tests need the exact host or IP", message)
        self.assertTrue(sc.check(self.scope, "env:staging", "config-review", INSIDE)[0])
        self.assertTrue(sc.check(self.scope, "203.0.113.14", "safe-validation", INSIDE)[0])

    def test_window_end_is_inclusive(self):
        self.assertTrue(sc.check(self.scope, "example.com", "tls-check", datetime(2026, 12, 15, 17, 0, tzinfo=timezone.utc))[0])


REPO_SCOPE = {"assets": {"repos": [f"{host}/example-org/new" for host in sc.REPO_HOSTS]},
              "exclusions": [f"{host}/example-org/old" for host in sc.REPO_HOSTS]}
# Path tails that could step out of the listed repo, hide a step in an escape or a query, or carry userinfo.
ESCAPING_TAILS = (
    "/../old", "/../../evil/x", "/%2e%2e/old", "/%2E%2E/old", "/%2fold", "%2f..%2fold", "/..%2fold", "/..%2f/old",
    "\\..\\old", "/..\\old", "//old", "/x//y", "/./old", "/.", "/..", "/tree/main/../../old", "/tree/../../old",
    "/pull/3/../../old", "/-/../../old", "/-/tree/../../../old", "?x=/../old", "#/../old", "?x=%2f..%2fold",
    "/@evil.test/x", "@evil.test",
)
# The written forms of host/owner/name itself.
ACCEPTED_TAILS = ("", "/", ".git", ".git/")
# Any other path part is refused, page paths included: the gate never reads a repo out of a longer path.
REFUSED_TAILS = ("//", "/tree/main", "/tree/main/src/app.py", "/blob/main/README.md", "/pull/3", "/issues/12",
                 "/src/main/", "/src/main/readme.md", "/-/tree/main", "/-/issues/12", "/sub", "?tab=readme", "#readme",
                 ".git//", "/pull/\u00b3", "/pull/\u0663", "/issues/\u0661\u0662")


def repo_forms(host, path):
    """One repo path in every written form a target may take."""
    return (f"https://{host}/{path}", f"http://{host}/{path}", f"{host}/{path}", f"HTTPS://{host.upper()}/{path}",
            f"git@{host}:{path}", f"ssh://git@{host}/{path}")


class RepoPaths(unittest.TestCase):
    def setUp(self):
        self.scope = scope(**REPO_SCOPE)

    def test_a_path_that_could_leave_the_listed_repo_is_refused(self):
        for host in sc.REPO_HOSTS:
            for tail in ESCAPING_TAILS:
                for target in repo_forms(host, "example-org/new" + tail):
                    with self.subTest(target=target):
                        self.assertEqual(sc.classify(target)[0], "invalid")
                        self.assertIs(sc.check(self.scope, target, "secret-scan", INSIDE)[0], False)

    def test_userinfo_in_a_repo_target_is_refused(self):
        for host in sc.REPO_HOSTS:
            for target in (f"ssh://git@evil@{host}/example-org/new", f"ssh://user@{host}/example-org/new",
                           f"git@{host}:user@example-org/new", f"https://user@{host}/example-org/new",
                           f"git@{host}:example-org/new@evil.test"):
                with self.subTest(target=target):
                    self.assertEqual(sc.classify(target)[0], "invalid")
                    self.assertIs(sc.check(self.scope, target, "secret-scan", INSIDE)[0], False)

    def test_the_accepted_forms_name_the_listed_repo(self):
        for host in sc.REPO_HOSTS:
            for tail in ACCEPTED_TAILS:
                for target in repo_forms(host, "example-org/new" + tail):
                    with self.subTest(target=target):
                        self.assertEqual(sc.classify(target), ("repo", f"{host}/example-org/new"))
                        self.assertTrue(sc.check(self.scope, target, "secret-scan", INSIDE)[0])

    def test_any_other_path_part_is_refused_as_target_asset_or_exclusion(self):
        for host in sc.REPO_HOSTS:
            for tail in REFUSED_TAILS:
                for written in repo_forms(host, "example-org/new" + tail):
                    with self.subTest(written=written):
                        self.assertEqual(sc.classify(written)[0], "invalid")
                        allowed, message = sc.check(self.scope, written, "secret-scan", INSIDE)
                        self.assertIs(allowed, False)
                        if written.isascii():
                            self.assertIn("host/owner/name", message)
                        for field in ("assets", "exclusions"):
                            raw = copy.deepcopy(RAW)
                            if field == "assets":
                                raw["assets"]["repos"] = [written]
                            else:
                                raw["exclusions"] = [written]
                            with self.assertRaises(sc.ScopeError) as caught:
                                sc.load_scope(raw)
                            self.assertIn("host/owner/name", str(caught.exception))

    def test_repo_assets_and_exclusions_that_could_leave_their_repo_are_invalid(self):
        for tail in ("/../old", "/%2e%2e/old", "//old", "/./old", "?x=/../old"):
            for field in ("assets", "exclusions"):
                raw = copy.deepcopy(RAW)
                if field == "assets":
                    raw["assets"]["repos"] = ["github.com/example-org/new" + tail]
                else:
                    raw["exclusions"] = ["github.com/example-org/old" + tail]
                with self.subTest(field=field, tail=tail), self.assertRaises(sc.ScopeError):
                    sc.load_scope(raw)


def passes(target, test, exclusions=(), **assets):
    """True when the gate lets the target through; a scope the gate refuses (exit 2) stops every target."""
    raw = copy.deepcopy(RAW)
    raw["assets"], raw["exclusions"] = assets, list(exclusions)
    try:
        loaded = sc.load_scope(raw)
    except sc.ScopeError:
        return False
    return sc.check(loaded, target, test, INSIDE)[0]


class ExclusionForms(unittest.TestCase):
    def test_a_repo_exclusion_holds_in_the_form_it_was_written(self):
        for written, target in (("https://github.com/example-org/app.git/tree/main",) * 2,
                                ("http://github.com/example-org/app.git/tree/main",) * 2,
                                ("github.com/example-org/app.git.git",) * 2,
                                ("github.com/example-org/app.git", "github.com/example-org/app.git/pull/1"),
                                ("github.com/example-org/app", "github.com/example-org/app.git/blob/main/x.py")):
            with self.subTest(written=written, target=target):
                self.assertIs(passes(target, "code-review", [written], repos=[written, target]), False)

    def test_a_self_hosted_repo_exclusion_written_as_a_url_holds(self):
        for exclusion, target in (("https://git.example.com/org/app", "git@git.example.com/org/app"),
                                  ("https://git.example.com/org/app", "ssh://git@git.example.com/org/app"),
                                  ("https://git.example.com/org/app/issues/12", "git@git.example.com/org/app/issues/12")):
            with self.subTest(exclusion=exclusion, target=target):
                self.assertIs(passes(target, "code-review", [exclusion], repos=["git.example.com/org/app"]), False)

    def test_an_env_exclusion_holds_for_a_target_of_another_kind(self):
        for exclusion, target, test, assets in (
                ("env:staging.example.com", "staging.example.com", "tls-check", {"domains": ["staging.example.com"]}),
                ("env:example.com", "api.example.com", "safe-validation", {"domains": ["*.example.com"]}),
                ("env:*.example.com", "api.example.com", "safe-validation", {"domains": ["*.example.com"]}),
                ("env:203.0.113.5", "203.0.113.5", "safe-validation", {"ips": ["203.0.113.0/24"]}),
                ("env:10.0.0.0/8", "10.1.2.3", "safe-validation", {"ips": ["10.0.0.0/8"]}),
                ("env:aws:111122223333", "aws:111122223333", "code-review", {"cloud_accounts": ["aws:111122223333"]}),
                ("env:github.com/example-org/app", "github.com/example-org/app", "code-review",
                 {"repos": ["github.com/example-org/app"]})):
            with self.subTest(exclusion=exclusion, target=target):
                self.assertIs(passes(target, test, [exclusion], **assets), False)

    def test_an_exclusion_of_another_kind_holds_for_an_env_target(self):
        for value in ("example.com", "203.0.113.5", "aws:111122223333", "github.com/example-org/app", "10.0.0.0/8"):
            with self.subTest(value=value):
                self.assertIs(passes("env:" + value, "code-review", [value], environments=[value]), False)

    def test_a_mapped_ip_exclusion_holds_for_an_env_target(self):
        ipv4 = "203.0.113.5"
        mapped = "::ffff:" + ipv4  # the dotted form, built here so the text holds no mapped address
        for exclusion in ("0:0:0:0:0:ffff:cb00:7105", f"[{mapped}]", "::ffff:cb00:7105", f"[{mapped.upper()}]",
                          mapped):
            with self.subTest(exclusion=exclusion):
                self.assertIs(passes("env:" + mapped, "tls-check", [exclusion], environments=[mapped]), False)

    def test_a_repo_exclusion_with_a_page_path_holds_for_an_env_target(self):
        for exclusion, value in (
                ("https://github.com/example-org/name/tree/main", "github.com/example-org/name/tree/main"),
                ("git@github.com:example-org/name/pull/3", "github.com/example-org/name/pull/3"),
                ("HTTPS://GITHUB.COM/example-org/name/tree/main", "github.com/example-org/name/tree/main"),
                ("github.com:443/example-org/name/tree/main", "github.com/example-org/name/tree/main"),
                ("github.com./example-org/name/tree/main", "github.com/example-org/name/tree/main"),
                ("github.com/example-org/name/tree/main/", "github.com/example-org/name/tree/main")):
            with self.subTest(exclusion=exclusion):
                self.assertIs(passes("env:" + value, "tls-check", [exclusion], environments=[value]), False)

    def test_an_env_exclusion_holds_for_a_doubled_env_prefix(self):
        for written in ("ENV:Prod", "env:staging"):
            with self.subTest(written=written):
                self.assertIs(passes("env:" + written, "code-review", [written], environments=[written]), False)

    def test_an_owner_path_exclusion_excludes_its_host(self):
        for domain, exclusion, target, test in (
                ("github.com", "github.com/example-org", "github.com", "tls-check"),
                ("*.github.com", "https://github.com/example-org/", "api.github.com", "tls-check"),
                ("bitbucket.org", "bitbucket.org/team", "bitbucket.org", "safe-validation"),
                ("gitlab.com", "gitlab.com/group", "gitlab.com", "tls-check")):
            with self.subTest(exclusion=exclusion, target=target):
                self.assertIs(passes(target, test, [exclusion], domains=[domain]), False)


class RepoNames(unittest.TestCase):
    def test_an_owner_without_a_repo_name_is_its_host(self):
        for asset, target in (("github.com/example-org", "https://github.com/example-org"),
                              ("github.com/example-org.git/", "github.com/example-org.git/")):
            with self.subTest(target=target):
                self.assertIs(passes(target, "code-review", repos=[asset]), False)
        self.assertIs(passes("github.com/example-org.git", "code-review", ["github.com"],
                             repos=["github.com/example-org"]), False)

    def test_a_src_page_path_is_refused_on_every_host(self):
        for asset, target in (("github.com/example-org/app", "github.com/example-org/app/src/main"),
                              ("github.com/example-org/app/src/anything", "github.com/example-org/app"),
                              ("git.example.com/org/app", "ssh://git@git.example.com/org/app/src/main.git..")):
            with self.subTest(target=target):
                self.assertIs(passes(target, "code-review", repos=[asset]), False)
        self.assertIs(passes("bitbucket.org/team/app/src/main/readme.md", "code-review", repos=["bitbucket.org/team/app"]),
                      False)


def refused_at_load(**changes):
    raw = copy.deepcopy(RAW)
    raw.update(changes)
    try:
        sc.load_scope(raw)
    except sc.ScopeError:
        return True
    return False


class OpenRegressions(unittest.TestCase):
    def test_an_env_exclusion_holding_a_repo_path_with_an_empty_segment_is_refused(self):
        for exclusion, repo in (("env:github.com/org/app//", "github.com/org/app"),
                                ("env:GitHub.com/Org/App.git//", "github.com/org/app"),
                                ("env:https://github.com/org/app///", "github.com/org/app"),
                                ("env:git@github.com:org/app//", "github.com/org/app"),
                                ("env:ssh://git@github.com/org/app//", "github.com/org/app"),
                                ("env:gitlab.com/org/app//", "gitlab.com/org/app"),
                                ("env:github.com/org/app/tree/main//", "github.com/org/app")):
            with self.subTest(exclusion=exclusion):
                self.assertIs(refused_at_load(assets={"repos": [repo]}, exclusions=[exclusion]), True)

    def test_a_repo_asset_whose_page_path_holds_non_ascii_digits_is_refused(self):
        for asset in ("github.com/org/app/pull/\u00b3", "github.com/org/app/pull/\u0663",
                      "github.com/org/app/issues/\u0661\u0662"):
            with self.subTest(asset=asset):
                self.assertIs(refused_at_load(assets={"repos": [asset]}), True)


class EnvironmentNames(unittest.TestCase):
    def test_names_of_letters_digits_dash_underscore_and_dot_pass(self):
        for name in ("staging", "Prod-1", "eu_west.2"):
            with self.subTest(name=name):
                self.assertEqual(sc.classify("env:" + name), ("environment", name.lower()))
                self.assertTrue(passes("env:" + name, "config-review", ["env:other"], environments=[name]))

    def test_any_other_name_is_refused_as_target_asset_or_exclusion(self):
        for name in ("prod/eu", "", "a:b", "*.example.com", "github.com/org/app//", "aws:111122223333", "a b"):
            with self.subTest(name=name):
                self.assertEqual(sc.classify("env:" + name)[0], "invalid")
                self.assertIs(refused_at_load(assets={"environments": [name]}), True)
                self.assertIs(refused_at_load(exclusions=["env:" + name]), True)


BASELINE = load(Path(__file__).resolve().parent / "scope_baseline.py")
BASELINE_FIELDS = {"domain": "domains", "ip": "ips", "range": "ips", "repo": "repos", "cloud": "cloud_accounts"}


def differential_entries():
    """Assets, exclusions and targets of every kind and written form, the round-3 regressions among them."""
    mapped = "::ffff:" + "203.0.113.5"  # built here so the text holds no mapped address
    paths = ("org/app", "Org/App.git", "org/app/", "org/app//", "org/app/tree/main", "org/app/pull/3",
             "org/app/pull/\u00b3", "org/app/issues/\u0661\u0662", "org/app/../other", "org/app?x=1", "group/sub/app",
             "org", "org//", "org?x=1")
    repos = [form for path in paths for form in repo_forms("github.com", path)]
    repos += [form for host in ("gitlab.com", "bitbucket.org") for path in paths[:6]
              for form in (f"{host}/{path}", f"git@{host}:{path}")]
    envs = ["env:staging", "env:Prod", "env:github.com/org/app//", "env:GitHub.com/Org/App.git//",
            "env:https://github.com/org/app///", "env:git@github.com:org/app//", "env:ssh://git@github.com/org/app//",
            "env:gitlab.com/org/app//", "env:github.com/org/app/tree/main//", "env:203.0.113.5", "env:prod/eu",
            "env:example.com", "env:"]
    hosts = ["example.com", "*.example.com", "api.example.com", "payments.example.com", "github.com",
             "https://api.example.com/x"]
    ips = ["203.0.113.5", "203.0.113.0/28", mapped, mapped.upper(), "2002:cb00:7105::1", str(sc.NAT64_PREFIX.network_address + 0xCB007105),
           "2001:db8::1", "2001:db8::/48", "::ffff:cb00:7100/124"]
    return repos + envs + hosts + ips + ["aws:111122223333", "gcp:proj-1", "azure:"]


def as_asset(entry):
    """The assets block that lists one entry where the earlier gate would look for it."""
    kind, value = BASELINE.classify(entry)
    if kind == "environment":
        return {"environments": [value or entry]}
    return {BASELINE_FIELDS.get(kind, "repos" if "/" in entry else "domains"): [entry]}


def stops(module, raw, target):
    """True when a gate refuses the scope at load or the target at check."""
    try:
        loaded = module.load_scope(copy.deepcopy(raw))
    except module.ScopeError:
        return True
    return not module.check(loaded, target, "tls-check", INSIDE)[0]


class Differential(unittest.TestCase):
    def test_nothing_the_earlier_gate_stopped_passes_now(self):
        entries = differential_entries()
        pairs = [({**RAW, "assets": as_asset(asset), "exclusions": []}, target)
                 for asset in entries for target in entries]
        pairs += [({**RAW, "assets": as_asset(target), "exclusions": [exclusion]}, target)
                  for exclusion in entries for target in entries]
        self.assertGreaterEqual(len(pairs), 2000)
        leaks = [(raw["assets"], raw["exclusions"], target) for raw, target in pairs
                 if stops(BASELINE, raw, target) and not stops(sc, raw, target)]
        self.assertEqual(leaks[:5], [], f"{len(leaks)} of {len(pairs)} pairs")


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
    def test_validate_names_an_owner_exclusion_as_a_repo_owner(self):
        raw = open_now()
        raw["exclusions"] = ["github.com/example-org"]
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCOPE_CHECK, write_scope(tmp, raw), "--validate")
        self.assertEqual(code, 0)
        self.assertIn("repo-owner github.com/example-org", out)
        self.assertNotIn("domain github.com", out)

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

    def test_duplicate_keys_exit_2(self):
        text = json.dumps(open_now())
        text = text[:text.rindex("}")] + ', "exclusions": []}'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.json"
            path.write_text(text, encoding="utf-8")
            code, out, err = run(SCOPE_CHECK, path, "--validate")
        self.assertEqual(code, 2)
        self.assertIn("duplicate key", out)
        self.assertNotIn("Traceback", err)

    def test_validate_lists_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCOPE_CHECK, write_scope(tmp, open_now()), "--validate")
        self.assertEqual(code, 0)
        self.assertIn("exclusions: domain payments.staging.example.com, ip 203.0.113.5", out)
        raw = {**open_now(), "exclusions": ["203.0.113.0/30", "*.old.example.com", "env:staging", "aws:111122223333",
                                            "https://github.com/example-org/old"]}
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = run(SCOPE_CHECK, write_scope(tmp, raw), "--validate")
        self.assertEqual(code, 0)
        self.assertIn("exclusions: range 203.0.113.0/30, domain *.old.example.com, environment staging, "
                      "cloud aws:111122223333, repo github.com/example-org/old", out)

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
