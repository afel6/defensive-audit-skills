#!/usr/bin/env python3
"""Check one target and one test type against a written engagement scope (scope.json).

Exit codes:
  0  in scope: the test may run, at no more than the scope's rate limit
  1  out of scope, outside the time window, or a test type the scope does not allow: stop
  2  the scope file or the arguments are invalid: stop and fix the scope with its owner

The scope file fails closed: unknown or repeated top-level keys, exclusions that are not one host, IP, range, repo,
cloud account or environment, a wildcard over a single label such as *.com, IP ranges wider than /8 (IPv4) or /20
(IPv6), IPv6 ranges that carry IPv4 addresses (IPv4-mapped, NAT64, 6to4), and a signature dated after the window
starts all make it invalid. A target is one host of letters, digits, hyphens and underscores whose last label has a
letter, one IP, one repo written as host/owner/name (bare, as a URL or as git@host:owner/name), one cloud account, or
env:<name> with letters, digits, '-', '_' and '.'. Any other repo path, environment name, and an IPv6 address that
carries an IPv4 address (IPv4-mapped, NAT64, 6to4) is refused, as a target, an asset or an exclusion.
Active tests need the exact host or IP.

Standard library only. It reads one local file and never touches the network.
"""
import argparse
import io
import ipaddress
import json
import re
import sys
from datetime import date, datetime, timezone
from urllib.parse import urlsplit

PASSIVE = frozenset({
    "config-review", "code-review", "dependency-review", "secret-scan", "iam-review",
    "header-check", "tls-check", "dns-check", "surface-inventory", "log-review", "data-review",
})
ACTIVE = frozenset({"safe-validation", "retest"})
# Never allowed, whatever a scope file says: a scope listing one of these is invalid.
FORBIDDEN = frozenset({
    "denial-of-service", "dos", "stress-test", "brute-force", "password-spray", "credential-stuffing",
    "credential-use", "exfiltration", "persistence", "lateral-movement", "malware", "destructive",
    "social-engineering",
})
KINDS = {"domain": "domains", "ip": "ips", "repo": "repos", "cloud": "cloud_accounts", "environment": "environments"}
REPO_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")
CLOUD_PREFIXES = ("aws:", "gcp:", "azure:")
# Each provider's account ID, exactly: an AWS account ID, a Google Cloud project ID, an Azure subscription ID.
CLOUD_IDS = {"aws": re.compile(r"[0-9]{12}"), "gcp": re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]"),
             "azure": re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")}
MAX_RATE = 10
KNOWN_KEYS = frozenset({"engagement_id", "authorisation", "window", "assets", "exclusions", "allowed_tests",
                        "rate_limit_per_second"})
# ponytail: a sanity floor against "the whole internet" ranges, not an ownership proof; the signer still confirms
# ownership of every listed range.
MIN_IPV4_PREFIX = 8
MIN_IPV6_PREFIX = 20
NAT64_PREFIX = ipaddress.IPv6Network((0x64_FF9B << 96, 96))  # the RFC 6052 well-known NAT64 prefix
# IPv6 blocks that carry IPv4 addresses (IPv4-mapped, NAT64, 6to4): a range there reaches IPv4 hosts.
IPV4_CARRYING_BLOCKS = (ipaddress.ip_network("::ffff:0:0/96"), NAT64_PREFIX, ipaddress.ip_network("2002::/16"))
MAX_HOST_LENGTH = 253
LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")  # the underscore is allowed for _dmarc and _domainkey names
# Payment providers' own domains. An audit never tests third-party payment infrastructure, live or sandbox, so these
# are refused as targets and as scope assets. The list is not complete; the rule holds for providers it does not name.
PAYMENT_PROVIDER_DOMAINS = frozenset({
    "stripe.com", "stripe.network", "paypal.com", "braintreegateway.com", "braintree-api.com", "adyen.com",
    "adyenpayments.com", "checkout.com", "squareup.com", "squareupsandbox.com", "klarna.com", "mollie.com",
    "razorpay.com", "paddle.com", "gocardless.com", "worldpay.com", "authorize.net", "2checkout.com", "payu.com",
    "mercadopago.com", "sumup.com",
})


def is_payment_provider(host):
    host = host.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    return any(host == domain or host.endswith("." + domain) for domain in PAYMENT_PROVIDER_DOMAINS)


class ScopeError(ValueError):
    """The scope file is unusable as written."""


def _text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ScopeError(f"{field} must be a non-empty string")
    return value.strip()


def _time(value, field):
    try:
        moment = datetime.fromisoformat(_text(value, field).replace("Z", "+00:00"))
    except ValueError as err:
        raise ScopeError(f"{field} is not an ISO 8601 time: {value!r}") from err
    if moment.tzinfo is None:
        raise ScopeError(f"{field} needs a time zone, for example 2026-12-15T09:00:00Z")
    return moment


def _strings(value, field):
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ScopeError(f"{field} must be a list of non-empty strings")
    return [item.strip() for item in value]


def _is_host(name):
    """True for an ASCII host name of dot-separated labels (letters, digits, hyphen, underscore) whose last label has
    a letter: no top-level domain is numeric, so 203.0.113.5-9, 3405803781 and 111122223333 are not host names."""
    return (name.isascii() and 0 < len(name) <= MAX_HOST_LENGTH
            and all(LABEL.fullmatch(label) for label in name.split("."))
            and any(ch.isalpha() for ch in name.rsplit(".", 1)[-1]))


def _domain_entry(text):
    """A domain asset or exclusion: lowercased, no trailing dot, an optional leading *. over at least two labels."""
    entry = text.lower().rstrip(".")
    rest = entry[2:] if entry.startswith("*.") else entry
    if not _is_host(rest) or (entry.startswith("*.") and rest.count(".") < 1):
        raise ScopeError(f"domain {text!r} is not one host name (give an IDN in its xn-- form; a wildcard needs "
                         f"at least two labels after *.)")
    return entry


def _exclusion(text):
    """Return an exclusion as (kind, the same normalised value a target gets, the text as written), or refuse it."""
    if text.startswith("*."):
        return "domain", _domain_entry(text), text
    kind, value = classify(text)
    if kind in ("ip", "range") and _carries_ipv4(value):
        raise ScopeError(f"exclusion {text!r} is an IPv6 address or range that carries IPv4 addresses (IPv4-mapped, "
                         f"NAT64 or 6to4): write the IPv4 address or range")
    if kind == "invalid" or not value:
        raise ScopeError(f"exclusion {text!r} is not one host, IP, range, repo, cloud account or environment "
                         f"({HOW_TO_WRITE_CLOUD}; {HOW_TO_WRITE})")
    if (kind in ("domain", "ip") and urlsplit(text.strip() if "://" in text else "//" + text.strip()).path not in ("", "/")
            and not (kind == "domain" and _repo_segments(text))):
        # www.github.com/<owner>/<name> would exclude only the host www.github.com, never the repo it names
        raise ScopeError(f"exclusion {text!r} has a path on a host that holds no repos: write the host or IP alone, or "
                         f"a repo as host/owner/name on {', '.join(REPO_HOSTS)}")
    if kind == "domain" and "." not in value:
        raise ScopeError(f"exclusion {text!r} is a single label: write the full host name, or env:<name> for an "
                         f"environment")
    return kind, value, text


def _shown(kind, value, written):
    """An exclusion as the VALID line names it: host/owner on a repo host is a repo owner, which also excludes its host."""
    segments = _repo_segments(written) if kind == "domain" else None
    return f"repo-owner {'/'.join(segments)} (and the host {value})" if segments else f"{kind} {value}"


def _unique_keys(pairs):
    """object_pairs_hook for json.load: a repeated key is an error, never last-one-wins."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScopeError(f"duplicate key {key!r}: a repeated key hides the first value")
        result[key] = value
    return result


def _too_wide(entry):
    network = ipaddress.ip_network(entry, strict=False)
    return network.prefixlen < (MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX)


def _carries_ipv4(entry):
    """True for an IPv6 range that overlaps an IPv4-carrying block: listing it would reach IPv4 hosts."""
    network = ipaddress.ip_network(entry, strict=False)
    return network.version == 6 and any(network.overlaps(block) for block in IPV4_CARRYING_BLOCKS)


def _is_ip(text):
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def _assets(raw):
    """The listed assets, normalised; refuses an unknown kind, an empty list, a domain that is not one host name,
    third-party payment infrastructure, and an IP range that is not one or is wider than the floors."""
    assets_raw = raw.get("assets")
    if not isinstance(assets_raw, dict):
        raise ScopeError("assets is missing")
    unknown_kinds = sorted(set(assets_raw) - set(KINDS.values()))
    if unknown_kinds:
        raise ScopeError(f"unknown asset kinds: {', '.join(unknown_kinds)} (known: {', '.join(KINDS.values())})")
    assets = {kind: _strings(assets_raw.get(kind), f"assets.{kind}") for kind in KINDS.values()}
    if not any(assets.values()):
        raise ScopeError("assets lists nothing: name every domain, IP range, repo, cloud account or environment in scope")
    assets["domains"] = [_domain_entry(entry) for entry in assets["domains"]]
    providers = [entry for entry in assets["domains"] if is_payment_provider(entry)]
    if providers:
        raise ScopeError(f"assets list third-party payment infrastructure ({', '.join(providers)}): never a target")
    bad_ips = [entry for entry in assets["ips"] if not _is_ip(entry)]
    if bad_ips:
        raise ScopeError(f"not an IP address or range: {', '.join(bad_ips)}")
    bad_repos = [entry for entry in assets["repos"] if normalise_repo(entry) is None]
    if bad_repos:
        raise ScopeError(f"not one repo: {', '.join(bad_repos)}; {HOW_TO_WRITE}")
    bad_clouds = [entry for entry in assets["cloud_accounts"] if classify(entry)[0] != "cloud"]
    if bad_clouds:
        raise ScopeError(f"not one cloud account: {', '.join(bad_clouds)}; {HOW_TO_WRITE_CLOUD}")
    bad_envs = [entry for entry in assets["environments"] if not ENV_NAME.fullmatch(entry.lower())]
    if bad_envs:
        raise ScopeError(f"not an environment name: {', '.join(bad_envs)}; use letters, digits, '-', '_' and '.'")
    carriers = [entry for entry in assets["ips"] if _carries_ipv4(entry)]
    if carriers:
        raise ScopeError(f"IPv6 ranges that carry IPv4 addresses (IPv4-mapped, NAT64 or 6to4); list the IPv4 range "
                         f"instead: {', '.join(carriers)}")
    wide = [entry for entry in assets["ips"] if _too_wide(entry)]
    if wide:
        raise ScopeError(f"IP ranges wider than /{MIN_IPV4_PREFIX} (IPv4) or /{MIN_IPV6_PREFIX} (IPv6): "
                         f"{', '.join(wide)}")
    return assets


def _tests_and_rate(raw):
    """The allowed test types and the rate limit; refuses forbidden or unknown types, and an active test with no
    usable rate limit."""
    tests = [t.lower() for t in _strings(raw.get("allowed_tests"), "allowed_tests")]
    if not tests:
        raise ScopeError("allowed_tests is empty: list each test type the owner agreed to")
    banned = sorted(set(tests) & FORBIDDEN)
    if banned:
        raise ScopeError(f"never allowed, whatever the scope says: {', '.join(banned)}")
    unknown = sorted(set(tests) - PASSIVE - ACTIVE)
    if unknown:
        raise ScopeError(f"unknown test types: {', '.join(unknown)}")
    rate = raw.get("rate_limit_per_second")
    if set(tests) & ACTIVE:
        if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate <= MAX_RATE:
            raise ScopeError(f"active tests need rate_limit_per_second above 0 and at most {MAX_RATE}")
    return tests, rate


def load_scope(raw):
    """Validate a parsed scope.json and return a normalised copy. Raises ScopeError."""
    if not isinstance(raw, dict):
        raise ScopeError("the scope must be a JSON object")
    unknown_keys = sorted(set(raw) - KNOWN_KEYS)
    if unknown_keys:
        raise ScopeError(f"unknown keys: {', '.join(unknown_keys)} (a misspelt key protects nothing)")
    engagement_id = _text(raw.get("engagement_id"), "engagement_id")
    auth = raw.get("authorisation")
    if not isinstance(auth, dict):
        raise ScopeError("authorisation is missing: written permission from the asset owner comes first")
    granted_by = _text(auth.get("granted_by"), "authorisation.granted_by")
    document = _text(auth.get("document"), "authorisation.document")
    try:
        signed_on = date.fromisoformat(_text(auth.get("signed_on"), "authorisation.signed_on"))
    except ValueError as err:
        raise ScopeError("authorisation.signed_on must be a date, for example 2026-12-14") from err
    if auth.get("asset_owner_confirmed") is not True:
        raise ScopeError("authorisation.asset_owner_confirmed must be true: the signer owns or controls every listed asset")
    window = raw.get("window")
    if not isinstance(window, dict):
        raise ScopeError("window is missing: the test period needs a start and an end")
    start, end = _time(window.get("start"), "window.start"), _time(window.get("end"), "window.end")
    if start >= end:
        raise ScopeError("window.start must be before window.end")
    if signed_on > start.date():
        raise ScopeError("authorisation.signed_on is after the window starts: the authorisation comes first")
    assets = _assets(raw)
    tests, rate = _tests_and_rate(raw)
    return {
        "engagement_id": engagement_id,
        "granted_by": granted_by,
        "document": document,
        "start": start,
        "end": end,
        "assets": assets,
        "exclusions": [_exclusion(entry) for entry in _strings(raw.get("exclusions"), "exclusions")],
        "tests": frozenset(tests),
        "rate": rate,
    }


# A repo is host/owner/name on a known host, written bare, as an http(s) or ssh:// URL, or as git@host:owner/name, with
# or without .git and one trailing slash. Any other path part (a page path, a subgroup, an empty or dot segment), an
# escape, a port, userinfo, a query or a fragment is refused rather than read as a repo.
REPO_PREFIXES = ("https://", "http://", "ssh://git@", "ssh://", "git@")
REPO_SEGMENT = re.compile(r"[a-z0-9_.-]*[a-z0-9_-][a-z0-9_.-]*")  # ASCII, and never only dots
GIT_SUFFIXES = re.compile(r"(\.git)+$")
HOW_TO_WRITE = "write a repo as host/owner/name, for example github.com/<owner>/<name>"
HOW_TO_WRITE_CLOUD = ("write a cloud account as aws:<12 digits>, gcp:<project ID> or azure:<subscription ID>, "
                      "with nothing after it")
ENV_NAME = re.compile(r"[a-z0-9._-]+")


def _repo_segments(text):
    """[host, owner] or [host, owner, name] for a repo or repo owner in an accepted written form, else None."""
    lowered = text.strip().lower()
    prefix = next((p for p in REPO_PREFIXES if lowered.startswith(p)), "")
    rest = lowered[len(prefix):]
    head, slash, tail = rest.partition("/")
    if prefix.endswith("git@") and ":" in head:  # git@github.com:owner/name
        rest = head.replace(":", "/", 1) + slash + tail
    segments = rest.split("/")
    if len(segments) > 2 and segments[-1] == "":
        segments.pop()
    if segments[0] not in REPO_HOSTS or not 2 <= len(segments) <= 3:
        return None
    return segments if all(REPO_SEGMENT.fullmatch(segment) for segment in segments[1:]) else None


def normalise_repo(text):
    """host/owner/name with one .git dropped, or None when the text is not one repo in an accepted form."""
    segments = _repo_segments(text)
    if segments is None or len(segments) != 3:
        return None
    name = segments[2][:-4] if segments[2].endswith(".git") else segments[2]
    return "/".join(segments[:2] + [name]) if REPO_SEGMENT.fullmatch(name) else None


def classify(target):
    """Return (kind, normalised target) for a target string.

    Kind 'range' means a whole IP range was given; kind 'invalid' means the target is not one plain host, for example
    a URL with credentials or a backslash in it, which browsers and URL parsers read as different hosts.
    """
    text = target.strip()
    lowered = text.lower()
    if not text.isascii():
        return "invalid", text
    if "\\" in text or any(ch.isspace() or ord(ch) < 32 for ch in text):
        return "invalid", text
    if lowered.startswith(CLOUD_PREFIXES):
        provider, _, account = lowered.partition(":")
        return ("cloud", lowered) if CLOUD_IDS[provider].fullmatch(account) else ("invalid", text)
    if lowered.startswith("env:"):
        return ("environment", lowered[4:]) if ENV_NAME.fullmatch(lowered[4:]) else ("invalid", text)
    if lowered.startswith(("git@", "ssh://git@")):
        repo = normalise_repo(lowered)
        return ("repo", repo) if repo else ("invalid", text)
    if _is_ip(text):
        return ("range", text) if "/" in text else ("ip", str(ipaddress.ip_address(text)))
    try:
        parts = urlsplit(text if "://" in text else "//" + text)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:  # for example "http://[::1" or characters that change under NFKC normalisation
        return "invalid", text
    if "@" in parts.netloc:
        return "invalid", text
    if host in REPO_HOSTS and parts.path not in ("", "/"):
        segments = _repo_segments(lowered)
        if segments is None:
            return "invalid", text
        if len(segments) == 3:
            repo = normalise_repo(lowered)
            return ("repo", repo) if repo else ("invalid", text)
        # host/owner alone is the host
    if host and _is_ip(host):
        return "ip", str(ipaddress.ip_address(host))
    if not _is_host(host):
        return "invalid", text
    return "domain", host


def _matches(kind, value, entry, exclusion=False):
    """An asset entry matches its exact name (or, with *., every name under it); an excluded domain also excludes
    every name under it, so excluding payments.example.com keeps api.payments.example.com out too, and excluding
    *.payments.example.com keeps payments.example.com out as well. An excluded repo owner (host/owner) also excludes
    every repo of that owner, and a trailing .git never tells an excluded repo apart."""
    if kind == "domain":
        entry = entry.lower().rstrip(".")
        if entry.startswith("*."):
            return value.endswith(entry[1:]) or (exclusion and value == entry[2:])
        return value == entry or (exclusion and value.endswith("." + entry))
    if kind == "ip":
        return _is_ip(entry) and ipaddress.ip_address(value) in ipaddress.ip_network(entry, strict=False)
    if kind == "repo":
        if not exclusion:
            return value == normalise_repo(entry)
        segments = _repo_segments(entry)
        if segments is None:
            return False
        value, entry = GIT_SUFFIXES.sub("", value), GIT_SUFFIXES.sub("", "/".join(segments))
        return value == entry or value.startswith(entry + "/")
    return value == entry.strip().lower()


def _excluded(kind, value, exclusions):
    """True when an exclusion, as written or as normalised, matches the target read as its own kind: env:203.0.113.5
    excludes the IP 203.0.113.5, and the other way round: an environment target is also checked as the IP or host its
    name reads as."""
    readings = [(kind, value)]
    if kind == "environment":
        readings.append(classify(value))
    return any(_matches(read_kind, candidate, entry, True)
               for read_kind, candidate in readings if read_kind not in ("invalid", "range")
               for _, normalised, written in exclusions for entry in (normalised, written))


def check(scope, target, test, now):
    """Return (allowed, message) for one target and one test type at time `now`."""
    test = test.strip().lower()
    if test in FORBIDDEN:
        return False, f"OUT OF SCOPE: {test} is never allowed. Stop."
    if test not in scope["tests"]:
        return False, f"OUT OF SCOPE: {test} is not in allowed_tests of {scope['engagement_id']}. Stop."
    if not scope["start"] <= now <= scope["end"]:
        return False, (f"OUT OF SCOPE: now ({now.isoformat()}) is outside the window "
                       f"{scope['start'].isoformat()} to {scope['end'].isoformat()}. Stop.")
    kind, value = classify(target)
    if kind == "range":
        return False, f"OUT OF SCOPE: {value} is a range; check one address at a time. Stop."
    if kind == "invalid" or not value:
        return False, (f"OUT OF SCOPE: cannot read one plain host from {target!r} (no credentials, backslashes, "
                       f"spaces, non-ASCII or characters outside host-name rules; give an IDN in its xn-- form, an "
                       f"environment as env:<letters, digits, '-', '_', '.'>, {HOW_TO_WRITE}). Stop.")
    if kind == "ip" and _carries_ipv4(value):
        return False, (f"OUT OF SCOPE: {value} is an IPv6 address that carries an IPv4 address (IPv4-mapped, NAT64 or "
                       f"6to4): write the IPv4 address. Stop.")
    if test in ACTIVE and kind not in ("domain", "ip"):
        return False, (f"OUT OF SCOPE: active tests need the exact host or IP; {kind} targets are for passive tests "
                       f"only. Stop.")
    if kind == "domain" and is_payment_provider(value):
        return False, f"OUT OF SCOPE: {value} is third-party payment infrastructure; an audit never tests it. Stop."
    if _excluded(kind, value, scope["exclusions"]):
        return False, f"OUT OF SCOPE: {value} is excluded in {scope['engagement_id']}. Stop."
    if not any(_matches(kind, value, entry) for entry in scope["assets"][KINDS[kind]]):
        return False, f"OUT OF SCOPE: {value} ({kind}) is not listed in assets.{KINDS[kind]}. Stop."
    mode = "active, non-destructive" if test in ACTIVE else "passive, read-only"
    rate = f", at most {scope['rate']} requests/second" if test in ACTIVE else ""
    return True, f"IN SCOPE: {value} ({kind}) for {test} ({mode}{rate}) in {scope['engagement_id']}."


def self_test():
    """Built-in passing and failing cases; prints one summary line. Returns 0 when every case passes."""
    raw = {
        "engagement_id": "SELF-TEST",
        "authorisation": {"granted_by": "Owner", "document": "AUTH-1", "signed_on": "2026-12-14",
                          "asset_owner_confirmed": True},
        "window": {"start": "2026-12-15T09:00:00Z", "end": "2026-12-15T17:00:00Z"},
        "assets": {"domains": ["example.com", "*.staging.example.com"], "ips": ["203.0.113.0/28"]},
        "exclusions": ["payments.staging.example.com", "*.old.staging.example.com", "203.0.113.5"],
        "allowed_tests": ["tls-check", "data-review", "safe-validation"],
        "rate_limit_per_second": 1,
    }
    inside = datetime(2026, 12, 15, 10, tzinfo=timezone.utc)
    scope = load_scope(raw)

    def invalid(changes):
        try:
            load_scope({**raw, **changes})
        except ScopeError:
            return True
        return False

    cases = [
        ("listed host passes", check(scope, "example.com", "tls-check", inside)[0]),
        ("wildcard subdomain passes", check(scope, "api.staging.example.com", "tls-check", inside)[0]),
        ("unlisted host stops", not check(scope, "other.test", "tls-check", inside)[0]),
        ("excluded subdomain stops", not check(scope, "x.payments.staging.example.com", "tls-check", inside)[0]),
        ("forbidden test stops", not check(scope, "example.com", "brute-force", inside)[0]),
        ("test outside allowed_tests stops", not check(scope, "example.com", "header-check", inside)[0]),
        ("outside the window stops", not check(scope, "example.com", "tls-check", inside.replace(hour=18))[0]),
        ("payment provider stops", not check(scope, "api.stripe.com", "tls-check", inside)[0]),
        ("credentials in a target stop", not check(scope, "https://u:p@example.com/", "tls-check", inside)[0]),
        ("an IP range stops", not check(scope, "203.0.113.0/28", "tls-check", inside)[0]),
        ("a repo path that steps out of its repo is refused",
         all(classify(target)[0] == "invalid" for target in ("github.com/example-org/new/../old",
                                                              "https://github.com/example-org/new/%2e%2e/old",
                                                              "git@github.com:example-org/new/tree/../../old"))),
        ("a wildcard exclusion also stops its own name", not check(scope, "old.staging.example.com", "tls-check",
                                                                   inside)[0]),
        ("an IPv6 address that carries IPv4 is refused",
         all(not check(scope, target, "tls-check", inside)[0] for target in ("::ffff:cb00:7104", "2002:cb00:7104::1"))),
        ("a repo page path and an environment name with '/' are refused",
         all(classify(target)[0] == "invalid" for target in ("github.com/example-org/app/pull/3", "env:prod/eu"))),
        ("a dotted name with a numeric last label stops", not check(scope, "203.0.113.4-9", "tls-check", inside)[0]),
        ("an exclusion that is an IP span, a bare account or one label is invalid",
         all(invalid({"exclusions": [entry]}) for entry in ("203.0.113.5-9", "111122223333", "staging", "aws:"))),
        ("an IPv6 range wider than /20 is invalid", invalid({"assets": {"ips": ["2001:db8::/19"]}})
         and not invalid({"assets": {"ips": ["2001:db8::/20"]}})),
        ("an IPv6 range that carries IPv4 is invalid",
         all(invalid({"assets": {"ips": [entry]}}) for entry in ("::ffff:0:0/96", str(NAT64_PREFIX), "2002::/16"))),
        ("a scope listing denial of service is invalid", invalid({"allowed_tests": ["denial-of-service"]})),
        ("a scope listing a payment provider is invalid", invalid({"assets": {"domains": ["paypal.com"]}})),
        ("a scope with no authorisation is invalid", invalid({"authorisation": None})),
    ]
    failed = [name for name, ok in cases if not ok]
    print(f"self-test: {len(cases) - len(failed)} of {len(cases)} cases passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


def main(argv=None):
    # Targets and host names can hold characters the console cannot encode (cp1252 on Windows); escape them, never crash.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Check a target and a test type against a written engagement scope.")
    parser.add_argument("scope", nargs="?", help="path to scope.json")
    parser.add_argument("--target", help="domain, URL, IP, repo (github.com/owner/name), aws:<12 digits>, "
                                         "gcp:<project ID>, azure:<subscription ID>, or env:<name>; "
                                         "a repo, cloud account or env:<name> is for passive tests only")
    parser.add_argument("--test", help="test type, for example tls-check or safe-validation")
    parser.add_argument("--validate", action="store_true", help="only check that the scope file is complete")
    parser.add_argument("--self-test", action="store_true", help="run the built-in cases and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.scope:
        print("INVALID ARGUMENTS: give the path to scope.json")
        return 2
    try:
        with open(args.scope, encoding="utf-8-sig") as handle:
            scope = load_scope(json.load(handle, object_pairs_hook=_unique_keys))
    except UnicodeDecodeError:
        print(f"INVALID SCOPE: {args.scope} is not UTF-8 text; save it as UTF-8")
        return 2
    except ScopeError as err:  # before ValueError, which it subclasses: the scope's own reason is the message
        print(f"INVALID SCOPE: {err}")
        return 2
    except (OSError, ValueError, RecursionError) as err:  # bad JSON, a number too long to read, or deep nesting
        reason = ("nested too deeply" if isinstance(err, RecursionError)
                  else "a number in it is too long to read" if "integer string conversion" in str(err)
                  else str(err).splitlines()[0][:200])
        print(f"INVALID SCOPE: cannot read {args.scope}: {reason}")
        return 2
    if args.validate:
        print(f"VALID SCOPE: {scope['engagement_id']}, authorised by {scope['granted_by']} ({scope['document']}), "
              f"{scope['start'].isoformat()} to {scope['end'].isoformat()}, tests: {', '.join(sorted(scope['tests']))}, "
              f"exclusions: {', '.join(_shown(*exclusion) for exclusion in scope['exclusions']) or 'none'}")
        return 0
    if not args.target or not args.test:
        print("INVALID ARGUMENTS: give --target and --test, or --validate")
        return 2
    allowed, message = check(scope, args.target, args.test, datetime.now(timezone.utc))
    print(message)
    return 0 if allowed else 1


if __name__ == "__main__":
    sys.exit(main())
