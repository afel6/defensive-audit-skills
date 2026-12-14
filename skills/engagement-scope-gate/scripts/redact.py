#!/usr/bin/env python3
"""Redact secrets and personal data from audit evidence before it goes into a report, ticket or chat.

Usage:
  python redact.py [FILE]          print a redacted copy of FILE (or stdin) to stdout; counts go to stderr
  python redact.py --check [FILE]  print only the counts; exit 1 if anything would be redacted, else 0

Each match becomes [REDACTED:<kind>:<fp>], where <fp> is the first 8 hex digits of the value's SHA-256: two findings
can be tied to the same secret without showing it. Email addresses keep their domain. Standard library only; no network.
The patterns catch common formats only, so a clean result is not proof that a text holds no secret or personal data.
"""
import argparse
import hashlib
import re
import sys
from collections import Counter

FRESH = r"(?!\[REDACTED:)"
PATTERNS = (
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("url-credentials", re.compile(r"(?<=://)(?P<v>" + FRESH + r"[^/\s:@\[]+:[^/\s@]+)(?=@)")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+(?P<v>" + FRESH + r"[A-Za-z0-9._~+/-]{16,}=*)")),
    ("assigned-secret", re.compile(
        # The key name may carry a prefix or suffix: DB_PASSWORD, aws_secret_access_key, apiKeyProd.
        r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9_-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
        r"[A-Za-z0-9_-]*[\"']?\s*[:=]\s*[\"']?(?P<v>" + FRESH + r"[^\s\"',;]{6,})")),
    # The local part of an address is personal data; the domain stays for triage. A git@host: SSH remote is not an address.
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])(?!git@[^\s:]+:)(?P<v>[A-Za-z0-9._%+-]+)@(?=[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b)")),
)


def _tag(kind, value):
    return f"[REDACTED:{kind}:{hashlib.sha256(value.encode('utf-8')).hexdigest()[:8]}]"


def redact(text):
    """Return (redacted text, Counter of kinds redacted)."""
    counts = Counter()

    def replacer(kind):
        def replace(match):
            counts[kind] += 1
            if "v" not in match.re.groupindex:
                return _tag(kind, match.group(0))
            start, end = match.span("v")
            whole, base = match.group(0), match.start()
            return whole[:start - base] + _tag(kind, match.group("v")) + whole[end - base:]
        return replace

    for kind, pattern in PATTERNS:
        text = pattern.sub(replacer(kind), text)
    return text, counts


def main(argv=None):
    parser = argparse.ArgumentParser(description="Redact secrets and personal data from audit evidence.")
    parser.add_argument("file", nargs="?", help="file to read (default: stdin)")
    parser.add_argument("--check", action="store_true", help="exit 1 if anything would be redacted; print no text")
    args = parser.parse_args(argv)
    try:
        if args.file:
            with open(args.file, "rb") as handle:
                data = handle.read()
        else:
            data = sys.stdin.buffer.read()
    except OSError as err:
        print(f"cannot read {args.file}: {err}", file=sys.stderr)
        return 2
    text, counts = redact(data.decode("utf-8", errors="replace"))
    summary = ", ".join(f"{kind} {n}" for kind, n in sorted(counts.items())) or "nothing"
    print(f"redacted: {summary}", file=sys.stderr)
    if args.check:
        return 1 if counts else 0
    sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
