#!/usr/bin/env python3
"""Redact secrets and personal data from audit evidence before it goes into a report, ticket or chat.

Usage:
  python redact.py [FILE]          print a redacted copy of FILE (or stdin) to stdout as UTF-8; counts go to stderr
  python redact.py --check [FILE]  print only the counts; exit 1 if anything would be redacted, else 0

Each match becomes [REDACTED:<kind>:<fp>], where <fp> is the first 8 hex digits of the value's SHA-256: two findings
can be tied to the same secret without showing it. Email addresses keep their domain. Text inside an existing
[REDACTED:...] tag is never redacted again, so a redacted report passes --check. Input with a UTF-8, UTF-16 or UTF-32
byte-order mark is decoded by it; anything else is read as UTF-8. Standard library only; no network.
The patterns catch common formats only, so a clean result is not proof that a text holds no secret or personal data.
"""
import argparse
import codecs
import hashlib
import re
import sys
from collections import Counter

TAG = re.compile(r"(\[REDACTED:[a-z0-9-]+:[0-9a-f]{8}\])")
# A key name such as DB_PASSWORD or aws_secret_access_key: one name token of at most 80 characters that holds a key
# word. It may start only where a token starts, and the lookahead is bounded, so the scan stays linear on long input.
KEY = (r"(?i)(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]{0,80}?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token"
       r"|auth[_-]?token))[A-Za-z0-9_-]{1,80}[\"']?\s*[:=]\s*")
PATTERNS = (
    # A block cut off before its END line is redacted to the end of the text: over-redacting is the safe failure.
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
                               r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S)),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("url-credentials", re.compile(r"(?<=://)(?P<v>[^/\s:@]+:[^/\s@]+)(?=@)")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/-]{16,}=*)")),
    ("assigned-secret", re.compile(KEY + r"\"(?P<v>[^\"\n]{6,512})\"")),
    ("assigned-secret", re.compile(KEY + r"'(?P<v>[^'\n]{6,512})'")),
    ("assigned-secret", re.compile(KEY + r"(?P<v>[^\s\"',;]{6,512})")),
    # The local part of an address is personal data; the domain stays for triage. A git@host: SSH remote is not an address.
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])(?!git@[^\s:]+:)(?P<v>[A-Za-z0-9._%+-]{1,64})@"
                         r"(?=[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b)")),
)
# UTF-32 marks first: the UTF-32 little-endian mark begins with the UTF-16 one.
BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode(data):
    for bom, encoding in BOMS:
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")
    return data.decode("utf-8", errors="replace")


def _tag(kind, value):
    return f"[REDACTED:{kind}:{hashlib.sha256(value.encode('utf-8')).hexdigest()[:8]}]"


def redact(text):
    """Return (redacted text, Counter of kinds redacted). Existing [REDACTED:...] tags are left alone."""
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
        parts = TAG.split(text)  # odd indexes are tags
        text = "".join(part if i % 2 else pattern.sub(replacer(kind), part) for i, part in enumerate(parts))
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
    text, counts = redact(decode(data))
    summary = ", ".join(f"{kind} {n}" for kind, n in sorted(counts.items())) or "nothing"
    print(f"redacted: {summary}", file=sys.stderr)
    if args.check:
        return 1 if counts else 0
    sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
