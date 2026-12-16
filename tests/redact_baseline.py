"""The earlier redactor, kept unchanged as a test oracle: the current one must mask everything this one masks."""
#!/usr/bin/env python3
"""Redact secrets, personal data and financial data from audit evidence before it goes into a report, ticket or chat.

Usage:
  python redact.py [FILE]          print a redacted copy of FILE (or stdin) to stdout as UTF-8; counts go to stderr
  python redact.py --check [FILE]  print only the counts; exit 1 if anything would be redacted, else 0
  python redact.py --self-test     run the built-in cases

Exit 2: the input is missing, empty, a folder, or not text (UTF-8, or UTF-16/UTF-32 with a byte-order mark; a NUL
byte without a byte-order mark is refused). The gate fails closed: it never certifies input it could not read.

Each match becomes [REDACTED:<kind>:<fp>], where <fp> is an 8-hex-digit HMAC under a key made fresh for each run:
findings can be tied together within one run, never across runs, and a short value cannot be recovered from its tag.
Email addresses keep their domain. Card numbers are redacted only when they pass the Luhn check, IBANs only when they pass the mod-97 check. Text inside an existing [REDACTED:...] tag is
never redacted again, so a redacted report passes --check. Standard library only; no network.
The patterns catch common formats only, so a clean result is not proof that a text holds no secret, personal data or
financial data.
"""
import argparse
import codecs
import hmac
import io
import re
import secrets
import sys
from collections import Counter

TAG = re.compile(r"(\[REDACTED:[a-z0-9-]+:[0-9a-f]{8}\])")
# A key name such as DB_PASSWORD or aws_secret_access_key: one name token of at most 80 characters that holds a key
# word. It may start only where a token starts, and the lookahead is bounded, so the scan stays linear on long input.
KEY = (r"(?i)(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]{0,80}?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token"
       r"|auth[_-]?token|token(?![A-Za-z])|passphrase|account[_-]?key|shared[_-]?access[_-]?key))[A-Za-z0-9_-]{1,80}"
       r"[\"']?\s*(?:[:=]|%3[dD])\s*")
_RUN_KEY = secrets.token_bytes(32)  # fresh for each run: a tag never matches across runs


def luhn_ok(text):
    digits = text.replace(" ", "").replace("-", "")
    if not digits.isdigit() or not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def iban_ok(text):
    compact = text.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(ch, 36)) for ch in rearranged)) % 97 == 1


# (kind, pattern, validator). A validator gets the matched text; when the whole match fails it, the match is cut back
# one group at a time (a group starts at a space or dash), so a valid number followed by other digits or words is
# still found. A match no prefix of which passes is left as it is.
PATTERNS = (
    # A block cut off before its END line is redacted to the end of the text: over-redacting is the safe failure.
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
                               r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)"
                               r"|PuTTY-User-Key-File-\d+:.*?(?:Private-MAC:[ \t]*\S+|\Z)", re.S), None),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"), None),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), None),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), None),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}"), None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), None),
    ("url-credentials", re.compile(r"(?<=://)(?P<v>[^/\s:@]+:[^/\s@]+)(?=@)"), None),
    ("api-token", re.compile(r"\b(?:sk-(?:ant|proj)-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}"
                             r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|whsec_[A-Za-z0-9+/=]{16,}"
                             r"|[rs]k_test_[0-9A-Za-z]{16,})"), None),
    ("webhook-url", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"), None),
    ("auth-header", re.compile(r"(?i)\b(?:proxy-)?authorization[ \t]*:[ \t]*(?:basic|token|digest|negotiate|ntlm)"
                               r"[ \t]+(?P<v>\S{6,})"), None),
    # The value starts at a non-space, so the label before an existing tag is never tagged again.
    ("session-header", re.compile(r"(?im)^[ \t]*(?:(?:set-)?cookie|x-[a-z0-9-]*(?:token|session|auth)[a-z0-9-]*)"
                                  r"[ \t]*:[ \t]*(?P<v>\S[^\n]*)"), None),
    ("url-secret", re.compile(r"(?<=[?&]sig=)(?P<v>[^&\s\"']{6,})"), None),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/-]{16,}=*)"), None),
    ("card-number", re.compile(r"(?<!\d)\d(?:[ -]?\d){12,}(?!\d)"), luhn_ok),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,}\b"), iban_ok),
    ("assigned-secret", re.compile(KEY + r"\"(?P<v>[^\"\n]{6,})\""), None),
    ("assigned-secret", re.compile(KEY + r"'(?P<v>[^'\n]{6,})'"), None),
    # "token: Bearer <value>": the bearer value is the secret and is already tagged; the word Bearer and its space are
    # not. A value that only starts with the word, such as Bearer-<value>, is still masked.
    ("assigned-secret", re.compile(KEY + r"(?!bearer\s)(?P<v>[^\s\"',;]{6,})"), None),
    # The local part of an address is personal data; the domain stays for triage. A git@host: SSH remote is not an address.
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])(?!git@[^\s:]+:)(?P<v>[A-Za-z0-9._%+-]+)@"
                         r"(?=[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b)"), None),
)
GROUP = re.compile(r"[ -]?[A-Za-z0-9]+")
# UTF-32 marks first: the UTF-32 little-endian mark begins with the UTF-16 one.
BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode(data):
    """Decode bytes strictly by byte-order mark, else as UTF-8. Raises UnicodeDecodeError on anything else."""
    for bom, encoding in BOMS:
        if data.startswith(bom):
            return data.decode(encoding)
    if b"\x00" in data:
        at = data.index(b"\x00")
        raise UnicodeDecodeError("utf-8", data, at, at + 1, "NUL byte: UTF-16 or UTF-32 without a byte-order mark")
    return data.decode("utf-8")


def _tag(kind, value):
    return f"[REDACTED:{kind}:{hmac.new(_RUN_KEY, value.encode('utf-8'), 'sha256').hexdigest()[:8]}]"


# Length in characters (separators left out) that a number of each kind can have.
LENGTHS = {"card-number": (13, 19), "iban": (15, 34)}


def _valid_spans(whole, validator, lengths):
    """Merged (start, end) spans of every run of whole groups in `whole` that passes the validator.

    A group starts at a space or a dash, so a quantity, a year or a long list of numbers before a card, or a CVV after
    it, never hides the card. Only runs whose length fits `lengths` are checked, so the work grows with the length of
    the text, not with its square. Overlapping hits are masked together, so no digit of a valid number stays visible."""
    low, high = lengths
    groups = [(m.start(), m.end(), m.group().lstrip(" -")) for m in GROUP.finditer(whole)]
    hits = []
    for first, (start, _, _) in enumerate(groups):
        while whole[start] in " -":
            start += 1
        compact = ""  # the run's characters without separators, built one group at a time
        for index in range(first, len(groups)):
            _, end, chars = groups[index]
            compact += chars
            if len(compact) > high:
                break
            if len(compact) >= low and validator(compact):
                hits.append((start, end))
    merged = []
    for start, end in sorted(hits):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def redact(text):
    """Return (redacted text, Counter of kinds redacted). Existing [REDACTED:...] tags are left alone."""
    counts = Counter()

    def replacer(kind, validator):
        def replace(match):
            whole = match.group(0)
            if validator is not None:
                out, last = [], 0
                for start, end in _valid_spans(whole, validator, LENGTHS[kind]):
                    counts[kind] += 1
                    out += [whole[last:start], _tag(kind, whole[start:end])]
                    last = end
                return "".join(out) + whole[last:]
            counts[kind] += 1
            if "v" not in match.re.groupindex:
                return _tag(kind, whole)
            start, end = match.span("v")
            base = match.start()
            return whole[:start - base] + _tag(kind, match.group("v")) + whole[end - base:]
        return replace

    for kind, pattern, validator in PATTERNS:
        parts = TAG.split(text)  # odd indexes are tags
        text = "".join(part if i % 2 else pattern.sub(replacer(kind, validator), part)
                       for i, part in enumerate(parts))
    return text, counts


def self_test():
    """Built-in passing and failing cases; prints one summary line. Returns 0 when every case passes."""
    # Token-shaped values are built at run time, so no literal secret pattern sits in this file.
    aws = "AK" + "IA" + "Q" * 16
    card = "4111 " + "1111 " * 2 + "1111"
    iban = "GB82 " + "WEST " + "1234 5698 7654 32"

    def kinds(text):
        return redact(text)[1]

    def refused(data):
        try:
            decode(data)
        except UnicodeDecodeError:
            return True
        return False

    once = redact(f"key {aws} card {card}")[0]
    cases = [
        ("an access key is masked", kinds(f"key {aws}")["aws-access-key-id"] == 1),
        ("a Luhn-valid card is masked", kinds(f"paid with {card}")["card-number"] == 1),
        ("a Luhn-invalid number is kept", kinds("order 4111 1111 1111 1112")["card-number"] == 0),
        ("a card followed by a CVV is still found", kinds(f"{card} 123")["card-number"] == 1),
        ("a card after a quantity or a dash is still found", kinds(f"qty 2 {card.replace(' ', '')}")["card-number"] == 1
         and kinds(f"ref-{card.replace(' ', '')}")["card-number"] == 1),
        ("a mod-97-valid IBAN is masked", kinds(f"IBAN {iban} BIC NWBKGB2L")["iban"] == 1),
        ("a mod-97-invalid IBAN is kept", kinds("GB00 WEST 1234 5698 7654 32")["iban"] == 0),
        ("an email keeps its domain", "@example.org" in redact("bob@example.org")[0]),
        ("a quoted password is masked whole", "horse" not in redact('password: "correct horse"')[0]),
        ("redaction is idempotent", redact(once) == (once, Counter())),
        ("plain text is left alone", redact("nothing secret here") == ("nothing secret here", Counter())),
        ("a BOM-less UTF-16 input is refused", refused("plain text".encode("utf-16-le"))),
    ]
    failed = [name for name, ok in cases if not ok]
    print(f"self-test: {len(cases) - len(failed)} of {len(cases)} cases passed"
          + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Redact secrets, personal data and financial data from audit evidence.")
    parser.add_argument("file", nargs="?", help="file to read (default: stdin)")
    parser.add_argument("--check", action="store_true", help="exit 1 if anything would be redacted; print no text")
    parser.add_argument("--self-test", action="store_true", help="run the built-in cases and exit")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        if args.file:
            with open(args.file, "rb") as handle:
                data = handle.read()
        else:
            data = sys.stdin.buffer.read()
    except OSError as err:
        print(f"cannot read {args.file}: {err}", file=sys.stderr)
        return 2
    if not data.strip():
        print("nothing to redact: the input is empty", file=sys.stderr)
        return 2
    try:
        text = decode(data)
    except UnicodeDecodeError:
        print("cannot read the input as text: use UTF-8, or UTF-16/UTF-32 with a byte-order mark", file=sys.stderr)
        return 2
    text, counts = redact(text)
    summary = ", ".join(f"{kind} {n}" for kind, n in sorted(counts.items())) or "nothing"
    print(f"redacted: {summary}", file=sys.stderr)
    if args.check:
        return 1 if counts else 0
    sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
