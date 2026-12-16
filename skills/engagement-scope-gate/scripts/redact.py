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
Email addresses keep their domain. Card numbers are redacted only when they pass the Luhn check, IBANs only when they
pass the mod-97 check. Text inside an existing [REDACTED:...] tag is never redacted again, and a run repeats its passes
until a pass masks nothing, at most 3 times; if the third still masks, all text left outside tags is masked
as `unsettled`. A second run masks nothing more. Standard library only; no network.
The patterns catch common formats only, so a clean result is not proof that a text holds no secret, personal data or
financial data.
"""
import argparse
import codecs
import functools
import hmac
import io
import itertools
import re
import secrets
import sys
from collections import Counter

TAG = re.compile(r"(\[REDACTED:[a-z0-9-]+:[0-9a-f]{8}\])")
# A key name such as DB_PASSWORD or aws_secret_access_key: one name token of at most 80 characters that holds a key
# word. It may start only where a token starts, and the lookahead is bounded, so the scan stays linear on long input.
KEY_NAME = (r"(?i)(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]{0,80}?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token"
            r"|auth[_-]?token|token(?![A-Za-z])|passphrase|account[_-]?key|shared[_-]?access[_-]?key))[A-Za-z0-9_-]{1,80}")
SEPARATOR = r"[\"']?\s*(?:[:=]|%3[dD])\s*"
KEY = KEY_NAME + SEPARATOR
# Every key name either key-name pattern finds holds one of these words: text with none of them skips those patterns.
KEY_HINT = re.compile(r"(?i)pass|pwd|secret|token|key")


def _patterns(patterns, text):
    """`patterns` without the ones built on a key name when `text` holds no key word: they cannot match it."""
    keyless = KEY_HINT.search(text) is None
    return [row for row in patterns if not (keyless and row[1].pattern.startswith((KEY_NAME, V020_KEY)))]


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
    # The value starts at a non-space, so the label before an existing tag is never tagged again. An x- header name is
    # read once as a whole and holds token, session or auth, so a long name is never retried at each of its key words.
    ("session-header", re.compile(r"(?im)^[ \t]*(?:(?:set-)?cookie|x-(?=[a-z0-9-]*?(?:token|session|auth))"
                                  r"(?=(?P<n>[a-z0-9-]*))(?P=n))[ \t]*:[ \t]*(?P<v>\S[^\n]*)"), None),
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
# A key whose value is on the next line can take the next line's key name as its value (token =, then
# password = <value>), and a header value can run on to a key label or a Bearer word left empty at the end of its
# line. The value that follows such a tag, in the forms assigned-secret masks, is masked too: after a tag that ends in
# a key name once a separator follows, after a tag that ends in a key label or a Bearer word at once. Only the last
# KEY_TAIL characters of a tagged text are read (a key name is at most 80), so the check stays linear.
ENDS_IN_NAME = re.compile(KEY_NAME + r"\Z")
ENDS_IN_LABEL = (re.compile(KEY_NAME + SEPARATOR + r"\Z"), re.compile(r"(?i)\bbearer\s*\Z"))
KEY_TAIL = 120
VALUE_FORMS = (r"\"(?P<v>[^\"\n]{6,})\"", r"'(?P<v>[^'\n]{6,})'", r"(?!bearer\s)(?P<v>[^\s\"',;]{6,})")
AFTER_NAME = tuple(re.compile(SEPARATOR + form) for form in VALUE_FORMS)
AFTER_LABEL = tuple(re.compile(r"\s*" + form) for form in VALUE_FORMS)
# (kind, pattern, needs a cookie pair): header and assigned values, masked after every pattern above on the whole
# text, so a tag inside a value never splits it: an existing tag inside the value is kept and the text around it is
# masked. The value of a quoted header name (JSON, a dict repr) that opens with the same quote, and the value of a HAR
# name/value pair, run to the closing quote, past escaped quotes; any other value runs to the end of the line. Away
# from the start of a line a cookie label masks only a value that holds a cookie pair (name=value), so report wording
# about cookies is kept. Bearer values after an Authorization label are left to the bearer-token patterns.
COOKIE = r"(?i)\b(?:set-)?cookie"
AUTH = r"(?i)\b(?:proxy-)?authorization"
UNQUOTED = r"(?:[\"'][ \t]*{0}[ \t]*(?![\"'])|[ \t]*{0}[ \t]*)"  # a plain name, or a quoted one with a plain value
HAR = r"(?i)\"name\"\s{{0,200}}:\s{{0,200}}\"{0}\"\s{{0,200}},\s{{0,200}}\"value\"\s{{0,200}}:\s{{0,200}}\""
SCHEME = r"(?!bearer\b)(?:[A-Za-z][A-Za-z0-9-]*[ \t]+)?"
DQ_VALUE = r"(?P<v>(?:[^\s\"\\]|\\.)(?:[^\n\"\\]|\\.)*)"  # after an opening " : up to the closing one
SQ_VALUE = r"(?P<v>(?:[^\s'\\]|\\.)(?:[^\n'\\]|\\.)*)"  # after an opening ' : up to the closing one
LINE_VALUE = r"(?P<v>\S[^\n]*)"
LINE_PATTERNS = (
    # URL signatures in any case after ?, &, &amp; or ;, and a Bearer value of any length after an Authorization label.
    ("url-secret", re.compile(r"(?i)(?<=[?&;])(?:sig|signature|x-amz-signature|x-goog-signature)"
                              r"=(?P<v>[^&\s\"']{6,})"), False),
    ("bearer-token", re.compile(r"(?i)\b(?:proxy-)?authorization[\"']?[ \t]*:[ \t]*[\"']?bearer[ \t]+"
                                r"(?P<v>[^\s\"']{6,})"), False),
    ("assigned-secret", re.compile(KEY + r"\"(?P<v>[^\"\n]{6,})\""), False),
    ("assigned-secret", re.compile(KEY + r"'(?P<v>[^'\n]{6,})'"), False),
    # An unquoted value cut short by a tag inside it. A value never starts inside a tag.
    ("assigned-secret", re.compile(KEY + r"(?!bearer\s|[0-9a-f]{8}\])(?P<v>[^\s\"',;]{6,})"), False),
    ("session-header", re.compile(HAR.format(r"(?:set-)?cookie") + DQ_VALUE), False),
    ("auth-header", re.compile(HAR.format(r"(?:proxy-)?authorization") + DQ_VALUE), False),
    ("session-header", re.compile(COOKIE + "\"[ \t]*:[ \t]*\"" + DQ_VALUE), False),
    ("session-header", re.compile(COOKIE + "'[ \t]*:[ \t]*'" + SQ_VALUE), False),
    ("session-header", re.compile(COOKIE + UNQUOTED.format("[:=]") + LINE_VALUE), True),
    ("auth-header", re.compile(AUTH + "\"[ \t]*:[ \t]*\"" + SCHEME + DQ_VALUE), False),
    ("auth-header", re.compile(AUTH + "'[ \t]*:[ \t]*'" + SCHEME + SQ_VALUE), False),
    ("auth-header", re.compile(AUTH + UNQUOTED.format(":") + SCHEME + LINE_VALUE), False),
    # A cookie or x- session header that starts a line or follows an existing tag, to the end of the line.
    ("session-header", re.compile(r"(?im)(?:^|(?<=\]))[ \t]*(?:(?:set-)?cookie|x-(?=[a-z0-9-]*?(?:token|session|auth))"
                                  r"(?=(?P<n>[a-z0-9-]*))(?P=n))[ \t]*:[ \t]*" + LINE_VALUE), False),
)
# The 0.2.0 rules, copied unchanged from that release. Both rule sets run on the original text and every span either
# one masks is masked, so this version never shows what 0.2.0 masked.
V020_KEY = (r"(?i)(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]{0,80}?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token"
            r"|auth[_-]?token))[A-Za-z0-9_-]{1,80}[\"']?\s*[:=]\s*")
V020_PATTERNS = (
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
                               r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S), None),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"), None),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), None),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), None),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}"), None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), None),
    ("url-credentials", re.compile(r"(?<=://)(?P<v>[^/\s:@]+:[^/\s@]+)(?=@)"), None),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/-]{16,}=*)"), None),
    ("card-number", re.compile(r"(?<!\d)\d(?:[ -]?\d){12,}(?!\d)"), luhn_ok),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,}\b"), iban_ok),
    ("assigned-secret", re.compile(V020_KEY + r"\"(?P<v>[^\"\n]{6,})\""), None),
    ("assigned-secret", re.compile(V020_KEY + r"'(?P<v>[^'\n]{6,})'"), None),
    ("assigned-secret", re.compile(V020_KEY + r"(?P<v>[^\s\"',;]{6,})"), None),
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])(?!git@[^\s:]+:)(?P<v>[A-Za-z0-9._%+-]+)@"
                         r"(?=[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b)"), None),
)
# Forms no earlier release masked, a third rule set run on the original text and joined with the other two: a quoted
# Authorization value, a Bearer value after a key name, a Bearer value that runs on past a token, a cookie given to curl,
# a cookie dictionary and a lower-case authorization pair.
EXTRA_PATTERNS = (
    ("auth-header", re.compile(r"(?i)\b(?:proxy-)?authorization[\"']?[ \t]*[:=][ \t]*[\"']?bearer[ \t]+"
                               r"(?P<q>[\"'])(?P<v>[^\"'\n]{6,})(?P=q)")),
    ("bearer-token", re.compile(KEY + r"[\"']?bearer[ \t]+(?P<v>[^\s\"',;]{6,})")),
    ("bearer-token", re.compile(r"(?i)\bbearer[ \t]+(?P<v>[\w.~+/-]{16,}=*)", re.A)),
    ("session-header", re.compile(r"(?<![\w-])(?:-b|--cookie)[ \t]+(?P<q>[\"'])(?P<v>[^\"'\n=]*=[^\"'\n]*)(?P=q)")),
    ("session-header", re.compile(r"(?<![\w-])(?:-b|--cookie)[ \t]+(?P<v>[^\s\"';=]+=[^\s\"']*)")),
    ("session-header", re.compile(r"(?i)\bcookies[ \t]*[:=][ \t]*\{(?P<v>[^{}\n:]*:[^{}\n]*)\}")),
    ("auth-header", re.compile(r"(?i)\b(?:proxy-)?authorization[ \t]*=[ \t]*(?:(?:bearer|basic|digest|token)[ \t]+)?"
                               r"(?P<v>[^\s&\"',;]{6,})")),
)
# The part of a value piece that gets tagged: from its first to its last character that is not a space, ; or ,.
CORE = re.compile(r"[^\s;,](?:[^\n]*[^\s;,])?")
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


def _swap_value(match, new):
    """The matched text with its "v" group replaced by `new`."""
    start, end = match.span("v")
    base = match.start()
    whole = match.group(0)
    return whole[:start - base] + new + whole[end - base:]


def _mask_outside_tags(kind, value, make):
    """Tag each piece of `value` between existing tags, keeping the spaces, ; and , at either end of the piece."""
    parts = TAG.split(value)  # odd indexes are tags
    out = []
    for i, part in enumerate(parts):
        core = None if i % 2 else CORE.search(part)
        if core:
            part = part[:core.start()] + make(kind, core.group()) + part[core.end():]
        out.append(part)
    return "".join(out)


def _mask_after_key_tags(text, follows, make):
    """Mask the value that follows each tag in `follows` in one of the forms given for it."""
    out, last = [], 0
    for found in TAG.finditer(text):
        if found.group() not in follows:
            continue
        match = next(filter(None, (form.match(text, found.end()) for form in follows[found.group()])), None)
        if match and match.start("v") >= last:  # a tag inside a value masked before still masks what follows it
            out += [text[last:match.start("v")], _mask_outside_tags("assigned-secret", match.group("v"), make)]
            last = match.end("v")
    return "".join(out) + text[last:]


def _replacer(kind, validator, tag, make):
    """A re.sub callback that tags the "v" group of a match, or the whole match, with tag(); with a validator, each
    run of groups in the match that passes it, with make()."""
    def replace(match):
        whole = match.group(0)
        if validator is not None:
            out, last = [], 0
            for start, end in _valid_spans(whole, validator, LENGTHS[kind]):
                out += [whole[last:start], make(kind, whole[start:end])]
                last = end
            return "".join(out) + whole[last:]
        if "v" not in match.re.groupindex:
            return tag(kind, whole)
        return _swap_value(match, tag(kind, match.group("v")))
    return replace


@functools.lru_cache(maxsize=2)
def _split_at_tags(text):
    """TAG.split(text), kept while the patterns leave the text unchanged. Callers never change the list."""
    return TAG.split(text)


def _sub_outside_tags(pattern, replace, text):
    """`text` with `pattern` replaced in each piece between existing tags; the tags stay as they are."""
    parts = _split_at_tags(text)  # odd indexes are tags
    pieces = set(parts[i] for i in range(0, len(parts), 2))
    hits = {part for part in pieces if pattern.search(part)}  # each distinct piece is searched once
    if not hits:  # a piece the pattern does not match is left as it is
        return text
    return "".join(pattern.sub(replace, part) if i % 2 == 0 and part in hits else part for i, part in enumerate(parts))


def _current_layer(text, make):
    """The rules of this version: `text` with each value they mask replaced by make(kind, value)."""
    follows = {}  # tag -> the value forms that may follow it, see AFTER_NAME

    def tag(kind, value):
        made = make(kind, value)
        tail = value[-KEY_TAIL:]
        if any(label.search(tail) for label in ENDS_IN_LABEL):
            follows[made] = AFTER_LABEL
        elif ENDS_IN_NAME.search(tail):
            follows[made] = AFTER_NAME
        return made

    def mask_value(kind, needs_pair):
        def replace(match):
            if needs_pair and "=" not in match.group("v"):
                return match.group(0)
            return _swap_value(match, _mask_outside_tags(kind, match.group("v"), make))
        return replace

    for kind, pattern, validator in _patterns(PATTERNS, text):
        text = _sub_outside_tags(pattern, _replacer(kind, validator, tag, make), text)
    text = _mask_after_key_tags(text, follows, make)
    for kind, pattern, needs_pair in _patterns(LINE_PATTERNS, text):
        text = pattern.sub(mask_value(kind, needs_pair), text)
    return text


def _v020_layer(text, make):
    """The 0.2.0 rules: `text` with each value they mask replaced by make(kind, value)."""
    for kind, pattern, validator in _patterns(V020_PATTERNS, text):
        text = _sub_outside_tags(pattern, _replacer(kind, validator, make, make), text)
    return text


def _extra_layer(text, make):
    """The rules for forms no earlier release masked: `text` with each value they mask replaced by make(kind, value)."""
    for kind, pattern in _patterns(EXTRA_PATTERNS, text):
        text = _sub_outside_tags(pattern, _replacer(kind, None, make, make), text)
    return text


def _spans(text, layer):
    """(start, end, kind) in `text` of each value `layer` masks.

    Each value is replaced by a placeholder tag of its own that is not already in `text`, so the placeholders in the
    result map back to the original text: the text between them is unchanged, and each stands for exactly its value."""
    taken = set(TAG.findall(text))
    numbers = itertools.count()
    made = {}

    def make(kind, value):
        placeholder = next(p for p in (f"[REDACTED:{kind}:{n:08x}]" for n in numbers) if p not in taken)
        made[placeholder] = (kind, value)
        return placeholder

    spans, at, last = [], 0, 0  # at: position in `text`; last: end of the previous placeholder in the result
    result = layer(text, make)
    for found in TAG.finditer(result):
        if found.group() in made:
            kind, value = made[found.group()]
            at += found.start() - last
            spans.append((at, at + len(value), kind))
            at, last = at + len(value), found.end()
    return spans


MAX_PASSES = 3  # a chain of glued values frees one more value per pass; past this, the rest is masked whole


def redact(text):
    """Return (redacted text, Counter of kinds redacted). Existing [REDACTED:...] tags are left alone.

    One pass can show a value that a pass over its own result masks (a token glued to a masked card number), so passes
    repeat until one masks nothing, at most MAX_PASSES times. If the last pass still masked something, values are glued
    in a chain, and every piece of text left outside tags is masked whole as `unsettled`: the safe failure, in one
    linear step, so a run stays linear and never shows what a later pass would mask."""
    counts = Counter()
    for _ in range(MAX_PASSES):
        text, found = _redact_once(text)
        if not found:
            return text, counts
        counts += found
    parts = TAG.split(text)  # odd indexes are tags
    for i in range(0, len(parts), 2):
        core = parts[i].strip()
        if core:
            start = parts[i].index(core)
            parts[i] = parts[i][:start] + _tag("unsettled", core) + parts[i][start + len(core):]
            counts["unsettled"] += 1
    return "".join(parts), counts


def _redact_once(text):
    """One pass: (redacted text, Counter of kinds redacted).

    The spans this version's rules mask, the spans the 0.2.0 rules mask and the spans the extra rules mask, each found
    on the original text, are merged where they overlap; each merged span becomes one tag, of the kind of its first
    span."""
    merged = []
    # sorted() is stable, so at the same start a span of this version's rules comes first and gives the kind
    for start, end, kind in sorted(_spans(text, _current_layer) + _spans(text, _v020_layer)
                                     + _spans(text, _extra_layer), key=lambda span: span[0]):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]), merged[-1][2])
        else:
            merged.append((start, end, kind))
    counts, out, last = Counter(), [], 0
    for start, end, kind in merged:
        counts[kind] += 1
        out += [text[last:start], _tag(kind, text[start:end])]
        last = end
    return "".join(out) + text[last:], counts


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
        ("a quoted Bearer value is masked", "horse" not in redact('Authorization: Bearer "correct horse"')[0]),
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
