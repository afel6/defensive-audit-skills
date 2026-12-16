import functools
import hashlib
import itertools
import random
import tempfile
import time
import unittest
from collections import Counter
from pathlib import Path

from helpers import REDACT, load, run

rd = load(REDACT)
BASELINE = load(Path(__file__).resolve().parent / "redact_baseline.py")
BASELINE_V020 = load(Path(__file__).resolve().parent / "redact_baseline_v020.py")
BASELINE_V021 = load(Path(__file__).resolve().parent / "redact_baseline_v021.py")
ORACLES = {"73d4d18": BASELINE, "v0.2.0": BASELINE_V020, "v0.2.1": BASELINE_V021}

# Token-shaped values are built here at run time, so no literal secret pattern is committed to the repo.
FAKE = {
    "aws-access-key-id": "AK" + "IA" + "Q" * 16,
    "github-token": "gh" + "p_" + "a1B2" * 9,
    "slack-token": "xo" + "xb-" + "1234567890-abcdefghij",
    "google-api-key": "AI" + "za" + "x" * 35,
    "stripe-live-key": "sk" + "_live_" + "Z" * 24,
    "jwt": "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0In0." + "c2lnbmF0dXJlX3ZhbHVl",
}
SECRET = "Zq9" + "xW4" * 6  # a made-up value, built at run time
HEX = hashlib.sha256(SECRET.encode()).hexdigest()  # a signature-shaped value, built at run time
PUTTY = ["PuTTY-User-Key-File-3: ssh-ed25519", "Encryption: none", "Private-Lines: 1", SECRET, "Private-MAC: " + "ab12" * 8]
PUTTY_HEAD = PUTTY[0]
PUBLIC_LINE = "AAAAC3Nz" + "aC1lZDI1NTE5" * 4  # a public-key-shaped line, built at run time
PEM_SECRET = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + SECRET + "\n-----END " + "OPENSSH PRIVATE KEY-----"


def putty_lines(gap=": ", case=str):
    """The lines of a PuTTY key after its header: each label written with case() and followed by gap."""
    return [case("Encryption") + gap + "none", case("Comment") + gap + "demo", case("Public-Lines") + gap + "1",
            PUBLIC_LINE, case("Private-Lines") + gap + "1", SECRET, case("Private-MAC") + gap + HEX]


PUTTY_PAIRS = [("header", PUTTY_HEAD), ("Encryption", "none"), ("Comment", "demo"), ("Public-Lines", "1"),
               ("public", PUBLIC_LINE), ("Private-Lines", "1"), ("private", SECRET), ("Private-MAC", HEX)]
# Whole PuTTY keys and keys cut off before their MAC, in the shapes a report or a log can hold them.
PUTTY_SHAPES = [PUTTY_HEAD + "\n" + "\n".join(lines) for gap, case in itertools.product(
    (" : ", "\t: ", " : ", ": "), (str, str.lower, str.upper, str.swapcase))
    for full in (putty_lines(gap, case),) for lines in (full, full[:-1])] + [
    "{\n" + ",\n".join(f'  "{k}": "{v}"' for k, v in PUTTY_PAIRS) + "\n}",
    "{" + ", ".join(f"'{k}': '{v}'" for k, v in PUTTY_PAIRS) + "}",
    PUTTY_HEAD + " (converted from PuTTY-User-Key-File-2: format)\n" + "\n".join(putty_lines()),
    "See " + PUTTY_HEAD + " for the format. " + PUTTY_HEAD + "\n" + "\n".join(putty_lines()),
    PUTTY_HEAD + "\n" + "#" * 20001 + "\n" + "\n".join(putty_lines()),
    PUTTY_HEAD + "\n" + PUBLIC_LINE + "\n" + HEX]
# A value on the line after its label, where the label line is also masked as a whole.
NEXT_LINE_VALUES = [head + label + sep + newline + "  " + SECRET for head, label, sep, newline in itertools.product(
    ("Header is PuTTY-User-Key-File-2: ssh-rsa, ", "X-Session-Id: abc123 ", "[REDACTED:email:0123abcd] Cookie: sid=1 ",
     "Set-Cookie: sid=1; ", "x-auth-token: abc "),
    ("password", "API_KEY", "secret", "access_token", "token", "passphrase", "client_secret"), (":", "="),
    ("\n", "\r\n"))] + ["X-Session-Id: abc Bearer\n" + SECRET, "Formats: " + PUTTY_HEAD + " and " + PEM_SECRET]
# A label left empty at the end of its line (a key, a Bearer word) never takes the next line's own label as its value.
LABEL_ON_NEXT_LINE = [head + newline + line.format(SECRET) for head, newline, line in itertools.product(
    ("auth:\n  password:", "DB_PASSWORD=", "secret:", "password%3D", "token:", "passphrase:", "github_token:",
     "account_key:", "pwd =", "Authorization: Bearer", "the token type is bearer"),
    ("\n", "\r\n", "\n\n"),
    ("  cookie: sessionid={}", "Set-Cookie: sid={}; Path=/", "X-Auth-Token: {}", "x-api-token: {}",
     "X-Amz-Security-Token: {}", "db_password: {}", "  client_secret: {}", "'X-Amz-Security-Token': '{}'",
     '"X-Auth-Token": "{}"'))]
# A quoted value that holds a token of a known format is masked whole, the token and the text around it.
SPLIT_QUOTED_VALUES = [
    "'X-Auth-Token': '" + "gl" + "pat-AbCdEfGhIjKlMnOpQrSt, " + SECRET + "'",
    'password: "' + SECRET + " " + "sk-" + "ant-AbCdEfGhIjKlMnOpQrStUv " + SECRET + '"',
    'secret = "https://hooks.' + "slack.com/services/T0/B0/AbCdEfGh " + SECRET + '"']
# PuTTY key bodies: a Comment field that names Private-MAC, and body lines with no field labels after a line prefix
# that holds base64 characters (a timestamp, a grep file name) or a short first line.
PUTTY_BODIES = [head + "\nEncryption: none\nComment: " + comment + "\nPublic-Lines: 1\n" + PUBLIC_LINE
                + "\nPrivate-Lines: 1\n" + SECRET + mac for head, comment, mac in itertools.product(
                    (PUTTY_HEAD, "PuTTY-User-Key-File-2: ssh-rsa"), ("private-mac: none", "Private-MAC : n/a"),
                    ("\nPrivate-MAC: " + HEX, ""))] + [
    "\n".join(prefix + line for line in (PUTTY_HEAD, PUBLIC_LINE, SECRET))
    for prefix in ("2026-12-01 10:00:00 ", "key.ppk:")] + [PUTTY_HEAD + "\nAAAAC3NzaC1lZDI1\n" + SECRET]
# (line, the part that must not survive); header, query-string, assigned and prefixed token formats.
FORMATS = [
    ("Cookie: sessionid=" + SECRET, SECRET),
    ("set-cookie: __Host-session=" + SECRET + "; Path=/; Secure", SECRET),
    ("Authorization: Basic " + SECRET + "==", SECRET),
    ("Authorization: Token " + SECRET, SECRET),
    ("X-Session-Token: " + SECRET, SECRET),
    ("DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=" + SECRET + "==;", SECRET),
    ("https://store.example.com/c?sv=2022&sig=" + SECRET + "%3D", SECRET),
    ('{"SessionToken": "' + SECRET + '"}', SECRET),
    ('{"refresh_token": "' + SECRET + '"}', SECRET),
    ('token = "' + SECRET + '"', SECRET),
    ("https://api.example.com/v1?token=" + SECRET, SECRET),
    ('passphrase: "' + SECRET + '"', SECRET),
    ("login?user=demo&password%3D" + SECRET, SECRET),
    ("password=Bearer-" + SECRET, SECRET),
    ("password=bearer." + SECRET, SECRET),
    ("key " + "sk-" + "ant-api03-" + SECRET + "AbC", SECRET),
    ("key " + "sk-" + "proj-" + SECRET + "AbC", SECRET),
    ("key " + "gl" + "pat-" + SECRET, SECRET),
    ("key " + "np" + "m_" + "a1B2c3D4" * 4 + "e5F6", "a1B2c3D4" * 4),
    ("key " + "S" + "G." + SECRET + "." + SECRET, SECRET),
    ("key " + "wh" + "sec_" + SECRET, SECRET),
    ("key " + "sk" + "_test_" + SECRET, SECRET),
    ("hook " + "https://hooks." + "slack.com/services/T0000/B0000/" + SECRET, SECRET),
    ("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n" + SECRET
     + "\nPrivate-MAC: " + "ab12" * 8, SECRET),
    # Cookie headers anywhere on a line, in JSON or HAR pairs and in a dict repr.
    ("> Cookie: sessionid=" + SECRET, SECRET),
    ("< Set-Cookie: sid=" + SECRET + "; Path=/; HttpOnly", SECRET),
    ('{"name": "Cookie", "value": "sessionid=' + SECRET + '"}', SECRET),
    ('{"Cookie": "sessionid=' + SECRET + '"}', SECRET),
    ("{'Set-Cookie': 'sid=" + SECRET + "; Path=/'}", SECRET),
    ("2026-01-01T00:00:00Z INFO request headers: Cookie: sessionid=" + SECRET, SECRET),
    ("Cookie: jwt=" + FAKE["jwt"] + "; sessionid=" + SECRET, SECRET),
    ("Cookie: [REDACTED:jwt:0123abcd]; sessionid=" + SECRET, SECRET),
    # Authorization values of any scheme, short Bearer values and signed request headers.
    ("Authorization: SharedKey acct:" + SECRET + "=", SECRET),
    ("Authorization: ApiKey " + SECRET, SECRET),
    ("Authorization: Bearer " + SECRET[:12], SECRET[:12]),
    ("Authorization: AWS4-HMAC-SHA256 Credential=EXAMPLE/20260101/us-east-1/s3/aws4_request, "
     "SignedHeaders=host;x-amz-date, Signature=" + HEX, HEX),
    # URL signatures in any case after ?, &, &amp; or ;.
    ("https://bucket.example.com/k?X-Amz-Expires=3600&X-Amz-Signature=" + HEX, HEX),
    ("https://store.example.com/c?sv=2022&amp;sig=" + SECRET, SECRET),
    ("https://store.example.com/c?Sig=" + SECRET, SECRET),
    ("https://storage.example.com/b/o?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=" + HEX, HEX),
    ("https://store.example.com/c;signature=" + SECRET, SECRET),
    # Quoted values and apostrophes in a plain header run on to the end of the line.
    ('Cookie: sid="' + SECRET + '"', SECRET),
    ('Set-Cookie: sid="' + SECRET + '"; Path=/', SECRET),
    ("Cookie: pref=it's; sid=" + SECRET, SECRET),
    ('Cookie: a="x"; sid=' + SECRET, SECRET),
    ('{"Cookie": "a=\\"x\\"; sid=' + SECRET + '"}', SECRET),
    ('Authorization: Digest username="' + SECRET + '", realm="r", response="' + HEX + '"', SECRET),
    ('Authorization: Digest username="u", realm="r", response="' + HEX + '"', HEX),
    ('Authorization: Basic "' + SECRET + '"', SECRET),
    ('{"Authorization": "Digest username=\\"u\\", response=\\"' + HEX + '\\""}', HEX),
    # A PuTTY key whatever its lines carry before them: a diff, a Markdown quote, a comment or a log timestamp; a
    # JSON-escaped one; and one cut off before its Private-MAC line.
    *[("\n".join(prefix + line for line in PUTTY), SECRET)
      for prefix in ("+", "> ", "# ", "// ", "2026-01-01T00:00:00Z INFO ")],
    ('{"key": "' + "\\n".join(PUTTY) + '"}', SECRET),
    ("\n".join("# " + line for line in PUTTY[:4]) + "\n# more", SECRET),
    # A plain header value runs to the end of the line, even when it opens with a quote.
    ('Cookie: "abc"; sid=' + SECRET, SECRET),
    ('request Cookie: "abc"; sid=' + SECRET, SECRET),
    ('Authorization: "abc" ' + SECRET, SECRET),
    ('document.cookie = "sid=' + SECRET + '"', SECRET),
    # HAR header pairs, pretty-printed or on one line, in any case.
    ('{\n  "name": "Cookie",\n  "value": "' + SECRET + '"\n}', SECRET),
    ('{\r\n\t"name": "Proxy-Authorization",\r\n\t"value": "Basic ' + SECRET + '"\r\n}', SECRET),
    ('{"name": "SET-COOKIE", "value": "' + SECRET + '"}', SECRET),
    ('{"name": "authorization", "value": "' + SECRET + '"}', SECRET),
    *[(text, secret) for text in PUTTY_SHAPES + NEXT_LINE_VALUES for secret in (SECRET, HEX) if secret in text],
    *[(text, SECRET) for text in LABEL_ON_NEXT_LINE + SPLIT_QUOTED_VALUES + PUTTY_BODIES],
    *[(name + SECRET + tail, SECRET) for name, tail in (("TOKEN_COUNTER=", ""), ("token_types: ", ""),
                                                       ('{"token_typed": "', '"}'), ("token-limits: ", ""),
                                                       ("token_endpoints=", ""), ("token_type_hint: ", ""))],
]
# Text the redactor must leave exactly as it is.
BENIGN = [
    "tokenizer = load_model()", "password: none", "the token budget is 4",
    "Authorization: Bearer [REDACTED:bearer-token:0123abcd]",
    # A cookie label masks only a value that holds a cookie pair (name=value).
    "the Set-Cookie: header lacks the Secure flag", "cookie = consent banner shown", "document.cookie = x",
]
# Known over-redaction (a limit of this version): these values are not secrets but are masked. (text, the part that
# is masked). A later version that keeps them must change this list on purpose.
OVER_REDACTED = [
    ('{"token_type": "bearer"}', "bearer"),
    ("token_endpoint: https://login.example.com/oauth2/token", "login.example.com"),
    ("next_page_token=abcdefgh1234", "abcdefgh1234"), ('{"nextPageToken": "abcdefgh1234"}', "abcdefgh1234"),
    ("token_count=1234567", "1234567"), ("token_limit=1000000", "1000000"),
    ("The file starts with PuTTY-User-Key-File-2: ssh-rsa as its header.\nFinding F-02 stays", "Finding F-02"),
    ("authorization=required", "required"), ("git checkout -b 'feature=x'", "feature=x"),
]

# Shapes where an earlier fix round masked less than 73d4d18 or v0.2.0 did: (name, texts, secrets, the oracles that
# mask every secret in every text). Values are made up and built at run time.
KV = "Kp7" + "Lm2" * 5
VV = "Vt4" + "Rn8" * 5
PUB = "AAAA" + "Qm9vYmFy" * 5
PRIV = "AAAA" + "c2VjcmV0" * 5
FULL_PUTTY = [PUTTY_HEAD, "Encryption: none", "Comment: demo", "Public-Lines: 1", PUB, "Private-Lines: 1", PRIV]
REGRESSIONS = [
    ("NBSP between Bearer and its value", ["rejected Bearer " + SECRET + ": token expired\n"], [SECRET],
     ("73d4d18", "v0.2.0")),
    ("a newline between Bearer and its value",
     ["Authorization: Bearer" + gap + SECRET + tail for gap in ("\n", "\r\n", " \n") for tail in (": expired\n", ":\n")]
     + ["bearer\r\n" + SECRET + ":\r\n"], [SECRET], ("73d4d18", "v0.2.0")),
    ("a PuTTY key with a blank line after its header",
     [newline.join(prefix + line for line in (PUTTY_HEAD, "", PUB, PRIV)) + newline
      for prefix in ("", "+", "# ", "> ", "2026-01-01T00:00:00Z ") for newline in ("\n", "\r\n")], [PUB, PRIV],
     ("73d4d18",)),
    ("a PuTTY key with 'Private Lines' written with a space", [PUTTY_HEAD + "\nPrivate Lines: 1\n" + PRIV + "\n"],
     [PRIV], ("73d4d18",)),
    ("a PuTTY key with a field label without a colon", [PUTTY_HEAD + "\nEncryption - none\n" + PRIV + "\n"], [PRIV],
     ("73d4d18",)),
    ("an empty key label before an escaped PuTTY key on a diff line",
     [label + "\n+" + PUTTY_HEAD + "\\n" + PUB + "\\n" + PRIV + "\n"
      for label in ("token=", "password:", "client_secret:", "X-Auth-Token:", "Authorization: Bearer")], [PUB, PRIV],
     ("73d4d18",)),
    ("an empty key label before a cookie line",
     [label + "\n" + name + ":sid=" + KV + "; csrf=" + VV + "\n"
      for label in ("X-Api-Key:", "token=", "password:", "secret :", "client_secret:")
      for name in ("Cookie", "Set-Cookie")], [KV, VV], ("73d4d18",)),
    ("an empty key label before an x- session header",
     [label + "\n" + name + ":" + KV + " " + VV + "\n" for label in ("password:", "token=", "X-Api-Key:")
      for name in ("X-Auth-Token", "x-session-id", "X-Amz-Security-Token")], [KV, VV], ("73d4d18",)),
    ("a dangling Bearer before a long x- header name",
     ["Authorization: Bearer\nX-Session-Token-Id:" + KV + " " + VV + "\n"], [KV, VV], ("73d4d18",)),
    ("an empty token value before the next key",
     ["[db]\ntoken =\npassword = " + KV + "\n", "TOKEN=\r\nDB_PASSWORD = " + KV, "token=\n\taccessToken = " + KV,
      'token=\n"aws_secret_access_key":"' + KV + '"'], [KV], ("v0.2.0",)),
    ("text after a PuTTY key whose MAC label differs",
     ["\n".join(FULL_PUTTY) + "\n" + mac + "ab12" * 16 + "\n* Cookie sid=" + KV + "\n"
      for mac in ("Private-MAC : ", "private-mac: ", '"Private-MAC": ')], [PRIV, KV], ("73d4d18",)),
]
HOSTILE_BYTES = 200 * 1024
HOSTILE_SECONDS = 2.0
# Fixed-length tokens with no right boundary, glued one after another: each pass of the redactor frees the next one.
# Built at run time; made up.
GLUED_GOOGLE = "AI" + "za" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
GLUED_NPM = "np" + "m_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
GLUED_UNITS = (GLUED_GOOGLE, GLUED_NPM, GLUED_NPM + "4111" + "1111" * 3)


def hostile(head, unit, tail=""):
    """One line of about HOSTILE_BYTES: head, unit repeated, tail."""
    return head + unit * ((HOSTILE_BYTES - len(head) - len(tail)) // len(unit)) + tail


# Shapes that make a pattern retry the rest of a long line; each must still finish quickly.
HOSTILE = [
    hostile("x-", "token"), hostile("x-", "sessionauthtoken-"), hostile("", "x_secret_"),
    hostile("", "a.", "@"), hostile("", "a@"), hostile("", "-"),
    hostile("Cookie:", " ", "x"), hostile("", "cookie"), hostile("", "Set-Cookie "),
    hostile('{"name": "Cookie", ', " "), hostile('"name": "cookie", "value": "', "a"),
    hostile("Authorization:", " ", "basic"), hostile("Authorization: ", "a"), hostile("", "Authorization: x "),
    hostile("Authorization: AWS4 x", " Signature"), hostile("", "authorization: bearer "), hostile("Bearer ", "a"),
    hostile("", "?sig="), hostile("", "&amp;sig="), hostile("", "?X-Amz-Signature"), hostile("", ";Signature"),
    hostile("", "token_type_"), hostile("", "next_page_token"),
    hostile("", "PuTTY-User-Key-File-1:"), hostile("PuTTY-User-Key-File-1: ", "a"),
    hostile("", "PuTTY-User-Key-File-1: x\nEncryption: none\n"), hostile("", "PuTTY-User-Key-File-1: x\n+Encryption: \n"),
    hostile("PuTTY-User-Key-File-1: ", "a\n"), hostile("", "PuTTY-User-Key-File-1: Private-Lines: 9\n"),
    hostile("", "PuTTY-User-Key-File-1: x\n" + "A" * 40 + ".x\n"), hostile("", "] cookie: a=b secret=\n"),
    hostile('{\n  "name": "Cookie",', "\n "), hostile("", '"name": "cookie",\n'), hostile("", ' "name": "Authorization",\n'),
    hostile("", '{\n  "name": "Set-Cookie",\n  "value": '), hostile("", "x cookie: a\n"), hostile("x cookie: ", "a"),
    hostile("x-", "a-", "token: value"), hostile("x-", "tokena-"), hostile("[\n", '{\n  "name": "Cookie",\n  "value": "a"\n},\n'),
    hostile("secret:", "\n"), hostile("bearer", "\n"), hostile("x:", " \n"),
    hostile("", "token=\npassword"), hostile("token=\n", "password="), hostile("", "x-session-id: a password:\n"),
    hostile("token=\npassword", " "), hostile("", 'token=\n"secret"'), hostile("Cookie: a bearer\n", "a"),
    hostile('curl -b "', "="), hostile("curl --cookie '", "a="), hostile("cookies={", ":"), hostile("cookies = {", "a:"),
    hostile("", "curl -b 'a="), hostile("", "cookies={a:"), hostile("", "authorization="), hostile("", "api_key: bearer "),
] + [hostile("", unit) for unit in GLUED_UNITS]

# The differential corpus: every shape is built from a line prefix, a label, a separator, a value and a suffix. Each
# secret is a made-up value built at run time and appears once, so its absence from the output means it was masked.
VALUE = "Vq7" + "kP3" * 5
SHORT = "Sh0" + "rtV"
LONG = "Lg5" + "mN8" * 60
PEM_BODY = "MIIEpQ" + "Pk9" * 5
PUTTY_BODY = "Pt7" + "yR2" * 5
HAR_BODY = "Hv4" + "wQ6" * 5
PEM_BLOCK = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + PEM_BODY + "\n-----END " + "RSA PRIVATE KEY-----"
PUTTY_KEY = ["PuTTY-User-Key-File-3: ssh-ed25519", "Encryption: none", "Comment: demo", "Public-Lines: 1", "AAAAC3Nz",
             "Private-Lines: 1", PUTTY_BODY, "Private-MAC: " + "ab12" * 8]
LINE_PREFIXES = ("", "> ", "+", "# ", "// ", "2026-01-01T00:00:00Z INFO ")
PREFIXES = LINE_PREFIXES + ('"', "[REDACTED:jwt:0123abcd] ", FAKE["jwt"] + " ", FAKE["aws-access-key-id"] + " ",
                            "\u00a0", "[db]\ntoken =\n")
SCHEMES = ("", "Basic ", "Token ", "Digest ", "Negotiate ", "NTLM ", "Bearer ", "SharedKey ", "ApiKey ",
           "AWS4-HMAC-SHA256 ")
# (label, text between the separator and the value)
LABELS = [(name, "") for name in ("Cookie", "Set-Cookie", "cookie", "document.cookie")] + [
    ("Authorization", scheme) for scheme in SCHEMES] + [
    ("AUTHORIZATION", ""), ("Proxy-Authorization", "Basic "), ("x-api-token", ""), ("x-" + "n" * 90 + "-token", ""),
    ("token", ""), ("api_key", ""), ("password", ""), ("page_token", ""), ("pageToken", ""), ("FB_PAGE_TOKEN", ""),
    ("next_page_token", ""), ("nextPageToken", ""), ("token_type", ""), ("?sig", ""), ("&X-Amz-Signature", ""),
    ("Bearer", ""), ("X-Session-Token-Id", ""), ("secret ", "")]
SEPARATORS = (": ", ":", "=", " = ", '": ', "': ", ":\t", "", "\n", "=\n", "\u00a0")
# (value, the secret in it)
VALUES = [("", None), (VALUE, VALUE), ("sid=" + VALUE, VALUE), ('"' + VALUE + '"', VALUE), ("'" + VALUE + "'", VALUE),
          ('"sid=' + VALUE + '"', VALUE), (SHORT, SHORT), ("s=" + SHORT, SHORT), (LONG, LONG), ("sid=" + LONG, LONG),
          ("password = " + VALUE, VALUE), ('"aws_secret_access_key":"' + VALUE + '"', VALUE)]
# (suffix, the secret in it)
SUFFIXES = [("; Path=/", None), (PEM_BLOCK, PEM_BODY), ("\n" + PEM_BLOCK, PEM_BODY)] + [
    ("\n" + "\n".join(prefix + line for line in PUTTY_KEY), PUTTY_BODY) for prefix in LINE_PREFIXES] + [
    ("\n" + "\n\n".join(PUTTY_KEY[:-1]), PUTTY_BODY), (' "' + "\\n".join(PUTTY_KEY) + '"', PUTTY_BODY),
    ('\n{\n  "name": "Cookie",\n  "value": "' + HAR_BODY + '"\n}', HAR_BODY),
    # PuTTY keys with a blank line after the header, a label with a space or without a colon, a MAC label in
    # another case, and a JSON-escaped one.
    ("\n" + PUTTY_KEY[0] + "\n\n" + "\n".join(PUTTY_KEY[1:]), PUTTY_BODY),
    ("\n" + PUTTY_KEY[0] + "\nPrivate Lines: 1\n" + PUTTY_BODY, PUTTY_BODY),
    ("\n" + PUTTY_KEY[0] + "\nEncryption - none\n" + PUTTY_BODY, PUTTY_BODY),
    ("\n" + "\n".join(PUTTY_KEY[:-1]) + "\nprivate-mac : " + "ab12" * 8 + "\nCookie sid=" + HAR_BODY, PUTTY_BODY),
    (" " + "\\n".join(PUTTY_KEY), PUTTY_BODY)]

# Shapes 0.2.0 masked that an earlier build of this release showed, with their variants: a token glued to a key name,
# a Bearer value that starts with a token or runs into a PuTTY header, a header line that ends in a key name with the
# value on the next line, and a PuTTY header followed by a PEM block that holds a Private-MAC line.
TOKEN_STARTS = ["sk" + "_test_", "rk" + "_test_", "wh" + "sec_", "np" + "m_", "gl" + "pat-", "sk" + "-ant-",
                "sk" + "-proj-"]
GLUED_KEYS = ("api_key=", "apikey:", "api-key=", "password=", "passwd:", "secret=", "pwd:", "access_token=")
PEM_MAC = ("-----BEGIN {0}PRIVATE KEY-----\n" + PEM_BODY + "\nPrivate-MAC: " + "ab12" * 8 + "\n" + PRIV
           + "\n-----END {0}PRIVATE KEY-----")
V020_LEAKS = [
    ("a token glued to a key name",
     [start + "a1B2" * count + key + gap + KV for start in TOKEN_STARTS for count in (4, 5, 8, 9)
      for key in GLUED_KEYS for gap in ("", " ")], [KV], ("v0.2.0",)),
    ("a Bearer value that starts with a token",
     [label + "Bearer " + start + "a1B2" * 9 + joint + KV for label in ("", "Authorization: ", "auth ")
      for start in TOKEN_STARTS + ["S" + "G.a1B2a1B2a1B2a1B2." + "a1B2" * 4]
      for joint in (".", "~", "/", "+", "-", "_", "")], [KV], ("v0.2.0",)),
    ("a Bearer value that runs into a PuTTY key header",
     [bearer + " " + KV[:size] + "PuTTY-User-Key-File-" + version + ": ssh-rsa\nEncryption: none\n" + VV
      for bearer in ("Bearer", "bearer", "BEARER") for size in (6, 9, 12, 15) for version in "123"],
     [KV[:6]], ("v0.2.0",)),  # every value starts with KV[:6]
    ("a header line that ends in a key name, with the value on the next line",
     [head + key + end + sep + KV for head in ("Cookie: a=b; ", "Set-Cookie: sid=1; ", "X-Auth-Token: abc ",
                                               "x-session-id: abc ")
      for key in ("api_key", "apikey", "password", "secret", "passwd", '"password"', "'secret'", '"api_key"')
      for end in ("\r\n", " \r\n", "\t\r\n", " \n", "\t\n", "\n", " \r\n\r\n")
      for sep in ("= ", "=", ": ", ":")], [KV], ("v0.2.0",)),
    ("a PuTTY key header followed by a PEM block that holds a Private-MAC line",
     [head + gap + PEM_MAC.format(kind) for head in ("PuTTY-User-Key-File-2: ssh-rsa", "PuTTY-User-Key-File-3: x",
                                                     "PuTTY-User-Key-File-1: ssh-dss\nEncryption: none")
      for gap in ("\n", "\r\n", " ", "\n\n") for kind in ("RSA ", "OPENSSH ", "EC ", "")], [PEM_BODY, PRIV],
     ("v0.2.0",)),
]
REGRESSIONS = REGRESSIONS + V020_LEAKS
MIXED_SHAPES = 3000  # random pairs of corpus shapes, joined, for the union test


def differential_corpus():
    """(text, [secrets]): every label with every separator and value, then every suffix after an empty or plain
    value, each behind a few prefixes taken in turn, so every prefix meets every label and the run stays short."""
    shapes = itertools.product(LABELS, SEPARATORS, VALUES)
    for index, ((label, scheme), sep, (value, secret)) in enumerate(shapes):
        for turn in range(4):
            yield PREFIXES[(index + turn * 3) % len(PREFIXES)] + label + sep + scheme + value, [secret]
    shapes = itertools.product(LABELS, (": ", "="), VALUES[:2], SUFFIXES)
    for index, ((label, scheme), sep, (value, secret), (suffix, inner)) in enumerate(shapes):
        for turn in range(3):
            yield PREFIXES[(index + turn * 4) % len(PREFIXES)] + label + sep + scheme + value + suffix, [secret, inner]
    for index, (_, texts, secrets, _) in enumerate(V020_LEAKS):
        for number, text in enumerate(texts):
            yield PREFIXES[(index + number) % len(PREFIXES)] + text, secrets


def mixed_corpus():
    """(text, [secrets]): pairs of corpus shapes picked by a fixed seed and joined by a space, a newline or nothing,
    so a shape's value can run into the next shape."""
    shapes = list(differential_corpus())
    pick = random.Random(20261216)
    for _ in range(MIXED_SHAPES):
        (first, inner), (second, outer) = pick.choice(shapes), pick.choice(shapes)
        yield first + pick.choice(("", " ", "\n", "\r\n", "; ")) + second, inner + outer


@functools.lru_cache(maxsize=None)
def redacted_now(text):
    return rd.redact(text)[0]


class Redact(unittest.TestCase):
    def test_each_token_kind_is_masked(self):
        for kind, value in FAKE.items():
            text, counts = rd.redact(f"found {value} in config")
            self.assertNotIn(value, text, kind)
            self.assertEqual(counts[kind], 1, kind)
            self.assertIn(f"[REDACTED:{kind}:", text)

    def test_private_key_block(self):
        block = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END " + "RSA PRIVATE KEY-----"
        text, counts = rd.redact(f"key:\n{block}\nafter")
        self.assertEqual(counts["private-key"], 1)
        self.assertNotIn("MIIEow", text)
        self.assertTrue(text.endswith("\nafter"))

    def test_assigned_secrets_keep_their_name(self):
        text, counts = rd.redact('db_password = "hunter2secret"\nAPI_KEY: abcdef123456\naws_secret_access_key=zzzzzzzzzz')
        self.assertEqual(counts["assigned-secret"], 3)
        self.assertIn("aws_secret_access_key=[REDACTED:assigned-secret:", text)
        self.assertIn('db_password = "[REDACTED:assigned-secret:', text)
        self.assertIn("API_KEY: [REDACTED:assigned-secret:", text)
        self.assertNotIn("hunter2secret", text)

    def test_short_values_and_plain_words_are_kept(self):
        text, counts = rd.redact("password: none\nthe secret sauce\nsee docs")
        self.assertEqual(sum(counts.values()), 0)
        self.assertEqual(text, "password: none\nthe secret sauce\nsee docs")

    def test_bearer_url_credentials_and_email(self):
        text, counts = rd.redact("Authorization: Bearer abcdefghijklmnop1234\n"
                                 "https://svc:pw12345@db.example.com/x\nfrom jane.doe@corp.example.org")
        self.assertEqual((counts["bearer-token"], counts["url-credentials"], counts["email"]), (1, 1, 1))
        self.assertIn("@db.example.com/x", text)
        self.assertIn("@corp.example.org", text)
        self.assertNotIn("jane.doe", text)
        self.assertNotIn("pw12345", text)

    def test_git_ssh_remote_is_not_an_email(self):
        text, counts = rd.redact("remote git@github.com:example-org/app.git")
        self.assertEqual(counts["email"], 0)
        self.assertIn("git@github.com:example-org/app.git", text)

    def test_jwt_after_bearer_is_counted_once(self):
        _, counts = rd.redact("Bearer " + FAKE["jwt"])
        self.assertEqual((counts["jwt"], counts["bearer-token"]), (1, 0))

    def test_redaction_is_stable_and_idempotent_for_every_kind(self):
        samples = [f"key {value}" for value in FAKE.values()] + [
            "-----BEGIN " + "PRIVATE KEY-----\nabc\n-----END " + "PRIVATE KEY-----",
            "https://svc:pw12345@db.example.com/", "Bearer abcdefghijklmnop1234", 'password: "correct horse battery"',
            "secret='abcdefgh'", "api_key=abcdefgh", "mail jane.doe@corp.example.org",
        ] + [line for line, _ in FORMATS]
        for sample in samples:
            once, first = rd.redact(sample)
            self.assertGreater(sum(first.values()), 0, sample)
            twice, again = rd.redact(once)
            self.assertEqual((once, sum(again.values())), (twice, 0), sample)
            self.assertEqual(once, rd.redact(sample)[0], sample)

    def test_tags_are_never_redacted_again(self):
        once, _ = rd.redact("config google " + FAKE["google-api-key"] + " slack " + FAKE["slack-token"])
        self.assertNotIn("[REDACTED:assigned-secret", once)
        self.assertEqual(sum(rd.redact(once)[1].values()), 0)

    def test_quoted_values_are_redacted_whole(self):
        text, counts = rd.redact('password: "correct horse battery staple"\n"apiKey": \'two words here\'')
        self.assertEqual(counts["assigned-secret"], 2)
        for word in ("correct", "horse", "staple", "two words"):
            self.assertNotIn(word, text)

    def test_pgp_and_truncated_key_blocks(self):
        pgp = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n\nlQOYBF\n-----END PGP " + "PRIVATE KEY BLOCK-----\nafter"
        text, counts = rd.redact(pgp)
        self.assertEqual(counts["private-key"], 1)
        self.assertNotIn("lQOYBF", text)
        self.assertTrue(text.endswith("\nafter"))
        cut, counts = rd.redact("log:\n-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n...truncated")
        self.assertEqual(counts["private-key"], 1)
        self.assertNotIn("b3BlbnNzaC1rZXk", cut)

    def test_long_hostile_input_completes(self):
        mixed = "x_secret_" * 455 + " " + "a." * 2000 + "@" + " " + "-" * 4000 + " " + "a@" * 2000
        text, _ = rd.redact(mixed)
        self.assertEqual(len(text.split()), 4)
        slow = []
        for line in HOSTILE:
            began = time.perf_counter()
            rd.redact(line)
            seconds = time.perf_counter() - began
            if seconds >= HOSTILE_SECONDS:
                slow.append((line[:24], round(seconds, 1)))
        self.assertEqual(slow, [])

    def test_header_and_token_formats_are_masked(self):
        for line, secret in FORMATS:
            text, counts = rd.redact(line)
            self.assertGreaterEqual(sum(counts.values()), 1, line)
            self.assertNotIn(secret, text, line)

    def test_new_formats_leave_benign_text_alone(self):
        for line in BENIGN:
            self.assertEqual(rd.redact(line), (line, Counter()), line)

    def test_a_putty_key_cut_off_is_masked_to_the_end_of_the_text(self):
        for key in ("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPublic-Lines: 1\n" + SECRET + "\n\nmore",
                    "\n\n".join(PUTTY[:4])):
            text, counts = rd.redact("before\n" + key)
            self.assertEqual(counts["private-key"], 1, key)
            self.assertTrue(text.startswith("before\n[REDACTED:private-key:") and text.endswith("]"), text)

    def test_a_quoted_header_name_ends_its_value_at_the_closing_quote(self):
        text, _ = rd.redact('{"Cookie": "sid=' + SECRET + '", "Accept": "text/html"}')
        self.assertNotIn(SECRET, text)
        self.assertTrue(text.endswith('", "Accept": "text/html"}'), text)

    def test_cookie_value_after_an_earlier_tag_is_masked_to_the_end_of_the_line(self):
        text, _ = rd.redact("Cookie: [REDACTED:jwt:0123abcd]; sessionid=" + SECRET + "; theme=dark\nnext line")
        self.assertTrue(text.startswith("Cookie: [REDACTED:jwt:0123abcd]; [REDACTED:"), text)
        self.assertNotIn("theme=dark", text)
        self.assertTrue(text.endswith("\nnext line"))

    def test_fingerprints_are_keyed_per_run(self):
        self.assertNotIn(hashlib.sha256(b"summer2024").hexdigest()[:8], rd._tag("assigned-secret", "summer2024"))
        first = run(REDACT, stdin="DB_PASSWORD=summer2024")[1]
        second = run(REDACT, stdin="DB_PASSWORD=summer2024")[1]
        self.assertIn("[REDACTED:assigned-secret:", first)
        self.assertNotEqual(first, second)

    def test_a_value_both_rule_sets_mask_in_part_gets_one_tag(self):
        for start in ("np" + "m_", "gl" + "pat-", "wh" + "sec_"):
            text, counts = rd.redact("Bearer " + start + "a1B2" * 9 + "." + KV)
            self.assertRegex(text, r"\ABearer \[REDACTED:[a-z-]+:[0-9a-f]{8}\]\Z")
            self.assertEqual(sum(counts.values()), 1, text)

    def test_long_values_are_redacted_whole(self):
        long_value = "Q" * 600
        for sample in (f'password: "{long_value}"', f"api_key={long_value}", f"token: Bearer {long_value}"):
            text, counts = rd.redact(sample)
            self.assertNotIn("QQQQQQ", text, sample)
            self.assertEqual(sum(counts.values()), 1, sample)


class Differential(unittest.TestCase):
    """Every secret value an earlier redactor masked is masked now; the list of exceptions is empty."""

    def assert_masks_what(self, oracle):
        shapes, offenders = 0, []
        for text, secrets in differential_corpus():
            shapes += 1
            before = oracle.redact(text)[0]
            for secret in secrets:
                if secret is not None and secret not in before and secret in redacted_now(text):
                    offenders.append((text[:120], secret[:12]))
        self.assertGreaterEqual(shapes, 20000)
        self.assertFalse(offenders, f"{len(offenders)} of {shapes} shapes keep a secret; first 5: {offenders[:5]}")

    def test_nothing_the_73d4d18_redactor_masked_is_kept_now(self):
        self.assert_masks_what(BASELINE)

    def test_nothing_the_v020_redactor_masked_is_kept_now(self):
        self.assert_masks_what(BASELINE_V020)

    def test_nothing_the_v021_redactor_masked_is_kept_now(self):
        self.assert_masks_what(BASELINE_V021)

    def test_nothing_either_earlier_redactor_masked_is_kept_now(self):
        shapes, offenders = 0, []
        for text, secrets in itertools.chain(differential_corpus(), mixed_corpus()):
            shapes += 1
            before = [oracle.redact(text)[0] for oracle in ORACLES.values()]
            for secret in secrets:
                if secret is not None and any(secret not in out for out in before) and secret in rd.redact(text)[0]:
                    offenders.append((text[:120], secret[:12]))
        self.assertFalse(offenders, f"{len(offenders)} of {shapes} shapes keep a secret; first 5: {offenders[:5]}")

    def test_the_session_header_pattern_matches_what_it_matched_before(self):
        def pattern(module):
            found = [p for kind, p, _ in module.PATTERNS if kind == "session-header"]
            return found[0]
        old, new = pattern(BASELINE), pattern(rd)
        names = ("cookie", "Set-Cookie", "x-auth-token", "X-Session-Token-Id", "x-tokens", "x-n-session-n", "x-",
                 "x-token-", "X-AUTH", "x-api-key", "x-" + "a" * 300 + "auth", "xauth-token", "x-\u017fession")
        texts = [text for text, _ in differential_corpus()] + [
            prefix + name + gap + ":" + gap2 + value for prefix in ("", " ", "\t", "a\n", "> ")
            for name in names for gap in ("", " ", "\t") for gap2 in ("", " ") for value in ("", "v", "a b", "\nv")]
        for text in texts:
            spans = [[(m.span(), m.span("v")) for m in p.finditer(text)] for p in (old, new)]
            self.assertEqual(spans[0], spans[1], repr(text[:80]))


# Forms no earlier release masked: (name, text, secret). The secret is built at run time.
LIVE = "sk" + "_live_" + "Qw3" * 8
UNMASKED_BEFORE = [
    ("an Authorization value in double quotes", 'Authorization: Bearer "' + VALUE + '"', VALUE),
    ("an Authorization value in single quotes", "authorization: bearer '" + VALUE + "'", VALUE),
    ("a 12-character Bearer value after a key name", "api_key: Bearer " + VALUE[:12], VALUE[:12]),
    ("a live key that runs on past a dot", "Bearer " + LIVE + "." + VALUE, VALUE),
    ("a live key that runs on past a dash", "Bearer " + LIVE + "-" + VALUE, VALUE),
    ("a JWT that runs on past its end", "Bearer " + FAKE["jwt"] + "~" + VALUE, VALUE),
    ("a cookie given to curl with -b", 'curl -b "sid=' + VALUE + '" https://app.example.test/', VALUE),
    ("a cookie given to curl with --cookie", "curl --cookie 'sid=" + VALUE + "' https://app.example.test/", VALUE),
    ("a cookie in a code dictionary", "cookies = {'sid': '" + VALUE + "'}", VALUE),
    ("a lower-case authorization pair", "GET /api?authorization=" + VALUE + "&page=2", VALUE),
]
KEPT_PROSE = ["Bearer tokens are short-lived.", "authorization=none", "git checkout -b feature-branch",
              "cookies = {}", "Send the Bearer token in the header."]


class UnmaskedBefore(unittest.TestCase):
    def test_forms_no_earlier_release_masked_are_masked(self):
        for name, text, secret in UNMASKED_BEFORE:
            with self.subTest(name=name):
                self.assertIn(secret, BASELINE_V021.redact(text)[0])  # the case pins a form 0.2.1 showed
                out, counts = rd.redact(text)
                self.assertNotIn(secret, out)
                self.assertGreater(sum(counts.values()), 0)

    def test_check_exits_1_on_each_form(self):
        for name, text, _ in UNMASKED_BEFORE:
            with self.subTest(name=name):
                self.assertEqual(run(REDACT, "--check", stdin=text + "\n")[0], 1)

    def test_known_forms_that_still_show_until_narrowed_on_purpose(self):
        # Listed under "Known forms the redactor shows" in CHANGELOG.md; a fix turns the matching line around.
        for text in ('"cookies": {"sid": "' + VALUE + '"}', "cookie = {'sid': '" + VALUE + "'}",
                     'authorization="' + VALUE + '"'):
            self.assertIn(VALUE, rd.redact(text)[0], text)
        token = "github" + "_pat_" + "A1b2C3d4E5" * 3  # glued to the end of a card number: shown by 0.2.1
        text = "paid " + Financial.CARD + token
        self.assertIn(token, BASELINE_V021.redact(text)[0])
        self.assertNotIn(token, rd.redact(text)[0])

    def test_over_masking_stays_where_no_test_proves_the_form_holds_no_secret(self):
        # Released redactors mask most of these: showing them would make this version looser than a release.
        oracles = {"73d4d18": BASELINE, "v0.2.0": BASELINE_V020, "v0.2.1": BASELINE_V021}
        released = [text for text, masked in OVER_REDACTED if any(masked not in o.redact(text)[0] for o in oracles.values())]
        self.assertEqual(len(released), len(OVER_REDACTED) - 2)
        # The other two have the shape of a secret that every earlier version showed: no pattern tells them apart.
        # A rule keyed on the command would also show a cookie after a URL that ends in /checkout.
        same_shape = {"authorization=required": ["authorization=" + SECRET],
                      "git checkout -b 'feature=x'": ["git checkout -b 'session=" + SECRET + "'",
                                                      "curl https://shop.example.com/checkout -b 'session=" + SECRET + "'"]}
        self.assertEqual(sorted(same_shape), sorted(text for text, _ in OVER_REDACTED if text not in released))
        for text, secrets in same_shape.items():
            for leak in secrets:
                with self.subTest(text=text, leak=leak[:40]):
                    self.assertTrue(all(SECRET in o.redact(leak)[0] for o in oracles.values()))
                    self.assertNotIn(SECRET, rd.redact(leak)[0])

    def test_one_run_masks_everything_a_second_run_would(self):
        again = [(text[:80], rd.redact(once)[1]) for text, _ in itertools.chain(differential_corpus(), mixed_corpus())
                 for once in [redacted_now(text)] if rd.redact(once)[1]]
        self.assertEqual(again[:5], [], f"{len(again)} shapes mask more on a second run")

    def test_a_chain_of_glued_tokens_is_masked_in_one_run(self):
        for unit in GLUED_UNITS:
            for count in (2, 3, 5, 50):
                with self.subTest(unit=unit[:6], count=count):
                    once = rd.redact("paid " + unit * count + " today")[0]
                    self.assertNotIn(unit[4:20], once)
                    self.assertEqual(rd.redact(once)[1], {})

    def test_a_card_glued_to_a_token_keeps_one_tag_each(self):
        token = "github" + "_pat_" + "A1b2C3d4E5" * 3
        text, counts = rd.redact("paid " + Financial.CARD + token)
        self.assertRegex(text, r"\Apaid \[REDACTED:card-number:[0-9a-f]{8}\]\[REDACTED:github-token:[0-9a-f]{8}\]\Z")
        self.assertEqual(counts, {"card-number": 1, "github-token": 1})

    def test_prose_near_these_forms_is_kept(self):
        for text in KEPT_PROSE:
            self.assertEqual(rd.redact(text), (text, Counter()), text)


class Regressions(unittest.TestCase):
    def test_shapes_an_earlier_fix_round_kept_are_masked(self):
        for name, texts, secrets, oracles in REGRESSIONS:
            for text in texts:
                for oracle in oracles:  # the case is one the oracle masks, so it pins a real regression
                    out = ORACLES[oracle].redact(text)[0]
                    self.assertFalse([s for s in secrets if s in out], f"{oracle} keeps it: {name}: {text!r}")
                with self.subTest(name=name, text=text):
                    out, counts = rd.redact(text)
                    self.assertGreater(sum(counts.values()), 0)
                    self.assertEqual([s[:6] for s in secrets if s in out], [], out)

    def test_known_over_redaction_is_kept_until_narrowed_on_purpose(self):
        for text, masked in OVER_REDACTED:
            self.assertNotIn(masked, rd.redact(text)[0], text)


class Financial(unittest.TestCase):
    # Test values are built at run time; 4111... is a published test card number, GB82 WEST... the IBAN format's own example.
    CARD = "4111" + "1111" * 3
    IBAN = "GB82" + "WEST" + "12345698765432"

    def test_cards_and_ibans_are_masked(self):
        spaced = " ".join(self.CARD[i:i + 4] for i in range(0, 16, 4))
        dashed = "-".join(self.CARD[i:i + 4] for i in range(0, 16, 4))
        iban_spaced = " ".join(self.IBAN[i:i + 4] for i in range(0, len(self.IBAN), 4))
        for sample, kind in ((self.CARD, "card-number"), (spaced, "card-number"), (dashed, "card-number"),
                             (self.IBAN, "iban"), (iban_spaced, "iban")):
            text, counts = rd.redact(f"pay {sample} now")
            self.assertEqual(counts[kind], 1, sample)
            self.assertNotIn(sample, text)
            self.assertTrue(text.startswith("pay [REDACTED:") and text.endswith(" now"), text)

    def test_numbers_that_fail_the_checks_are_kept(self):
        for sample in ("4111 1111 1111 1112", "0000 0000 0000 0000", "GB00 WEST 1234 5698 7654 32", "123456789012"):
            text, counts = rd.redact(f"ref {sample}")
            self.assertEqual(sum(counts.values()), 0, sample)
            self.assertEqual(text, f"ref {sample}")

    def test_cards_after_numbers_letters_and_dashes_are_found(self):
        spaced = " ".join(self.CARD[i:i + 4] for i in range(0, 16, 4))
        for sample in (f"qty 2 {self.CARD}", f"12345 {self.CARD}", f"ref-{self.CARD}", f"2026 {spaced}",
                       f"{self.CARD} {self.CARD}", f"order 7-{spaced}-99"):
            text, counts = rd.redact(sample)
            self.assertNotIn(self.CARD, text.replace(" ", "").replace("-", ""), sample)
            self.assertGreaterEqual(counts["card-number"], 1, sample)
        self.assertEqual(rd.redact(f"{self.CARD} {self.CARD}")[1]["card-number"], 2)
        code, _, _ = run(REDACT, "--check", stdin=f"qty 2 {self.CARD}\n")
        self.assertEqual(code, 1, "--check must not clear a report that holds a card number")

    def test_a_card_after_a_long_run_of_numbers_is_masked_whole(self):
        spaced = " ".join(self.CARD[i:i + 4] for i in range(0, 16, 4))
        for lead in ("55 " * 35, "12 " * 33, "1 " * 200, "4111 " * 30):
            sample = f"{lead}{spaced} end"
            text, counts = rd.redact(sample)
            self.assertGreaterEqual(counts["card-number"], 1, lead[:8])
            self.assertNotIn("1111 1111 1111", text, f"card digits left visible after {lead[:8]!r}")
            self.assertTrue(text.endswith(" end"))
            self.assertEqual(run(REDACT, "--check", stdin=sample)[0], 1, f"--check cleared a card after {lead[:8]!r}")

    def test_valid_numbers_next_to_other_text_are_still_found(self):
        spaced = " ".join(self.CARD[i:i + 4] for i in range(0, 16, 4))
        text, counts = rd.redact(f"{spaced} 123 exp 12/27")
        self.assertEqual(counts["card-number"], 1)
        self.assertIn(" 123 exp 12/27", text)
        iban_spaced = " ".join(self.IBAN[i:i + 4] for i in range(0, len(self.IBAN), 4))
        text, counts = rd.redact(f"IBAN {iban_spaced} BIC NWBKGB2L")
        self.assertEqual(counts["iban"], 1)
        self.assertIn("BIC NWBKGB2L", text)


class Cli(unittest.TestCase):
    def test_fails_closed_on_empty_or_unreadable_input(self):
        self.assertEqual(run(REDACT, stdin="")[0], 2)
        self.assertEqual(run(REDACT, "--check", stdin="   \n")[0], 2)
        with tempfile.TemporaryDirectory() as tmp:
            garbage = Path(tmp) / "garbage.bin"
            garbage.write_bytes(b"\x80\x81 not text")
            code, _, err = run(REDACT, "--check", garbage)
            self.assertEqual(code, 2)
            self.assertIn("cannot read the input as text", err)

    def test_stdin_and_check(self):
        code, out, err = run(REDACT, stdin="key " + FAKE["aws-access-key-id"])
        self.assertEqual(code, 0)
        self.assertNotIn(FAKE["aws-access-key-id"], out)
        self.assertIn("aws-access-key-id 1", err)
        code, out, _ = run(REDACT, "--check", stdin="key " + FAKE["aws-access-key-id"])
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(run(REDACT, "--check", stdin="nothing here")[0], 0)

    def test_file_input_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.txt"
            path.write_text("café owner bob@example.com\n", encoding="utf-8")
            code, out, _ = run(REDACT, path)
            self.assertEqual(code, 0)
            self.assertIn("café owner [REDACTED:email:", out)
            self.assertEqual(run(REDACT, Path(tmp) / "missing.txt")[0], 2)

    def test_bomless_utf16_and_utf32_are_refused(self):
        evidence = "db_password=" + "Hunter22" + "Secret"
        with tempfile.TemporaryDirectory() as tmp:
            for encoding in ("utf-16-le", "utf-16-be", "utf-32-le"):
                path = Path(tmp) / f"{encoding}.txt"
                path.write_bytes(evidence.encode(encoding))
                code, _, err = run(REDACT, "--check", path)
                self.assertEqual(code, 2, encoding)
                self.assertIn("cannot read the input as text", err)

    def test_utf16_evidence_is_decoded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "powershell-output.txt"
            path.write_text("key " + FAKE["aws-access-key-id"], encoding="utf-16")
            self.assertEqual(run(REDACT, "--check", path)[0], 1)
            code, out, _ = run(REDACT, path)
            self.assertEqual(code, 0)
            self.assertIn("[REDACTED:aws-access-key-id:", out)

    def test_the_check_fails_on_what_only_the_0_2_0_rules_mask(self):
        text = "api_key: Bearer " + KV[:12]  # 0.2.0 masks the word Bearer as the value of api_key
        self.assertNotEqual(BASELINE_V020.redact(text)[1], Counter())
        self.assertEqual(run(REDACT, "--check", stdin=text)[0], 1)

    def test_a_redacted_report_passes_the_check(self):
        redacted, _ = rd.redact("\n".join([f"found {value}" for value in FAKE.values()] + [l for l, _ in FORMATS]))
        self.assertEqual(run(REDACT, "--check", stdin=redacted)[0], 0)


if __name__ == "__main__":
    unittest.main()
