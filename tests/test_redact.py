import hashlib
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from helpers import REDACT, load, run

rd = load(REDACT)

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
]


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
        hostile = "x_secret_" * 455 + " " + "a." * 2000 + "@" + " " + "-" * 4000 + " " + "a@" * 2000
        text, _ = rd.redact(hostile)
        self.assertEqual(len(text.split()), 4)
        for line in ("Cookie:" + " " * 4000 + "x", "x-" + "token-" * 2000, "Authorization:" + " " * 4000 + "basic",
                     "?sig=" * 3000, "PuTTY-User-Key-File-1:" * 1000):
            rd.redact(line)

    def test_header_and_token_formats_are_masked(self):
        for line, secret in FORMATS:
            text, counts = rd.redact(line)
            self.assertGreaterEqual(sum(counts.values()), 1, line)
            self.assertNotIn(secret, text, line)

    def test_new_formats_leave_benign_text_alone(self):
        for line in ("tokenizer = load_model()", "password: none", "the token budget is 4",
                     "Authorization: Bearer [REDACTED:bearer-token:0123abcd]"):
            self.assertEqual(rd.redact(line), (line, Counter()), line)

    def test_fingerprints_are_keyed_per_run(self):
        self.assertNotIn(hashlib.sha256(b"summer2024").hexdigest()[:8], rd._tag("assigned-secret", "summer2024"))
        first = run(REDACT, stdin="DB_PASSWORD=summer2024")[1]
        second = run(REDACT, stdin="DB_PASSWORD=summer2024")[1]
        self.assertIn("[REDACTED:assigned-secret:", first)
        self.assertNotEqual(first, second)

    def test_long_values_are_redacted_whole(self):
        long_value = "Q" * 600
        for sample in (f'password: "{long_value}"', f"api_key={long_value}", f"token: Bearer {long_value}"):
            text, counts = rd.redact(sample)
            self.assertNotIn("QQQQQQ", text, sample)
            self.assertEqual(sum(counts.values()), 1, sample)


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

    def test_a_redacted_report_passes_the_check(self):
        redacted, _ = rd.redact("\n".join([f"found {value}" for value in FAKE.values()] + [l for l, _ in FORMATS]))
        self.assertEqual(run(REDACT, "--check", stdin=redacted)[0], 0)


if __name__ == "__main__":
    unittest.main()
