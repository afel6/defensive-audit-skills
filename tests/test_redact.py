import tempfile
import unittest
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

    def test_redaction_is_stable_and_idempotent(self):
        once, _ = rd.redact("token " + FAKE["github-token"])
        twice, counts = rd.redact(once)
        self.assertEqual(once, twice)
        self.assertEqual(sum(counts.values()), 0)
        self.assertEqual(once, rd.redact("token " + FAKE["github-token"])[0])


class Cli(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
