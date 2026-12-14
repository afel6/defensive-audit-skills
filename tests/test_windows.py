"""WIN-01..04: Windows behaviour the windows-latest CI job must keep.

- WIN-01: paths with spaces and non-ASCII characters (a "café dir" folder).
- WIN-02: CRLF input ("\r\n" line ends) parses, and redaction keeps the line ends.
- WIN-03: a cp1252 console never crashes the scripts (PYTHONIOENCODING=cp1252:strict on every OS).
- WIN-04: the repo checks out with LF line ends on every OS (.gitattributes eol=lf).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from helpers import FIXTURES, KEV_MATCH, REDACT, ROOT, SCOPE_CHECK, SKILLS, run
from test_repo import frontmatter

EXAMPLE = SKILLS / "engagement-scope-gate" / "references" / "scope.example.json"
FAKE_KEY = "AK" + "IA" + "Q" * 16


def scope_now():
    raw = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    raw["window"] = {"start": (now - timedelta(hours=1)).isoformat(), "end": (now + timedelta(hours=1)).isoformat()}
    return raw


def run_cp1252(script, *args):
    """Run without -I so PYTHONIOENCODING applies: stdout and stderr behave like a cp1252 console that refuses
    every other character. A script that prints such a character without escaping it crashes here. redact.py writes
    its redacted text to stdout as UTF-8 bytes on purpose (for files and pipes), so its stdout is read as UTF-8."""
    env = {**os.environ, "PYTHONIOENCODING": "cp1252:strict", "PYTHONUTF8": "0", "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, str(script), *map(str, args)], capture_output=True, env=env,
                          timeout=60, check=False)
    stdout = done.stdout.decode("utf-8" if script == REDACT else "cp1252")
    return done.returncode, stdout, done.stderr.decode("cp1252")


class Windows(unittest.TestCase):
    def test_paths_with_spaces_and_non_ascii(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "café dir" / "dossier ü"
            folder.mkdir(parents=True)
            scope = folder / "scope été.json"
            scope.write_text(json.dumps(scope_now()), encoding="utf-8")
            self.assertEqual(run(SCOPE_CHECK, scope, "--validate")[0], 0)
            evidence = folder / "preuve é.txt"
            evidence.write_text(f"clé {FAKE_KEY}\n", encoding="utf-8")
            code, out, _ = run(REDACT, evidence)
            self.assertEqual(code, 0)
            self.assertIn("clé [REDACTED:aws-access-key-id:", out)
            feed = folder / "kev ü.json"
            shutil.copyfile(FIXTURES / "kev.sample.json", feed)
            self.assertEqual(run(KEV_MATCH, "--kev", feed, "CVE-2099-0001")[0], 0)

    def test_crlf_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_bytes(json.dumps(scope_now(), indent=2).replace("\n", "\r\n").encode("utf-8"))
            self.assertEqual(run(SCOPE_CHECK, scope, "--validate")[0], 0)
            evidence = Path(tmp) / "evidence.txt"
            evidence.write_bytes(f"one\r\nkey {FAKE_KEY}\r\ntwo\r\n".encode("utf-8"))
            done = subprocess.run([sys.executable, "-I", str(REDACT), str(evidence)], capture_output=True,
                                  timeout=60, check=False)
            self.assertEqual(done.returncode, 0)
            self.assertEqual(done.stdout.count(b"\r\n"), 3)
            self.assertNotIn(FAKE_KEY.encode("ascii"), done.stdout)
            crlf_skill = Path(tmp) / "SKILL.md"
            original = (SKILLS / "secure-code-review" / "SKILL.md").read_text(encoding="utf-8")
            crlf_skill.write_bytes(original.replace("\n", "\r\n").encode("utf-8"))
            fields, _ = frontmatter(crlf_skill.read_text(encoding="utf-8"))
            self.assertEqual(fields["name"], "secure-code-review")

    def test_cp1252_console(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Path(tmp) / "scope.json"
            scope.write_text(json.dumps(scope_now()), encoding="utf-8")
            code, out, err = run_cp1252(SCOPE_CHECK, scope, "--target", "東京.example.com／x", "--test", "tls-check")
            self.assertEqual(code, 1, out + err)
            self.assertNotIn("Traceback", err)
            self.assertIn("OUT OF SCOPE", out)
            feed = json.loads((FIXTURES / "kev.sample.json").read_text(encoding="utf-8"))
            feed["vulnerabilities"][0]["vendorProject"] = "Exämple™ 東京"
            feed["dateReleased"] = datetime.now(timezone.utc).date().isoformat()
            path = Path(tmp) / "kev.json"
            path.write_text(json.dumps(feed, ensure_ascii=False), encoding="utf-8")
            code, out, err = run_cp1252(KEV_MATCH, "--kev", path, "CVE-2099-0003")
            self.assertEqual(code, 0, out + err)
            self.assertNotIn("Traceback", err)
            evidence = Path(tmp) / "évidence.txt"
            evidence.write_text("東京 owner bob@example.com\n", encoding="utf-8")
            code, out, err = run_cp1252(REDACT, evidence)
            self.assertEqual(code, 0, err)
            self.assertNotIn("Traceback", err)

    def test_checkout_is_lf(self):
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("* text=auto eol=lf", attributes)
        git = shutil.which("git")
        if git is None:
            self.skipTest("git is not installed")
        listed = subprocess.run([git, "-C", str(ROOT), "ls-files", "-z"], capture_output=True, timeout=60, check=False)
        if listed.returncode != 0:
            self.skipTest("not a git checkout")
        files = [name for name in listed.stdout.decode("utf-8").split("\0") if name]
        crlf = []
        for name in files:
            path = ROOT / name
            if path.is_file() and path.suffix in {".md", ".py", ".json", ".yaml", ".yml", ""}:
                if b"\r\n" in path.read_bytes():
                    crlf.append(name)
        self.assertEqual(crlf, [], "files checked out with CRLF line ends")


if __name__ == "__main__":
    unittest.main()
