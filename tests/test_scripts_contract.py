"""SB-04: every bundled script passes its --self-test, fails closed (exit 2, no traceback) on a missing path, an empty
file, a folder and unreadable bytes, uses only the standard library, and opens every file with an encoding."""
import ast
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import SKILLS, run

SCRIPTS = sorted(SKILLS.glob("*/scripts/*.py"))


def path_args(script, path):
    """How each script takes its input file."""
    if script.name == "kev_match.py":
        return ["--kev", path, "CVE-2099-0001"]
    return [path]


class Contract(unittest.TestCase):
    def test_scripts_are_found(self):
        self.assertGreaterEqual(len(SCRIPTS), 3, [s.name for s in SCRIPTS])

    def test_every_script_fails_closed_and_self_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "a folder"
            folder.mkdir()
            empty = Path(tmp) / "empty.json"
            empty.write_bytes(b"")
            garbage = Path(tmp) / "garbage.json"
            garbage.write_bytes(b"\x80\x81\xfe\xff\x00 not text")
            bad_inputs = (("a missing path", Path(tmp) / "missing.json"), ("an empty file", empty),
                          ("a folder", folder), ("unreadable bytes", garbage))
            for script in SCRIPTS:
                with self.subTest(script=script.name):
                    code, out, err = run(script, "--self-test")
                    self.assertEqual(code, 0, f"{script.name} --self-test failed: {out}{err}")
                    self.assertRegex(out, r"^self-test: (\d+) of \1 cases passed")
                    self.assertEqual(len(out.strip().splitlines()), 1, f"{script.name}: self-test prints one line")
                    for label, target in bad_inputs:
                        code, _, err = run(script, *path_args(script, target))
                        self.assertEqual(code, 2, f"{script.name} on {label}: exit {code}")
                        self.assertNotIn("Traceback", err, f"{script.name} crashes on {label}")

    def test_deep_and_oversized_json_never_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            deep = Path(tmp) / "deep.json"
            deep.write_text("[" * 100000, encoding="utf-8")
            big = Path(tmp) / "big.json"
            big.write_text('{"x": ' + "9" * 5000 + "}", encoding="utf-8")
            for script in SCRIPTS:
                if script.name == "redact.py":  # reads text, not JSON
                    continue
                for label, target in (("deep JSON", deep), ("a 5000-digit number", big)):
                    with self.subTest(script=script.name, input=label):
                        code, out, err = run(script, *path_args(script, target))
                        # Exactly 2: for the scope gate, exit 1 means "out of scope", which hid this bad input before.
                        self.assertEqual(code, 2, f"{script.name} on {label}: exit {code}")
                        self.assertNotIn("Traceback", err)
                        self.assertNotIn("set_int_max_str_digits", out + err)

    def test_every_script_uses_only_the_standard_library_and_explicit_encodings(self):
        for script in SCRIPTS:
            text = script.read_text(encoding="utf-8")
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    modules = [(node.module or "").split(".")[0]]
                else:
                    modules = []
                for module in modules:
                    self.assertIn(module, sys.stdlib_module_names, f"{script.name} imports {module}")
                if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) == "open":
                    keywords = {keyword.arg for keyword in node.keywords}
                    mode = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else ""
                    self.assertTrue("encoding" in keywords or "b" in str(mode),
                                    f"{script.name}:{node.lineno} opens a file without an encoding")
            self.assertIn('if __name__ == "__main__":', text, script.name)
            self.assertNotRegex(text, r"[\"']python3[\"']", f"{script.name} starts a child as python3")


if __name__ == "__main__":
    unittest.main()
