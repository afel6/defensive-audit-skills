"""SB-04: every bundled script passes its --self-test, fails closed (exit 2, no traceback) on a missing path, an empty
file, a folder and unreadable bytes, uses only the standard library, and opens every file with an encoding."""
import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import SKILLS, run
from test_invoice_check import invoice
from test_money_check import entry
from test_payment_check import order, payment
from test_quota_check import HOURLY, event
from test_refund_check import PAID, refund

SCRIPTS = sorted(SKILLS.glob("*/scripts/*.py"))
CHECKERS = {name: SKILLS / skill / "scripts" / f"{name}.py" for skill, name in (
    ("money-handling-review", "money_check"), ("refund-controls-review", "refund_check"),
    ("quota-enforcement-review", "quota_check"), ("payment-integration-review", "payment_check"),
    ("invoice-integrity-review", "invoice_check"))}
# Modules that open a network connection or start a process: no bundled script may import them.
NETWORK_OR_PROCESS = ("socket", "ssl", "http", "urllib.request", "ftplib", "smtplib", "imaplib", "poplib", "telnetlib",
                      "xmlrpc", "subprocess")


def network_imports(source):
    """Names of network or process modules that a Python source imports."""
    hits = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""] + [f"{node.module}.{alias.name}" for alias in node.names]
        else:
            continue
        hits += [name for name in names
                 if any(name == banned or name.startswith(banned + ".") for banned in NETWORK_OR_PROCESS)]
    return hits


# (checker, the export's other lists, the list key given twice, a first list with a finding, a clean second list)
DUPLICATED = (
    ("money_check", {}, "entries", [entry("e1", "t1", 100)], [entry("e1", "t1", 100), entry("e2", "t1", -100)]),
    ("refund_check", {"payments": [dict(PAID, id="p1")]}, "refunds", [refund("r1", 20000, "p1")],
     [refund("r2", 50, "p1")]),
    ("quota_check", {"limits": [HOURLY]}, "usage", [event("u1", units=101)], [event("u2", units=1)]),
    ("payment_check", {"orders": [order("o1", fulfilled=True)], "events": []}, "payments",
     [payment("p1", "o1", amount=2000)], [payment("p1", "o1")]),
    ("invoice_check", {}, "invoices", [invoice("F-1", total=9999)], [invoice("F-1")]),
)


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

    def test_duplicate_json_keys_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, others, key, first, second in DUPLICATED:
                with self.subTest(script=name):
                    alone = Path(tmp) / f"{name}-first.json"
                    alone.write_text(json.dumps({**others, key: first}), encoding="utf-8")
                    self.assertEqual(run(CHECKERS[name], alone)[0], 1, f"{name}: the first list must hold a finding")
                    text = json.dumps({**others, key: first})[:-1] + f', "{key}": {json.dumps(second)}}}'
                    twice = Path(tmp) / f"{name}-twice.json"
                    twice.write_text(text, encoding="utf-8")
                    code, _, err = run(CHECKERS[name], twice)
                    self.assertEqual(code, 2, f"{name}: exit {code}")
                    self.assertIn("duplicate key", err)
                    self.assertNotIn("Traceback", err)

    def test_exports_with_no_records_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in (("refund_check", {"payments": [], "refunds": []}),
                               ("quota_check", {"limits": [], "usage": []}),
                               ("payment_check", {"orders": [], "payments": [], "events": []}),
                               ("money_check", {"entries": []}), ("invoice_check", {"invoices": []})):
                with self.subTest(script=name):
                    path = Path(tmp) / f"{name}-empty.json"
                    path.write_text(json.dumps(data), encoding="utf-8")
                    code, _, err = run(CHECKERS[name], path)
                    self.assertEqual(code, 2, f"{name}: exit {code}")
                    self.assertNotIn("Traceback", err)
                    if name in ("refund_check", "quota_check", "payment_check"):
                        self.assertIn("nothing was checked", err)

    def test_network_import_finder_flags_planted_imports(self):
        planted = ("import socket\nimport http.client\nfrom urllib import request\nfrom urllib.request import urlopen\n"
                   "import subprocess as sp\nfrom ssl import create_default_context\nimport smtplib, ftplib\n")
        self.assertLessEqual({"socket", "http.client", "urllib.request", "urllib.request.urlopen", "subprocess", "ssl",
                              "smtplib", "ftplib"}, set(network_imports(planted)), network_imports(planted))
        self.assertEqual(network_imports("from urllib.parse import urlsplit\nimport json, hmac\n"), [])

    def test_no_script_imports_a_network_or_process_module(self):
        for script in SCRIPTS:
            with self.subTest(script=script.name):
                self.assertEqual(network_imports(script.read_text(encoding="utf-8")), [], script.name)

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
