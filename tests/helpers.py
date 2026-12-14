"""Shared helpers for the tests: repo paths, script loading and CLI runs. Standard library only."""
import importlib.util
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # loading a script must not leave __pycache__ in a skill folder

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SCOPE_CHECK = SKILLS / "engagement-scope-gate" / "scripts" / "scope_check.py"
REDACT = SKILLS / "engagement-scope-gate" / "scripts" / "redact.py"
KEV_MATCH = SKILLS / "dependency-vulnerability-triage" / "scripts" / "kev_match.py"


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(script, *args, stdin=None):
    """Run a script with the current interpreter in isolated mode; return (exit code, stdout, stderr)."""
    done = subprocess.run(
        [sys.executable, "-I", str(script), *map(str, args)],
        input=stdin.encode("utf-8") if stdin is not None else None,
        capture_output=True, timeout=60, check=False,
    )
    return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8")
