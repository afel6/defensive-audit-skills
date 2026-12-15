"""Structure, guardrail, build-standard and licence checks over the skills, manifests and docs."""
import json
import re
import unittest

from helpers import ROOT, SCOPE_CHECK, SKILLS, load

EXPECTED = {
    "engagement-scope-gate", "external-surface-posture", "secure-code-review", "dependency-vulnerability-triage",
    "cloud-iac-posture-review", "iam-least-privilege-review", "secrets-exposure-response", "alert-and-auth-log-triage",
    "phishing-triage", "sigma-detection-authoring", "incident-containment",
    "ownership-authorisation-review", "money-handling-review", "invoice-integrity-review", "payment-integration-review",
    "refund-controls-review", "quota-enforcement-review",
}
COUNT_WORDS = {11: "Eleven", 17: "Seventeen"}
MONEY_SKILLS = {"money-handling-review", "invoice-integrity-review", "payment-integration-review",
                "refund-controls-review", "quota-enforcement-review"}
MONEY_GUARDRAIL = ("- In this skill also: no real transactions and no payment-provider abuse. Never call a payment provider's "
                   "API, live or in sandbox or test mode, and never test third-party payment infrastructure; the owner runs "
                   "any provider flow themselves.")
FIELDS = {"name", "description", "license"}
YAML_KEYS = ["name", "title", "description", "category", "include_in_prompt"]
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
HEADINGS = ("## Before you start", "## Never", "## Workflow", "## Report")
GATE_LOAD = "Load the `engagement-scope-gate` skill first and follow it."
URL = re.compile(r"https?://[^\s)>\]`\"'<|]+")
OWN = ("https://github.com/afel6/defensive-audit-skills",)
EXAMPLE_HOSTS = re.compile(r"^https?://([a-z0-9-]+\.)*example\.(com|org|net)(/|$)")
NOT_CITED = ("cisecurity.org", "top10.owasp.org", "owasp.org/Top10", "github.com/SigmaHQ/sigma/", "testssl")
BUNDLED = re.compile(r"(\$\{CLAUDE_SKILL_DIR\}/)?\b((?:scripts|references)/[A-Za-z0-9_.-]+)")


def skill_text(name):
    return (SKILLS / name / "SKILL.md").read_text(encoding="utf-8")


def frontmatter(text):
    if not text.startswith("---\n"):
        raise AssertionError("SKILL.md must start with a --- frontmatter block")
    head, _, body = text[4:].partition("\n---\n")
    fields = {}
    for line in head.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            raise AssertionError(f"frontmatter line is not key: value: {line!r}")
        fields[key.strip()] = value.strip()
    return fields, body


def section(body, heading):
    return body.split(heading + "\n", 1)[1].split("\n## ", 1)[0]


def shared_never_lines():
    never = section(frontmatter(skill_text("engagement-scope-gate"))[1], "## Never")
    return [line for line in never.splitlines() if line.startswith("- ")]


def read_yaml(path):
    """The five-key skill.yaml: every value but include_in_prompt is a JSON-style double-quoted string."""
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, _, raw = line.partition(": ")
        values[key] = json.loads(raw)
    return values


def markdown_files():
    return [ROOT / "README.md", ROOT / "NOTICE", *sorted(SKILLS.rglob("*.md"))]


def source_entries():
    """Top-level '- ' bullets of SOURCES.md, each with its indented continuation lines."""
    entries, current = [], None
    for line in (ROOT / "SOURCES.md").read_text(encoding="utf-8").splitlines():
        if line.startswith("- "):
            current = [line]
            entries.append(current)
        elif current is not None and line.startswith("  ") and line.strip():
            current.append(line)
        else:
            current = None
    return ["\n".join(entry) for entry in entries]


class Skills(unittest.TestCase):
    def test_exactly_the_expected_skills(self):
        self.assertEqual({p.name for p in SKILLS.iterdir() if p.is_dir()}, EXPECTED)

    def test_frontmatter_follows_the_agent_skills_spec(self):
        for name in sorted(EXPECTED):
            fields, _ = frontmatter(skill_text(name))
            self.assertEqual(set(fields), FIELDS, name)
            self.assertEqual(fields["name"], name)
            self.assertRegex(name, NAME)
            self.assertLessEqual(len(name), 64)
            description = fields["description"]
            self.assertTrue(1 <= len(description) <= 400, f"{name}: {len(description)} characters")
            self.assertNotIn('"', description, name)
            self.assertNotIn(": ", description, name)
            self.assertRegex(description, r"\bUse\b", f"{name}: the description needs a 'Use when/for' trigger")
            self.assertEqual(fields["license"], "Apache-2.0", name)

    def test_skill_yaml_matches_frontmatter(self):
        for name in sorted(EXPECTED):
            path = SKILLS / name / "skill.yaml"
            self.assertTrue(path.is_file(), f"{name} has no skill.yaml")
            self.assertEqual([line.split(":")[0] for line in path.read_text(encoding="utf-8").splitlines()], YAML_KEYS)
            values = read_yaml(path)
            fields, _ = frontmatter(skill_text(name))
            self.assertEqual(values["name"], name)
            self.assertEqual(values["description"], fields["description"], name)
            self.assertTrue(values["title"] and values["category"], name)
            self.assertIs(values["include_in_prompt"], True, name)

    def test_sections_and_size(self):
        for name in sorted(EXPECTED):
            text = skill_text(name)
            for heading in HEADINGS:
                self.assertIn(f"\n{heading}\n", text, f"{name} lacks {heading}")
            self.assertLessEqual(len(text.splitlines()), 500, name)

    def test_every_skill_carries_the_same_guardrails(self):
        lines = shared_never_lines()
        self.assertEqual(len(lines), 7)
        joined = "\n".join(lines)
        for needle in ("denial of service", "brute force", "credential", "exfiltration", "persistence",
                       "lateral movement", "exploit code", "No social engineering", "financial data", "Stop on impact"):
            self.assertIn(needle, joined)
        for name in sorted(EXPECTED):
            never = section(frontmatter(skill_text(name))[1], "## Never")
            for line in lines:
                self.assertIn(line, never, f"{name} is missing guardrail: {line}")

    def test_every_skill_loads_the_gate(self):
        for name in sorted(EXPECTED - {"engagement-scope-gate"}):
            before = section(frontmatter(skill_text(name))[1], "## Before you start")
            numbered = [line for line in before.splitlines() if re.match(r"\d\. ", line)]
            self.assertEqual(len(numbered), 3, name)
            self.assertTrue(numbered[0].startswith("1. " + GATE_LOAD), name)
            self.assertIn("the gate's redactor", numbered[2], name)
            self.assertIn("report template in the `engagement-scope-gate` skill", skill_text(name), name)

    def test_money_skills_forbid_transactions_and_provider_calls(self):
        for name in sorted(MONEY_SKILLS):
            never = section(frontmatter(skill_text(name))[1], "## Never")
            self.assertIn(MONEY_GUARDRAIL, never, name)

    def test_every_skill_states_purpose_and_assets(self):
        for name in sorted(MONEY_SKILLS | {"ownership-authorisation-review"}):
            head = frontmatter(skill_text(name))[1].split("## Before you start", 1)[0]
            self.assertIn("**Assets.**", head, name)
        for name in sorted(MONEY_SKILLS | {"ownership-authorisation-review"}):
            self.assertIn("**Purpose.**", frontmatter(skill_text(name))[1].split("## Before you start", 1)[0], name)

    def test_bundled_paths_use_the_skill_dir(self):
        for path in sorted(SKILLS.rglob("*.md")):
            text = path.read_text(encoding="utf-8")
            skill = path.relative_to(SKILLS).parts[0]
            self.assertNotIn("../", text, f"{path}: a path leaves the skill folder")
            for prefix, rel in BUNDLED.findall(text):
                self.assertTrue(prefix, f"{path}: {rel} must be named as ${{CLAUDE_SKILL_DIR}}/{rel}")
                self.assertTrue((SKILLS / skill / rel).exists(), f"{path}: {rel} does not exist in {skill}")

    def test_gate_documents_its_scripts_and_example(self):
        text = skill_text("engagement-scope-gate")
        for needle in ("${CLAUDE_SKILL_DIR}/scripts/scope_check.py", "${CLAUDE_SKILL_DIR}/scripts/redact.py",
                       "${CLAUDE_SKILL_DIR}/references/scope.example.json",
                       "${CLAUDE_SKILL_DIR}/references/report-template.md", "Stop on impact",
                       "internal use by default", "`data-review`", "third-party payment infrastructure"):
            self.assertIn(needle, text)
        example = json.loads((SKILLS / "engagement-scope-gate" / "references" / "scope.example.json").read_text("utf-8"))
        load(SCOPE_CHECK).load_scope(example)


class Licences(unittest.TestCase):
    def test_every_url_is_in_sources(self):
        entries = source_entries()
        for path in markdown_files():
            for url in URL.findall(path.read_text(encoding="utf-8")):
                url = url.rstrip(".,;:")
                if url.startswith(OWN) or EXAMPLE_HOSTS.match(url):
                    continue
                owning = [entry for entry in entries if url in entry or url.rstrip("/") in entry]
                self.assertTrue(owning, f"{path.name}: {url} has no SOURCES.md bullet")
                for entry in owning:
                    self.assertRegex(entry, r"\b(?:Licence|Terms):", f"{url}: its entry states no licence or terms")
                    self.assertIn("Cited in:", entry, f"{url}: its entry has no 'Cited in:'")

    def test_excluded_sources_are_not_cited(self):
        for path in markdown_files():
            text = path.read_text(encoding="utf-8")
            for needle in NOT_CITED:
                self.assertNotIn(needle, text, f"{path.name} cites {needle}")

    def test_licence_files(self):
        self.assertIn("Apache License", (ROOT / "LICENSE").read_text(encoding="utf-8"))
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for needle in ("Apache License", "SOURCES.md", "MITRE", "FIRST", "CC0"):
            self.assertIn(needle, notice)


class Manifests(unittest.TestCase):
    def test_ci_runs_the_skill_build_checker(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("repository: afel6/afel6-ai-engineering-skills", ci)
        self.assertRegex(ci, r"ref: [0-9a-f]{40}\n", "the checker must be pinned to a commit")
        self.assertIn("skill-build-check.py", ci)
        only = re.search(r"--only (SBC-[0-9,SBC-]+)", ci)
        assert only is not None, "the checker step must name its checks with --only"
        expected = {f"SBC-{n:02d}" for n in range(1, 14)} - {"SBC-10", "SBC-12"}
        self.assertEqual(set(only.group(1).split(",")), expected)
        self.assertIn("windows-latest", ci)

    def test_versions_and_counts_agree(self):
        plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "defensive-audit-skills")
        self.assertEqual(plugin["license"], "Apache-2.0")
        self.assertEqual([p["name"] for p in market["plugins"]], [plugin["name"]])
        self.assertEqual(market["plugins"][0]["source"], "./")
        top = re.search(r"^## (\d+\.\d+\.\d+)", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
        assert top is not None, "CHANGELOG.md has no '## x.y.z' heading"
        self.assertEqual(top.group(1), plugin["version"])
        self.assertEqual((ROOT / "VERSION").read_text(encoding="utf-8").strip(), plugin["version"])
        word = COUNT_WORDS[len(EXPECTED)]
        for description in (plugin["description"], market["plugins"][0]["description"]):
            self.assertTrue(description.startswith(word), description)
        self.assertIn(word, (ROOT / "README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
