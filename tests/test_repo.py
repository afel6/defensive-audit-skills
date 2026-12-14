"""Structure, guardrail and licence checks over the skills, manifests and docs."""
import json
import re
import unittest

from helpers import ROOT, SKILLS, load, SCOPE_CHECK

EXPECTED = {
    "engagement-scope-gate", "external-surface-posture", "secure-code-review", "dependency-vulnerability-triage",
    "cloud-iac-posture-review", "iam-least-privilege-review", "secrets-exposure-response", "alert-and-auth-log-triage",
    "phishing-triage", "sigma-detection-authoring", "incident-containment",
}
FIELDS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
HEADINGS = ("## Before you start", "## Never", "## Workflow", "## Report")
URL = re.compile(r"https?://[^\s)>\]`\"'<|]+")
OWN = ("https://github.com/afel6/defensive-audit-skills",)
EXAMPLE_HOSTS = re.compile(r"^https?://([a-z0-9-]+\.)*example\.(com|org|net)(/|$)")
NOT_CITED = ("cisecurity.org", "top10.owasp.org", "owasp.org/Top10", "github.com/SigmaHQ/sigma/", "testssl")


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


def shared_never_lines():
    body = frontmatter(skill_text("engagement-scope-gate"))[1]
    section = body.split("## Never", 1)[1].split("\n## ", 1)[0]
    return [line for line in section.splitlines() if line.startswith("- ")]


def markdown_files():
    return [ROOT / "README.md", ROOT / "NOTICE", *sorted(SKILLS.rglob("*.md"))]


class Skills(unittest.TestCase):
    def test_exactly_the_eleven_skills(self):
        self.assertEqual({p.name for p in SKILLS.iterdir() if p.is_dir()}, EXPECTED)

    def test_frontmatter_follows_the_agent_skills_spec(self):
        for name in sorted(EXPECTED):
            fields, _ = frontmatter(skill_text(name))
            self.assertLessEqual(set(fields), FIELDS, name)
            self.assertEqual(fields["name"], name)
            self.assertRegex(name, NAME)
            self.assertLessEqual(len(name), 64)
            self.assertTrue(1 <= len(fields["description"]) <= 1024, name)
            self.assertEqual(fields.get("license"), "Apache-2.0", name)

    def test_sections_and_size(self):
        for name in sorted(EXPECTED):
            text = skill_text(name)
            for heading in HEADINGS:
                self.assertIn(f"\n{heading}\n", text, f"{name} lacks {heading}")
            self.assertLessEqual(len(text.splitlines()), 500, name)

    def test_every_skill_carries_the_same_guardrails(self):
        lines = shared_never_lines()
        self.assertEqual(len(lines), 6)
        for name in sorted(EXPECTED):
            never = frontmatter(skill_text(name))[1].split("## Never", 1)[1].split("\n## ", 1)[0]
            for line in lines:
                self.assertIn(line, never, f"{name} is missing guardrail: {line}")

    def test_every_skill_routes_through_the_gate_and_redaction(self):
        for name in sorted(EXPECTED - {"engagement-scope-gate"}):
            text = skill_text(name)
            self.assertIn("engagement-scope-gate", text, name)
            self.assertIn("../engagement-scope-gate/scripts/redact.py", text, name)
            self.assertIn("../engagement-scope-gate/references/report-template.md", text, name)

    def test_gate_documents_its_scripts_and_example(self):
        text = skill_text("engagement-scope-gate")
        for needle in ("scripts/scope_check.py", "scripts/redact.py", "references/scope.example.json",
                       "references/report-template.md", "Stop on impact", "internal use by default"):
            self.assertIn(needle, text)
        example = json.loads((SKILLS / "engagement-scope-gate" / "references" / "scope.example.json").read_text("utf-8"))
        load(SCOPE_CHECK).load_scope(example)

    def test_skills_reference_only_existing_files(self):
        for path in SKILLS.rglob("SKILL.md"):
            for rel in re.findall(r"`(?:\.\./)?([a-z-]+/)?(scripts|references)/([A-Za-z0-9_.-]+)", path.read_text("utf-8")):
                owner = rel[0].rstrip("/") or path.parent.name
                if owner not in EXPECTED:
                    owner = path.parent.name
                self.assertTrue((SKILLS / owner / rel[1] / rel[2]).exists(), f"{path.parent.name}: {rel}")


class Licences(unittest.TestCase):
    def test_every_url_is_in_sources(self):
        sources = (ROOT / "SOURCES.md").read_text(encoding="utf-8")
        for path in markdown_files():
            for url in URL.findall(path.read_text(encoding="utf-8")):
                url = url.rstrip(".,;:")
                if url.startswith(OWN) or EXAMPLE_HOSTS.match(url):
                    continue
                self.assertTrue(url in sources or url.rstrip("/") in sources, f"{path.name}: {url} not in SOURCES.md")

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
    def test_plugin_and_marketplace_agree(self):
        plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin["name"], "defensive-audit-skills")
        self.assertEqual(plugin["license"], "Apache-2.0")
        self.assertEqual([p["name"] for p in market["plugins"]], [plugin["name"]])
        self.assertEqual(market["plugins"][0]["source"], "./")
        top = re.search(r"^## (\d+\.\d+\.\d+)", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
        assert top is not None, "CHANGELOG.md has no '## x.y.z' heading"
        self.assertEqual(top.group(1), plugin["version"])


if __name__ == "__main__":
    unittest.main()
