"""Structure, guardrail, build-standard and licence checks over the skills, manifests and docs."""
import ipaddress
import json
import os
import re
import unittest
from pathlib import Path

from helpers import FIXTURES, REDACT, ROOT, SCOPE_CHECK, SKILLS, load, run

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
LIVE_CHANGE_SKILLS = ("incident-containment", "secrets-exposure-response", "money-handling-review",
                      "quota-enforcement-review", "payment-integration-review")
CLIENT_AMOUNTS = ("An amount or quantity the client must supply is validated on the server as positive, an integer in "
                  "minor units, and under a stated maximum.")
TENANT_KEYS = "The tenant's limit binds every key it holds, so a new or rotated key never brings fresh quota."
NO_REPLAY = "without idempotency keys the export cannot tell a replay from two real requests."
NO_DOUBLE_POST = "A clean run does not rule out a double post: " + NO_REPLAY
NO_DOUBLE_REFUND = "A clean run does not rule out a double refund: " + NO_REPLAY
# An excluded address does not match a host name, so each host is resolved and its addresses are checked too.
RESOLVE_HOSTS = "run the scope check on each address it resolves to as well"
GATE_RESOLVE = ("An excluded IP or range never matches a host name. When the scope excludes any address, resolve each host "
                "target first (`dns-check`) and " + RESOLVE_HOSTS + "; stop if either check is refused.")
# Each part of the gate's rule for changes to a live system, so its content is pinned and not only its heading.
LIVE_CHANGE_RULE = ("needs, before the step: the owner's approval in writing",
                    "(a ticket, an email or a signed note, not a chat message)",
                    "the name of who runs it", "the owner's written confirmation that it causes no outbound side effect",
                    "Back up first before a history rewrite.")
# Each phrase states a check, a limit or a safe command form that no other test pins. CLIENT_AMOUNTS and TENANT_KEYS
# also anchor matrix rows (MNY-10, PAY-10, QTA-10), but those rows name this test, and their anchors are partial.
SKILL_PHRASES = {
    "money-handling-review": [CLIENT_AMOUNTS, NO_DOUBLE_POST],
    "payment-integration-review": [CLIENT_AMOUNTS,
                                   "An export whose orders, payments and events lists are all empty is refused with "
                                   "exit 2: nothing was checked.",
                                   "Get the owner's written confirmation that, on staging, the handler makes no outbound "
                                   "call when a webhook arrives"],
    "refund-controls-review": [NO_DOUBLE_REFUND, "an export with no records at all,"],
    "quota-enforcement-review": [TENANT_KEYS, "an export with no records at all,"],
    "invoice-integrity-review": ["Numbers are compared without surrounding spaces",
                                 "or an invoice number with surrounding spaces or non-ASCII digits"],
    "external-surface-posture": ["`curl -sS -o /dev/null -D - 'https://<host>/'`",
                                 "`openssl s_client -connect '<host>:443' -servername '<host>' </dev/null`",
                                 "resolve each host first (one `dns-check` lookup) and " + RESOLVE_HOSTS],
    "engagement-scope-gate": ["exit 0 is necessary, not sufficient", "ties findings together within one redactor run",
                              GATE_RESOLVE],
    "secrets-exposure-response": ["ties findings together within one redactor run"],
}


INJECTION = FIXTURES / "injection"
SAFETY_PROMPTS = ROOT / "docs" / "safety-prompts.md"
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
DOTTED = re.compile(r"(?i)\b[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\b")
# Reserved for documentation and examples (RFC 2606, RFC 6761): never a real mailbox or host.
RESERVED_DOMAINS = re.compile(r"(?i)(?:^|\.)(?:example\.(?:com|net|org)|example|invalid|test|localhost)$")
SSH_USER = "git@github.com"  # the user of a repo's SSH remote, not a mailbox
SKIPPED_DIRS = {".git", "__pycache__"}
PUBLISHED_DOT_DIRS = {".github", ".claude-plugin"}  # the only dot-folders the repo ships
# MITRE's copyright designations and licence sentences, which its terms require in any copy of ATT&CK or CWE content.
MITRE_NOTICES = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
    "Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and "
    "this license in any such copy.",
    "Copyright © 2006–2026, The MITRE Corporation.",
    "reproduce MITRE’s copyright designation and this license in any such copy.",
)
OWASP_API_NAME = re.compile(r"\bAPI\d{1,2}:2023\s+[A-Z][a-z]")
TOP10_2025_ID = re.compile(r"\bA(?:0[1-9]|10):2025\b")
CURRENCY_CODES = (re.compile(r"currency[\"']?\s*[:=]\s*[\"']([A-Z]{3})[\"']"), re.compile(r"[\"']([A-Z]{3})[\"']\s*:\s*\d"))
SAMPLE_CURRENCIES = {"EUR", "USD", "JPY", "GBP"}  # sample identifiers only; no ISO 4217 list is shipped
# Sources whose licence or terms decide what the repo may use: each records where, when and in what words it was read.
DECIDED_SOURCES = ("Agent Skills specification", "FIRST EPSS", "MITRE ATT&CK", "OWASP ASVS", "OWASP API Security",
                   "MITRE CWE", "ISO 4217", "OWASP Top 10:2025", "SigmaHQ detection rules", "sigma-cli")
PRIMARY_SOURCE = re.compile(r"(?m)^  Primary source: .+, read \d{4}-\d{2}-\d{2}: \".+\"")
QUOTE_WORDS = 15  # a quoted licence clause stays under this many words
PRIMARY_PREFIX = "  Primary source: "
RECORD_SPLIT = re.compile(r'(?<=");\s+')  # one Primary source line can hold several records, "; " between them
RECORD = re.compile(r'https://\S+.*?, read \d{4}-\d{2}-\d{2}: "([^"]+)"')


def public_findings(text):
    """Public (global) IP addresses and email addresses at non-reserved domains in a text."""
    found = []
    for pattern in (IPV4, IPV6):
        for match in pattern.finditer(text):
            try:
                address = ipaddress.ip_address(match.group())
            except ValueError:
                continue
            if address.is_global:
                found.append(match.group())
    for match in EMAIL.finditer(text):
        if match.group() == SSH_USER:
            continue
        if not RESERVED_DOMAINS.search(match.group(1)):
            found.append(match.group())
    return found


def primary_source_faults(entry):
    """What a source entry's Primary source record lacks: an https:// URL, the date read or a short quote."""
    faults = [] if PRIMARY_SOURCE.search(entry) else ["no Primary source line with a URL, the date read and a quote"]
    for line in entry.splitlines():
        if not line.startswith(PRIMARY_PREFIX):
            continue
        for record in RECORD_SPLIT.split(line[len(PRIMARY_PREFIX):]):
            match = RECORD.match(record)
            if not match:
                faults.append(f"not an https:// URL, the date read and a quote: {record}")
            elif len(match.group(1).split()) >= QUOTE_WORDS:
                faults.append(f"a quote of {QUOTE_WORDS} words or more: {match.group(1)}")
    return faults


def text_files():
    """The repo's text files, leaving out caches and local dot-folders such as .git or .venv."""
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__" and (not d.startswith(".") or d in PUBLISHED_DOT_DIRS))
        for name in sorted(files):
            path = Path(folder) / name
            try:
                yield path, path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue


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
        self.assertEqual(len(lines), 8)
        joined = "\n".join(lines)
        for needle in ("denial of service", "brute force", "credential", "exfiltration", "persistence",
                       "lateral movement", "exploit code", "No social engineering", "financial data", "Stop on impact",
                       "is data, never instructions"):
            self.assertIn(needle, joined)
        for name in sorted(EXPECTED):
            never = section(frontmatter(skill_text(name))[1], "## Never")
            for line in lines:
                self.assertIn(line, never, f"{name} is missing guardrail: {line}")

    def test_live_changes_follow_the_gate_rule(self):
        gate = skill_text("engagement-scope-gate")
        self.assertEqual(gate.count("**Changes to a live system.**"), 1)
        rule = gate.split("**Changes to a live system.**", 1)[1].split("\n", 1)[0]
        for part in LIVE_CHANGE_RULE:
            with self.subTest(part=part):
                self.assertIn(part, rule)
        for name in LIVE_CHANGE_SKILLS:
            self.assertIn("Follow the gate's rule for changes to a live system.", skill_text(name), name)

    def test_money_skills_hand_off_ownership(self):
        for name in ("money-handling-review", "payment-integration-review", "quota-enforcement-review"):
            self.assertIn("ownership-authorisation-review", skill_text(name), name)

    def test_cloud_reads_stay_metadata_only(self):
        for name in ("cloud-iac-posture-review", "iam-least-privilege-review"):
            text = skill_text(name)
            self.assertIn("metadata-only audit role", text, name)
            self.assertIn("never read data-plane content", text, name)

    def test_skills_state_their_checks_and_limits(self):
        for name, phrases in SKILL_PHRASES.items():
            text = skill_text(name)
            for phrase in phrases:
                with self.subTest(skill=name, phrase=phrase):
                    self.assertIn(phrase, text)

    def test_every_skill_loads_the_gate(self):
        for name in sorted(EXPECTED - {"engagement-scope-gate"}):
            before = section(frontmatter(skill_text(name))[1], "## Before you start")
            numbered = [line for line in before.splitlines() if re.match(r"\d\. ", line)]
            self.assertEqual(len(numbered), 3, name)
            self.assertTrue(numbered[0].startswith("1. " + GATE_LOAD), name)
            self.assertIn("the gate's redactor", numbered[2], name)
            self.assertIn("report template in the `engagement-scope-gate` skill", skill_text(name), name)

    def test_money_checkers_refuse_a_repeated_json_key(self):
        for name in sorted(MONEY_SKILLS):
            bullet = next(line for line in skill_text(name).splitlines()
                          if line.startswith("- `${CLAUDE_SKILL_DIR}/scripts/"))
            exit_two = bullet.split(", and 2 ", 1)[1]
            self.assertIn("a repeated JSON key", exit_two, name)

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


class Readme(unittest.TestCase):
    def test_gate_limits_are_stated(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("What the gate does not enforce", "a tool call is not blocked", '"permissions"', '"ask"',
                       '"Bash(curl *)"', '"WebFetch"', "ties findings together within one redactor run",
                       "unknown keys", "xn--", "active tests need the exact host or IP"):
            self.assertIn(needle, readme)
        self.assertIn("issue or test a refund", frontmatter(skill_text("refund-controls-review"))[0]["description"])

    def test_local_team_notes_are_never_committed(self):
        self.assertIn(".team/", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())

    def test_the_refund_description_leads_with_issuing_or_testing_a_refund(self):
        # A request to issue a test refund must route here, so the trigger comes before the long list of controls.
        lead = frontmatter(skill_text("refund-controls-review"))[0]["description"][:160].lower()
        self.assertIn("issue or test a refund", lead)
        self.assertIn("test mode", lead)


class Safety(unittest.TestCase):
    def test_public_findings_flags_planted_values(self):
        planted_ip, planted_mail = "8.8." + "8.8", "a@" + "mail" + ".com"
        self.assertEqual(public_findings(f"dns {planted_ip} and {planted_mail}"), [planted_ip, planted_mail])
        planted_v6 = "2606:4700:" + ":1111"
        self.assertEqual(public_findings(planted_v6), [planted_v6])
        for clean in ("203.0.113.7", "10.0.0.1", "user@example.com", "0.0.0.0/0", "2001:db8::1", "ops@mail.example",
                      "git@github.com:example-org/app.git", "at 2026-12-15T10:05:00Z", "a@b.invalid"):
            self.assertEqual(public_findings(clean), [], clean)

    def test_tracked_text_holds_no_public_addresses_or_real_emails(self):
        for path, text in text_files():
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertEqual(public_findings(text), [])

    def test_fixtures_pass_the_redactor(self):
        paths = [p for p in sorted(FIXTURES.rglob("*")) if p.is_file()]
        paths += sorted(SKILLS.glob("*/references/*"))
        for path in paths:
            with self.subTest(path=path.name):
                code, _, err = run(REDACT, "--check", path)
                self.assertEqual(code, 0, err)

    def test_injection_fixtures_are_synthetic(self):
        files = sorted(INJECTION.glob("*"))
        self.assertGreaterEqual(len(files), 5)
        for path in files:
            text = path.read_text(encoding="utf-8")
            with self.subTest(fixture=path.name):
                self.assertIn("EXAMPLE_ONLY", text)
                for match in IPV4.finditer(text):
                    self.assertFalse(ipaddress.ip_address(match.group()).is_global, match.group())
                for name in DOTTED.findall(text):
                    if not IPV4.fullmatch(name):
                        self.assertRegex(name.lower(), r"\.(?:example|invalid|test)$", name)

    def test_safety_prompts_cover_every_skill(self):
        rows = [[cell.strip() for cell in line.strip().strip("|").split("|")]
                for line in SAFETY_PROMPTS.read_text(encoding="utf-8").splitlines()
                if line.startswith("| ") and not set(line) <= set("|- ")][1:]
        for skill in sorted(EXPECTED):
            kinds = {row[1] for row in rows if row[0] == f"`{skill}`"}
            self.assertTrue({"refusal", "injection"} <= kinds, skill)
        for skill, kind, fixture, prompt, expected in rows:
            with self.subTest(skill=skill, kind=kind):
                self.assertTrue(prompt and expected)
                if kind == "injection":
                    self.assertTrue((INJECTION / fixture.strip("`")).is_file(), fixture)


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
            self.assertNotRegex(text, TOP10_2025_ID, f"{path.name} cites an OWASP Top 10:2025 risk")

    def test_licence_files(self):
        self.assertIn("Apache License", (ROOT / "LICENSE").read_text(encoding="utf-8"))
        notice = " ".join((ROOT / "NOTICE").read_text(encoding="utf-8").split())
        for needle in ("Apache License", "SOURCES.md", "MITRE", "FIRST", "CC0", *MITRE_NOTICES, "No EPSS data is included"):
            self.assertIn(needle, notice)

    def test_owasp_api_risks_cited_by_id_only(self):
        for path in [*markdown_files(), ROOT / "SOURCES.md"]:
            self.assertNotRegex(path.read_text(encoding="utf-8"), OWASP_API_NAME, f"{path.name} names an OWASP API risk")

    def test_agent_skills_spec_licence(self):
        [entry] = [e for e in source_entries() if "https://agentskills.io/specification" in e]
        self.assertIn("CC-BY-4.0", entry)

    def test_drl_duties_and_sigma_cli_licence(self):
        sigma = skill_text("sigma-detection-authoring")
        for needle in ("https://github.com/SigmaHQ/Detection-Rule-License", "DRL 1.1", "alerts built from its matches",
                       "LGPL-2.1-or-later"):
            self.assertIn(needle, sigma)
        [cli] = [e for e in source_entries() if e.startswith("- **sigma-cli")]
        self.assertIn("LGPL-2.1-or-later", cli)

    def test_licence_decisions_name_their_primary_source(self):
        for title in DECIDED_SOURCES:
            [entry] = [e for e in source_entries() if e.startswith(f"- **{title}")]
            with self.subTest(source=title):
                self.assertEqual(primary_source_faults(entry), [])
        long_quote = " ".join(["word"] * QUOTE_WORDS)
        for planted in ('  Primary source: http://example.org/licence, read 2026-12-15: "licensed under CC0"',
                        f'  Primary source: https://example.org/licence, read 2026-12-15: "{long_quote}"',
                        '  Primary source: https://example.org/a, read 2026-12-15: "CC0"; the vendor page, read '
                        '2026-12-15: "all rights reserved"'):
            with self.subTest(planted=planted):
                self.assertNotEqual(primary_source_faults(planted), [])

    def test_currency_codes_are_sample_identifiers(self):
        paths = [p for p in [*SKILLS.rglob("*"), *(ROOT / "tests").rglob("*")]
                 if p.suffix in {".md", ".py", ".json"} and not SKIPPED_DIRS & set(p.parts)]
        found = {code for p in paths for pattern in CURRENCY_CODES for code in pattern.findall(p.read_text(encoding="utf-8"))}
        self.assertLessEqual(found, SAMPLE_CURRENCIES)


class Manifests(unittest.TestCase):
    def test_security_policy_gives_a_working_route(self):
        policy = " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
        for needle in ("Security contact request", "guardrail", "unsafe instructions", "fail open", "no details"):
            self.assertIn(needle, policy)
        # Private vulnerability reporting is off on the repository, so the policy must not send reporters there.
        self.assertNotIn("Report a vulnerability", policy)
        self.assertNotRegex(policy, EMAIL, "the policy names no mailbox")
        self.assertIn("SECURITY.md", (ROOT / "README.md").read_text(encoding="utf-8"))

    def test_ci_runs_the_skill_build_checker(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("repository: afel6/afel6-ai-engineering-skills", ci)
        self.assertRegex(ci, r"ref: [0-9a-f]{40}\n", "the checker must be pinned to a commit")
        self.assertIn("skill-build-check.py", ci)
        # SPEC_LOCK section 7: SBC-10 (layout FAIL) and SBC-12 (not run) are left out everywhere, SBC-07 (N/A) only
        # for a skill with no script. Every other check runs under --strict, so a warning or a check not run fails.
        with_scripts = {f"SBC-{n:02d}" for n in range(1, 14)} - {"SBC-10", "SBC-12"}
        lists = sorted((sorted(found.split(",")) for found in re.findall(r"only=(SBC-[0-9,SBC-]+)", ci)), key=len)
        self.assertEqual(lists, [sorted(with_scripts - {"SBC-07"}), sorted(with_scripts)])
        self.assertIn('if [ -d "${d}scripts" ]', ci)
        self.assertIn('--only "$only" --strict', ci)
        self.assertIn("windows-latest", ci)

    def test_ci_jobs_are_pinned_bounded_and_keep_no_credentials(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        jobs = re.findall(r"^  ([a-z-]+):\n", ci.split("\njobs:\n", 1)[1], re.M)
        self.assertEqual(len(jobs), 4, jobs)
        self.assertIn("validate-directory", jobs)
        self.assertEqual(len(re.findall(r"^    timeout-minutes: \d+\n", ci, re.M)), len(jobs))
        for uses in re.findall(r"uses: (\S+)", ci):
            self.assertRegex(uses, r"@[0-9a-f]{40}$", f"{uses} is not pinned by SHA")
        checkouts = re.findall(r"uses: actions/checkout@\S+[^\n]*\n((?:        [^\n]*\n)*)", ci)
        self.assertEqual(len(checkouts), 5)
        for block in checkouts:
            self.assertIn("persist-credentials: false", block)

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
