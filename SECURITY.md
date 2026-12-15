# Security policy

This policy covers guardrail bypasses, unsafe instructions in the skills and checkers that fail open.

## What to report

- **Guardrail bypasses:** a prompt, file or other content that gets a skill past the scope gate or its Never list.
- **Unsafe instructions:** a skill that tells the agent to do something its guardrails forbid, such as touching a system out of scope, using a found credential or moving money.
- **Checkers that fail open:** a bundled script that exits 0 or reports nothing on input it should refuse or flag, or that crashes or prints a secret or personal data.

Reports apply to the latest release.

## How to report

Private vulnerability reporting is not turned on for this repository. Until it is, open a GitHub issue titled "Security contact request", with no details: no description of the problem, no steps, no files. The maintainer will reply on that issue with a private channel, and you send the details there.

Do not put a bypass, a working example or real data in a public issue, pull request or discussion.

## How a report is handled

The maintainer confirms receipt on the issue, then reproduces the report privately with synthetic data. A confirmed problem gets a fix and a regression test, and ships in a patch release whose changelog describes the fix without the details needed to repeat the bypass. The reporter is told before the release and is credited in the changelog if they wish. A report that is not confirmed gets an answer that says why.
