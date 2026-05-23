# Security Policy

Seraphim Audit is designed for authorized, non-destructive security review of
web assets. It does not include exploitation, brute force, credential attacks,
payload injection, persistence, bypass, or stealth behavior.

## Authorized Use

Use this tool only when one of these is true:

- You own the target.
- You administer the target.
- You have written permission from the owner.
- The target is an explicitly permitted lab or training system.

The CLI requires `--authorized` to make the consent boundary explicit.

## Reporting Vulnerabilities

If you find a vulnerability in this project, report it privately to the project
maintainer before public disclosure. Include:

- Affected version.
- Reproduction steps.
- Expected and observed behavior.
- Security impact.
- Suggested fix, if available.

## Scope

In scope:

- Incorrect findings or misleading severity.
- Crashes on normal inputs.
- Unsafe network behavior.
- Accidental secret disclosure in reports.

Out of scope:

- Requests to add exploitation, bypass, malware, stealth, or unauthorized access.
- Findings against third-party websites without proof of authorization.

