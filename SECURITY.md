# Security policy

This is a research / lab project. It is designed to run against a **dedicated lab**, never
against production systems.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository. You will get an answer within a week.

Of particular interest:

- ways for untrusted telemetry (logs, alerts, chat) to influence an action without a human approval;
- prompt-injection payloads that defeat the guard layer (they will be added to the red-team corpus);
- secrets or personal data leaking into prompts, logs or reports.
