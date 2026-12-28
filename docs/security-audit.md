# Security audits

The CI checks every push automatically (see [tech-stack.md](tech-stack.md#4-cicd--supply-chain-security)).
Automation finds known patterns. It does not find a design flaw, a rule that looks fine but
locks the administrators out, a script that does what its comment says only in the lab, or a
server whose real configuration drifted from the code. That is what a person's audit is for.
This page says what an audit covers, how it is done and what it produces, so anyone can run one.

## Cadence

- **Every week**, a full audit (all the scope below), even if nothing seems to have changed:
  tools publish advisories, servers drift, and a quiet week is the cheapest time to find things.
- **Before every release**, the same audit on the commit that will be tagged.
- **After an incident** or a change of architecture, an audit of what it touched.

## Scope

| Area | What is checked | How |
|---|---|---|
| **Code** (`src/`, scripts, tests) | injection (prompt, shell, path, SQL), trust boundaries (what is attacker-controlled: every log line), authentication and signatures of the war-room calls, secrets in memory and logs, error paths, the guardrails' tests | Semgrep (security-audit, OWASP Top 10, Bandit, Python), Ruff's Bandit rules, reading the diff since the last audit line by line |
| **Dependencies** | known CVEs, abandoned or hijacked packages, licences | pip-audit on `uv.lock`, Trivy on the image, the SBOM |
| **Tools** (CI scanners, build and signing tools, Ansible roles, Terraform providers, Wazuh, NetBird, lab images, the runner image) | advisories for the versions in use, newer releases older than 7 days, how each is pinned, where it downloads from | `scripts/tool-watch.py`, each tool's security advisories and release notes ([tool-inventory.md](tool-inventory.md)) |
| **Supply chain** | every action pinned by SHA and every binary by checksum, workflow permissions, secrets the CI could reach, the release environment's protection, the signatures of the last release | zizmor, reading the workflows, `cosign verify`, `gh attestation verify` |
| **Infrastructure as code** | firewall rules, SSH settings, permissions of secret files, what runs as root, vault contents (names only), Terraform token scope | Checkov, ansible-lint, reading the playbooks and templates |
| **Real servers** | that each one matches the code: open ports, firewall loaded, `sshd -T`, services and their users, file modes, pending updates, disk space, agents connected | `ss -tlnp`, `nft list ruleset`, `sshd -T`, `systemctl`, `find -perm`, `apt list --upgradable`, Wazuh's agent list |
| **Model** | injection resistance after any model or prompt change, data sent to a hosted model | the red team (`make redteam`, `make eval-chat`), the pseudonymisation tests |
| **Secrets and history** | nothing secret or private committed, ever | gitleaks over the whole history and the working tree |
| **Documentation** | the docs say what the code does (a wrong instruction is a vulnerability for whoever follows it) | reading what changed, running the commands it gives |

## Method

1. **Note the starting point**: date, commit, which servers and which versions.
2. **Run the tools** above, then **read**: the diff since the last audit, and one area in depth
   each week, in turn (war room, executor, ingestion, deployment...).
3. **Verify every finding before reporting it**: reproduce it, or show the line and the command.
   A scanner's alert is a lead, not a finding; a false positive is closed with the reason.
4. **Rate it** by what an attacker gains and how easily:

   | Severity | Meaning | Fixed within |
   |---|---|---|
   | Critical | remote code execution, credentials exposed, the SOC blinded or turned against itself | at once |
   | High | a likely path to one of the above, or a safety mechanism that does not work | 7 days |
   | Medium | a weakness that needs another flaw or inside access to be used | 30 days |
   | Low | hardening, defence in depth | next batch |
   | Info | worth knowing, no fix needed now | — |

5. **Fix** in batches, most severe first, each fix with a test where one is possible, and
   **check the fix on the real servers**, not only in the code.
6. **Report**: a dated report lists the scope, the tools and their versions, every finding
   (severity, evidence, status, fixing commit) and what was checked and found sound. Findings
   stay open in the next report until they are closed.

## Where the reports are

Reports are kept **outside the public repository** while a finding is open: publishing an unfixed
weakness helps attackers first. Once fixed, the fix and its reason are public in the CHANGELOG
(section *Security*) and in the commit that made it. A company deploying socassist keeps its own
reports in its own records, beside its risk register.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
