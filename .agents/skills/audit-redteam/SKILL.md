---
name: audit-redteam
description: Runs the 12-vector adversarial reward-hacking, sandbox-escape, and audit-ledger tampering suite against VeriEvolve. Use when auditing security controls, validating AST/sandbox isolation, or testing new verifier rules. Do not use for routine formatting edits.
---

# Adversarial Red-Team Verification (`/audit-redteam`)

1. Run `python benchmarks/adversarial_redteam_suite.py`.
2. Confirm all 12 hostile vectors (`RT01` through `RT12`) report `BLOCKED` and exit status `0`.
3. When adding new verifier stages or policy rules in `src/verievolve/policy.py` or `src/verievolve/verifier.py`, append corresponding exploit payloads to `benchmarks/adversarial_redteam_suite.py` and re-verify.
