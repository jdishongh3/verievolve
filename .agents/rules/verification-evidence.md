---
trigger: always_on
description: "Mandatory verification evidence checklist required in Walkthrough artifacts and prior to GitHub releases."
---

# Mandatory Verification & Walkthrough Evidence Gate

Include exact terminal outputs for all four checks in your Walkthrough artifact before pushing to GitHub:

1. **Unit & Policy Test Suite:** `python -m unittest discover -s tests -v` exiting `0`.
2. **Adversarial Red-Team Harness:** `python benchmarks/adversarial_redteam_suite.py` exiting `0` with `12/12` vectors blocked.
3. **End-to-End Superoptimization & Cryptographic Ledger Check:**
   - `python -m verievolve.cli run examples/sliding_window.py --fn sliding_window_max --harness examples/sliding_window_harness.py --provider demo --generations 6 --export-dir ./release_artifacts`
   - `python -m verievolve.cli verify-ledger ./release_artifacts/audit_ledger.jsonl`
4. **Git Hygiene Check:** `git status --short` confirming no `.db`, `.pyc`, or secret files are staged.
