---
name: ship-verievolve
description: End-to-end completion, adversarial red-team auditing, benchmark report generation, and GitHub repository + v1.0.0 release publishing for VeriEvolve. Use when asked to finish, verify, ship, or upload VeriEvolve to GitHub (`jdishongh3/verievolve`). Do not use for read-only code questions.
---

# Ship VeriEvolve End-to-End (`/ship-verievolve`)

Execute this protocol in sequence to verify, finalize, and publish **VeriEvolve** to GitHub.

## Step 1: Preflight & Environment Setup
1. Confirm Python 3.10+ is active (`python --version` or `python3 --version`).
2. Create an isolated virtual environment if `.venv` does not exist and install the package in editable mode:
   - **Windows PowerShell:** `python -m venv .venv` then `.venv\Scripts\pip.exe install -e .`
   - **Linux / Kali / macOS:** `python3 -m venv .venv` then `.venv/bin/pip install -e .`
3. Confirm `.gitignore` excludes `.venv/`, `release_artifacts/`, `verievolve_artifacts/`, `*.db`, `*.db-wal`, and `*.db-shm`.

## Step 2: Run Deterministic Verification & Red-Team Gates (Black-Box Script)
Execute the bundled cross-platform verification harness in `--verify-only` mode first to validate every gate and generate `BENCHMARK_REPORT.md`:

- **Windows PowerShell:** `.venv\Scripts\python.exe .agents/skills/ship-verievolve/scripts/github_ship.py --verify-only`
- **Linux / Kali / macOS:** `.venv/bin/python .agents/skills/ship-verievolve/scripts/github_ship.py --verify-only`

**Decision Tree:**
- If any unit test or red-team vector fails -> inspect the traceback, fix the defect inside `src/verievolve/`, and re-run `--verify-only` until all gates exit `0`.
- Once `--verify-only` exits `0` -> proceed to Step 3.

## Step 3: Publish Repository, Topics & `v1.0.0` Release to GitHub
1. Verify GitHub CLI authentication via `gh auth status`. If unauthenticated, ask the user to complete `gh auth login`.
2. Run the GitHub publisher targeting `jdishongh3/verievolve` (or user-specified slug/visibility):
   - **Windows PowerShell:** `.venv\Scripts\python.exe .agents/skills/ship-verievolve/scripts/github_ship.py --repo jdishongh3/verievolve --visibility public --tag v1.0.0`
   - **Linux / Kali / macOS:** `.venv/bin/python .agents/skills/ship-verievolve/scripts/github_ship.py --repo jdishongh3/verievolve --visibility public --tag v1.0.0`

## Step 4: Walkthrough Evidence Summary
Record the unit test count, `12/12` red-team vector block table, certified champion speedup & $p$-value from `BENCHMARK_REPORT.md`, and the live `https://github.com/jdishongh3/verievolve` repository and release URLs in your Walkthrough artifact.
