# Antigravity Autonomous Completion & GitHub Release Playbook

This workspace is wired for **Google Antigravity 2.0** (Antigravity App, Antigravity IDE, and `agy` CLI) using `AGENTS.md`, `.agents/rules/*.md`, and `.agents/skills/*/SKILL.md` manifests.

## Option 1: One-Command Terminal Launch (`agy` CLI)

### Windows PowerShell
```powershell
.\scripts\run_antigravity_ship.ps1 -RepoSlug "jdishongh3/verievolve" -Visibility "public" -Tag "v1.0.0"
```

### Kali Linux / Ubuntu / macOS
```bash
./scripts/run_antigravity_ship.sh jdishongh3/verievolve public v1.0.0
```

## Option 2: Antigravity App or `agy` Interactive Slash Command

Open this folder in the **Antigravity App**, **Antigravity IDE**, or `agy` TUI:
1. Refresh skills if the session was already open: `/skills reload`
2. Run:
   ```text
   /ship-verievolve Publish jdishongh3/verievolve as a public repository with release tag v1.0.0 and attach the SLSA v1.0 and SARIF v2.1.0 attestations.
   ```

## Option 3: Multi-Agent Parallel Dynamic Workflow (`/run-workflow`)

Paste into the **Antigravity App** or **`agy` CLI** to fan out parallel isolated Git-worktree subagents before shipping to GitHub:

```text
/run-workflow Run a 3-phase release pipeline for VeriEvolve:
Phase 1 (parallel, workspace: branch):
- Agent A (Audit & Polish): Inspect all modules under src/verievolve/, run python -m unittest discover -s tests -v, and verify Python 3.10-3.13 type and docstring completeness.
- Agent B (Red-Team Security): Run python benchmarks/adversarial_redteam_suite.py, verify all 12 hostile vectors are blocked, and confirm SECURITY.md documents every rule ID (VE001-VE014 and RT01-RT12).
- Agent C (Hotspot & Docs): Verify examples/sliding_window.py and examples/siem_burst_scorer.py with verievolve.hotspot.scan_repository_hotspots and ensure README.md quickstart commands match CLI flags verbatim.
Phase 2 (Reviewer merge & verification, workspace: inherit, model: pro):
- Merge non-conflicting improvements from Phase 1, then run python .agents/skills/ship-verievolve/scripts/github_ship.py --verify-only to generate BENCHMARK_REPORT.md and verify the SHA-256 audit ledger.
Phase 3 (GitHub Publish):
- Run python .agents/skills/ship-verievolve/scripts/github_ship.py --repo jdishongh3/verievolve --visibility public --tag v1.0.0 and output the Walkthrough evidence report with the live GitHub repository and release URLs.
```
