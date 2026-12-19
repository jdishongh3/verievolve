---
trigger: model_decision
description: "Apply whenever running shell commands, virtual environments, git commits, or GitHub CLI (`gh`) publishing on Windows PowerShell or Kali/Linux."
---

# Cross-Platform Shell & GitHub CLI (`gh`) Execution Rules

1. **Detect Active OS:** Check whether the active shell is Windows PowerShell (`$env:OS -eq 'Windows_NT'`) or POSIX Bash (`uname -s`) before invoking virtual-environment binaries.
2. **Black-Box Release Script:** Use `python .agents/skills/ship-verievolve/scripts/github_ship.py` for deterministic verification, `BENCHMARK_REPORT.md` generation, Git initialization, `gh repo create`, topic configuration, and GitHub Release publishing with SLSA/SARIF assets.
