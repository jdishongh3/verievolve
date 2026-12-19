#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${1:-jdishongh3/verievolve}"
VISIBILITY="${2:-public}"
TAG="${3:-v1.0.0}"

cd "$(dirname "$0")/.."
echo "=== VeriEvolve x Google Antigravity Autonomous Ship Launcher ==="

if ! command -v gh >/dev/null 2>&1; then
  echo "Error: GitHub CLI ('gh') is not installed. Run 'sudo apt install gh && gh auth login'." >&2
  exit 1
fi
gh auth status

if [[ "${DIRECT_PYTHON_ONLY:-0}" != "1" ]] && command -v agy >/dev/null 2>&1; then
  MISSION="Use the /ship-verievolve skill in .agents/skills/ship-verievolve/SKILL.md to verify all unit tests, run the 12-vector adversarial red-team suite, generate BENCHMARK_REPORT.md and SLSA/SARIF artifacts, and publish the repository and ${TAG} release to https://github.com/${REPO_SLUG} as ${VISIBILITY}."
  echo "Launching Antigravity CLI (agy) autonomous agent..."
  agy --mode auto --effort high -p "$MISSION"
else
  echo "Executing deterministic black-box verification & GitHub ship pipeline directly via Python..."
  python3 .agents/skills/ship-verievolve/scripts/github_ship.py --repo "$REPO_SLUG" --visibility "$VISIBILITY" --tag "$TAG"
fi
