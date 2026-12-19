#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${1:-jdishongh3/verievolve}"
VISIBILITY="${2:---public}"

git init -b main
git add .
git commit -m "feat: initial release of VeriEvolve v1.0.0 enterprise superoptimizer"
gh repo create "$REPO_SLUG" "$VISIBILITY" --source=. --remote=origin --push
echo "Published successfully to https://github.com/$REPO_SLUG"
