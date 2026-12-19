param(
    [string]$RepoSlug = "jdishongh3/verievolve",
    [string]$Visibility = "--public"
)
$ErrorActionPreference = "Stop"

git init -b main
git add .
git commit -m "feat: initial release of VeriEvolve v1.0.0 enterprise superoptimizer"
gh repo create $RepoSlug $Visibility --source=. --remote=origin --push
Write-Host "Published successfully to https://github.com/$RepoSlug"
