param(
    [string]$RepoSlug = "jdishongh3/verievolve",
    [ValidateSet("public", "private")][string]$Visibility = "public",
    [string]$Tag = "v1.1.0",
    [switch]$DirectPythonOnly
)
$ErrorActionPreference = "Stop"

Set-Location (Split-Path -Parent $PSScriptRoot)
Write-Host "=== VeriEvolve x Google Antigravity Autonomous Ship Launcher ===" -ForegroundColor Cyan

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "GitHub CLI ('gh') is required. Install via 'winget install --id GitHub.cli' and run 'gh auth login'."
}
gh auth status

if ((-not $DirectPythonOnly) -and (Get-Command agy -ErrorAction SilentlyContinue)) {
    $Mission = "Use the /ship-verievolve skill in .agents/skills/ship-verievolve/SKILL.md to verify all unit tests, run the 12-vector adversarial red-team suite, generate BENCHMARK_REPORT.md and SLSA/SARIF artifacts, and publish the repository and $Tag release to https://github.com/$RepoSlug as $Visibility."
    Write-Host "Launching Antigravity CLI (agy) autonomous agent..." -ForegroundColor Green
    agy --mode auto --effort high -p $Mission
} else {
    Write-Host "Executing deterministic black-box verification & GitHub ship pipeline directly via Python..." -ForegroundColor Yellow
    python .\.agents\skills\ship-verievolve\scripts\github_ship.py --repo $RepoSlug --visibility $Visibility --tag $Tag
}
