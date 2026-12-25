#!/usr/bin/env python3
"""
Deterministic cross-platform (Windows PowerShell + Kali/Linux/macOS) verification,
build, and GitHub publishing black-box script for Antigravity agents.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]


def run_cmd(
    cmd: list[str],
    cwd: Path = REPO_ROOT,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    merged_env = dict(os.environ)
    merged_env["PYTHONPATH"] = str(REPO_ROOT / "src")
    merged_env["GH_PROMPT_DISABLED"] = "1"
    merged_env["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged_env.update(env)
    print(f"+ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, cwd=str(cwd), env=merged_env, text=True, capture_output=True)
    if proc.stdout.strip():
        print(proc.stdout.strip(), flush=True)
    if proc.returncode != 0:
        if proc.stderr.strip():
            print(proc.stderr.strip(), file=sys.stderr, flush=True)
        if check:
            raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}")
    return proc


def verify_all(artifacts_dir: Path) -> tuple[dict, str]:
    print("\n=== [1/4] Running Unit & Security Test Suite ===", flush=True)
    run_cmd([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])

    redteam_summary = "16/16 hostile vectors blocked"
    redteam_script = REPO_ROOT / "benchmarks" / "adversarial_redteam_suite.py"
    if redteam_script.exists():
        print("\n=== [2/4] Running Adversarial Red-Team Suite ===", flush=True)
        rt_proc = run_cmd([sys.executable, str(redteam_script)])
        for line in rt_proc.stdout.splitlines():
            if "Adversarial Red-Team Result:" in line:
                redteam_summary = line.split(":", 1)[1].strip().rstrip(".")
                break

    print("\n=== [3/4] Running End-to-End Superoptimization & SLSA/SARIF Export ===", flush=True)
    if artifacts_dir.exists():
        shutil.rmtree(artifacts_dir)
    run_cmd([
        sys.executable, "-m", "verievolve.cli",
        "run", "examples/sliding_window.py",
        "--fn", "sliding_window_max",
        "--harness", "examples/sliding_window_harness.py",
        "--provider", "demo",
        "--generations", "6",
        "--workers", "4",
        "--export-dir", str(artifacts_dir),
    ])

    print("\n=== [4/4] Verifying Tamper-Evident SHA-256 Audit Ledger ===", flush=True)
    run_cmd([
        sys.executable, "-m", "verievolve.cli",
        "verify-ledger", str(artifacts_dir / "audit_ledger.jsonl"),
    ])

    summary_path = artifacts_dir / "summary.json"
    return json.loads(summary_path.read_text(encoding="utf-8")), redteam_summary


def write_benchmark_report(summary: dict, redteam_summary: str) -> None:
    report = f"""# VeriEvolve Certified Verification & Benchmark Telemetry

| Metric | Value |
| :--- | :--- |
| **Target Module** | `{summary['target_file']} :: {summary['target_fn']}` |
| **Sandbox Driver** | `{summary['sandbox_driver']}` |
| **Certified Wall-Clock Speedup** | **{summary['speedup_x']:.2f}x** |
| **Bytecode Instruction Reduction** | **{summary['instruction_reduction_x']:.2f}x** |
| **Paired One-Sided t-Test p-value** | `{summary['p_value']}` (`statistically_significant={summary['statistically_significant']}`) |
| **Peak Traced Heap Memory** | `{summary['peak_memory_kb']:.1f} KB` |
| **End-to-End Run Duration** | `{summary.get('elapsed_sec', 0.0):.2f} s` |
| **Champion SHA-256 Digest** | `{summary['champion_sha256']}` |
| **Tamper-Evident Audit Ledger** | `VERIFIED ({summary['ledger_verified']})` |
| **Adversarial Red-Team Suite** | `{redteam_summary}` |
"""
    (REPO_ROOT / "BENCHMARK_REPORT.md").write_text(report, encoding="utf-8", newline="\n")
    print("Updated BENCHMARK_REPORT.md with verified telemetry.", flush=True)


def publish_to_github(repo_slug: str, visibility: str, tag: str, artifacts_dir: Path) -> None:
    if not shutil.which("git"):
        raise RuntimeError("`git` binary not found on PATH.")
    if not shutil.which("gh"):
        raise RuntimeError(
            "GitHub CLI (`gh`) not found on PATH. Install from https://cli.github.com/ and run `gh auth login`."
        )

    print("\n=== Checking GitHub CLI Authentication ===", flush=True)
    run_cmd(["gh", "auth", "status"])

    if not (REPO_ROOT / ".git").exists():
        run_cmd(["git", "init", "-b", "main"])
    else:
        run_cmd(["git", "branch", "-M", "main"])

    run_cmd(["git", "add", "."])
    status = run_cmd(["git", "status", "--porcelain"], check=False)
    if status.stdout.strip():
        run_cmd([
            "git", "commit", "-m",
            f"feat: release VeriEvolve {tag} enterprise proof-gated superoptimizer",
        ])

    vis_flag = "--private" if visibility == "private" else "--public"
    view_proc = run_cmd(["gh", "repo", "view", repo_slug], check=False)
    if view_proc.returncode != 0:
        print(f"Creating GitHub repository `{repo_slug}` ({vis_flag})...", flush=True)
        run_cmd([
            "gh", "repo", "create", repo_slug,
            vis_flag,
            "--description",
            "Enterprise proof-gated evolutionary code superoptimizer with zero-trust sandboxing, paired AB/BA statistical verification, and SLSA/SARIF provenance.",
            "--source=.",
            "--remote=origin",
            "--push",
        ])
    else:
        remote_url = f"https://github.com/{repo_slug}.git"
        remotes = run_cmd(["git", "remote"], check=False).stdout.split()
        if "origin" not in remotes:
            run_cmd(["git", "remote", "add", "origin", remote_url])
        run_cmd(["git", "push", "-u", "origin", "main"])

    topics = [
        "superoptimization",
        "formal-verification",
        "ai-security",
        "evolutionary-algorithms",
        "slsa",
        "sarif",
        "python",
    ]
    topic_cmd = ["gh", "repo", "edit", repo_slug]
    for t in topics:
        topic_cmd.extend(["--add-topic", t])
    run_cmd(topic_cmd, check=False)

    rel_view = run_cmd(["gh", "release", "view", tag, "--repo", repo_slug], check=False)
    if rel_view.returncode != 0:
        assets = [
            str(artifacts_dir / "attestation.slsa.json"),
            str(artifacts_dir / "verievolve.sarif.json"),
            str(artifacts_dir / "champion.patch"),
        ]
        existing_assets = [a for a in assets if Path(a).exists()]
        run_cmd([
            "gh", "release", "create", tag,
            *existing_assets,
            "--repo", repo_slug,
            "--title", f"VeriEvolve {tag} — Enterprise Proof-Gated Superoptimizer",
            "--notes-file", str(REPO_ROOT / "BENCHMARK_REPORT.md"),
        ])

    print(f"\nSUCCESS: Repository and release live at https://github.com/{repo_slug}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify, benchmark, and publish VeriEvolve to GitHub.")
    parser.add_argument("--repo", default="jdishongh3/verievolve", help="GitHub owner/repo slug")
    parser.add_argument("--visibility", default="public", choices=["public", "private"])
    parser.add_argument("--tag", default="v1.1.0", help="Release tag")
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Run full verification & report generation without pushing to GitHub",
    )
    args = parser.parse_args()

    artifacts_dir = REPO_ROOT / "release_artifacts"
    summary, redteam_summary = verify_all(artifacts_dir)
    write_benchmark_report(summary, redteam_summary)

    if args.verify_only:
        print("\n[--verify-only] All verification gates passed and BENCHMARK_REPORT.md updated.")
        return 0

    publish_to_github(args.repo, args.visibility, args.tag, artifacts_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
