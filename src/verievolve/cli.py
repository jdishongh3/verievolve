from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from dataclasses import replace
from pathlib import Path

from verievolve.attestation import verify_ledger_file
from verievolve.config import load_config
from verievolve.engine import EvolutionEngine
from verievolve.providers import create_default_provider

DEFAULT_TOML_TEMPLATE = """\
[policy]
allowed_imports = ["math", "collections", "itertools", "bisect", "heapq", "array", "operator"]
max_cyclomatic_complexity = 25
max_ast_bloat_ratio = 3.5
max_memory_kb = 65536

[sandbox]
driver = "auto"
require_container = false
timeout_sec = 6.0
memory_limit_mb = 512

[verification]
fuzz_iterations = 24
benchmark_pairs = 11
significance_alpha = 0.05
min_speedup_x = 1.05

[evolution]
generations = 6
num_islands = 2
workers = 4
max_budget_usd = 2.50
"""


def _cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.output)
    if dest.exists() and not args.force:
        print(f"Error: {dest} already exists (pass --force to overwrite).", file=sys.stderr)
        return 1
    dest.write_text(DEFAULT_TOML_TEMPLATE, encoding="utf-8")
    print(f"Wrote enterprise policy config to {dest}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    target_path = Path(args.target)
    if not target_path.exists():
        print(f"Error: target file not found: {target_path}", file=sys.stderr)
        return 1

    cfg = load_config(args.config)
    evo_cfg = cfg.evolution
    if args.generations is not None:
        evo_cfg = replace(evo_cfg, generations=args.generations)
    if args.workers is not None:
        evo_cfg = replace(evo_cfg, workers=args.workers)
    if args.budget_usd is not None:
        evo_cfg = replace(evo_cfg, max_budget_usd=args.budget_usd)
    cfg = replace(cfg, evolution=evo_cfg)

    harness_src = Path(args.harness).read_text(encoding="utf-8") if args.harness else None
    provider = create_default_provider(args.provider)

    engine = EvolutionEngine(
        target_source=target_path.read_text(encoding="utf-8"),
        target_fn=args.fn,
        config=cfg,
        export_dir=args.export_dir,
        target_filename=target_path.name,
        harness_source=harness_src,
        provider=provider,
    )
    summary = engine.run(verbose=not args.quiet)

    if not args.quiet:
        c = summary.champion
        print("\n=== VeriEvolve Certified Champion ===")
        print(
            f"Candidate #{c.candidate_id} | Speedup={c.speedup_x:.2f}x | "
            f"Instructions={c.candidate_instructions:,} ({c.instruction_reduction_x:.2f}x reduction) | "
            f"p={c.p_value:.4g} | PeakMem={c.peak_memory_kb:.1f} KB"
        )
        print(f"Audit Ledger Verified: {summary.ledger_verified}")
        print(f"Artifacts exported to: {summary.artifact_dir}")
    return 0


def _cmd_verify_ledger(args: argparse.Namespace) -> int:
    ok, msg, _ = verify_ledger_file(args.ledger, signing_key=args.signing_key)
    stream = sys.stdout if ok else sys.stderr
    print(msg, file=stream)
    return 0 if ok else 2


def _cmd_inspect(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    if not db_path.exists():
        print(f"Error: database not found: {db_path}", file=sys.stderr)
        return 1
    conn = sqlite3.connect(str(db_path))
    rows = conn.execute(
        "SELECT candidate_id, generation, parent_id, speedup_x, instruction_reduction_x, "
        "p_value, peak_memory_kb, niche_json, model_id "
        "FROM candidates ORDER BY fitness DESC LIMIT 15"
    ).fetchall()
    conn.close()

    print(f"{'ID':>4} {'Gen':>4} {'Parent':>6} {'Speedup':>9} {'InstRed':>9} {'p-val':>9} {'MemKB':>8} {'Niche':<12} {'Model'}")
    print("-" * 86)
    for cid, gen, pid, spd, ire, pval, mem, niche_j, mid in rows:
        p_str = str(pid) if pid is not None else "-"
        niche_s = str(tuple(json.loads(niche_j)))
        print(f"{cid:>4} {gen:>4} {p_str:>6} {spd:>8.2f}x {ire:>8.2f}x {pval:>9.4g} {mem:>8.1f} {niche_s:<12} {mid}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verievolve",
        description="VeriEvolve: Proof-gated evolutionary code superoptimizer with SLSA/SARIF attestation.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create default verievolve.toml policy configuration.")
    p_init.add_argument("-o", "--output", default="verievolve.toml")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_init)

    p_run = sub.add_parser("run", help="Run proof-gated evolutionary superoptimization on a target function.")
    p_run.add_argument("target", help="Path to Python file containing # EVOLVE-BLOCK-START / END.")
    p_run.add_argument("--fn", required=True, help="Target function name inside the mutable block.")
    p_run.add_argument("--harness", help="Optional input-generator & Z3 harness Python file.")
    p_run.add_argument("--config", help="Path to verievolve.toml policy file.")
    p_run.add_argument("--provider", default="auto", choices=["auto", "gemini", "openai", "demo"])
    p_run.add_argument("--generations", type=int, help="Override total mutation proposals.")
    p_run.add_argument("--workers", type=int, help="Override parallel verification workers.")
    p_run.add_argument("--budget-usd", type=float, help="Hard USD spend circuit breaker.")
    p_run.add_argument("--export-dir", default="./verievolve_artifacts", help="Artifact output directory.")
    p_run.add_argument("--quiet", action="store_true")
    p_run.set_defaults(func=_cmd_run)

    p_led = sub.add_parser("verify-ledger", help="Cryptographically verify an audit_ledger.jsonl hash chain.")
    p_led.add_argument("ledger", help="Path to audit_ledger.jsonl.")
    p_led.add_argument("--signing-key", default=None, help="Optional HMAC signing key.")
    p_led.set_defaults(func=_cmd_verify_ledger)

    p_ins = sub.add_parser("inspect", help="Inspect top verified elites from a lineage.db archive.")
    p_ins.add_argument("db", help="Path to lineage.db.")
    p_ins.set_defaults(func=_cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
