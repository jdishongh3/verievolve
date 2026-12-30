from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import sys
from dataclasses import asdict, replace
from pathlib import Path

from verievolve.attestation import verify_ledger_file
from verievolve.config import load_config
from verievolve.engine import EvolutionEngine
from verievolve.hotspot import scan_repository_hotspots, wrap_function_with_evolve_block
from verievolve.providers import create_default_provider
from verievolve.version import __version__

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
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(DEFAULT_TOML_TEMPLATE, encoding="utf-8")
    print(f"Wrote enterprise policy config to {dest}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    target_path = Path(args.target)
    if not target_path.is_file():
        print(f"Error: target file not found: {target_path}", file=sys.stderr)
        return 1
    if args.config and not Path(args.config).is_file():
        print(f"Error: config file not found: {args.config}", file=sys.stderr)
        return 1

    cfg = load_config(args.config)
    evo_cfg = cfg.evolution
    if args.generations is not None:
        evo_cfg = replace(evo_cfg, generations=args.generations)
    if args.workers is not None:
        evo_cfg = replace(evo_cfg, workers=args.workers)
    if args.budget_usd is not None:
        evo_cfg = replace(evo_cfg, max_budget_usd=args.budget_usd)

    sbx_cfg = cfg.sandbox
    if args.driver is not None:
        sbx_cfg = replace(sbx_cfg, driver=args.driver)
    if args.timeout is not None:
        sbx_cfg = replace(sbx_cfg, timeout_sec=args.timeout)

    cfg = replace(cfg, evolution=evo_cfg, sandbox=sbx_cfg)

    harness_src: str | None = None
    if args.harness:
        harness_path = Path(args.harness)
        if not harness_path.is_file():
            print(f"Error: harness file not found: {harness_path}", file=sys.stderr)
            return 1
        harness_src = harness_path.read_text(encoding="utf-8")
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
    summary = engine.run(verbose=not (args.quiet or args.json))

    if args.json:
        c = summary.champion
        print(json.dumps({
            "target_file": summary.target_file,
            "target_fn": summary.target_fn,
            "sandbox_driver": summary.sandbox_driver,
            "champion_id": c.candidate_id,
            "speedup_x": c.speedup_x,
            "instruction_reduction_x": c.instruction_reduction_x,
            "p_value": c.p_value,
            "statistically_significant": c.statistically_significant,
            "peak_memory_kb": c.peak_memory_kb,
            "verified_count": summary.verified_count,
            "rejected_count": summary.rejected_count,
            "cache_hits": summary.cache_hits,
            "elapsed_sec": summary.elapsed_sec,
            "ledger_verified": summary.ledger_verified,
            "artifact_dir": str(summary.artifact_dir),
        }, indent=2, allow_nan=False))
    elif not args.quiet:
        c = summary.champion
        print("\n=== VeriEvolve Certified Champion ===")
        print(
            f"Candidate #{c.candidate_id} | Speedup={c.speedup_x:.2f}x | "
            f"Instructions={c.candidate_instructions:,} ({c.instruction_reduction_x:.2f}x reduction) | "
            f"p={c.p_value:.4g} | PeakMem={c.peak_memory_kb:.1f} KB"
        )
        print(
            f"Audit Ledger Verified: {summary.ledger_verified} | "
            f"Elapsed: {summary.elapsed_sec:.2f}s | Cache Hits: {summary.cache_hits}"
        )
        print(f"Artifacts exported to: {summary.artifact_dir}")
    return 0


def _cmd_verify_ledger(args: argparse.Namespace) -> int:
    ok, msg, count = verify_ledger_file(args.ledger, signing_key=args.signing_key)
    if args.json:
        print(json.dumps({"ok": ok, "entries": count, "message": msg}, allow_nan=False))
    else:
        stream = sys.stdout if ok else sys.stderr
        print(msg, file=stream)
    return 0 if ok else 2


def _cmd_inspect(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    if not db_path.is_file():
        print(f"Error: database not found: {db_path}", file=sys.stderr)
        return 1
    if args.limit < 1:
        print("Error: --limit must be >= 1.", file=sys.stderr)
        return 1
    try:
        with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
            rows = conn.execute(
                "SELECT candidate_id, generation, parent_id, speedup_x, instruction_reduction_x, "
                "p_value, peak_memory_kb, niche_json, model_id "
                "FROM candidates ORDER BY fitness DESC LIMIT ?",
                (args.limit,),
            ).fetchall()
    except sqlite3.Error as exc:
        print(f"Error: failed to read archive {db_path}: {exc}", file=sys.stderr)
        return 1

    if args.json:
        payload = [
            {
                "candidate_id": cid,
                "generation": gen,
                "parent_id": pid,
                "speedup_x": spd,
                "instruction_reduction_x": ire,
                "p_value": pval,
                "peak_memory_kb": mem,
                "niche": json.loads(niche_j),
                "model_id": mid,
            }
            for cid, gen, pid, spd, ire, pval, mem, niche_j, mid in rows
        ]
        print(json.dumps(payload, indent=2, allow_nan=False))
        return 0

    print(
        f"{'ID':>4} {'Gen':>4} {'Parent':>6} {'Speedup':>9} {'InstRed':>9} "
        f"{'p-val':>9} {'MemKB':>8} {'Niche':<12} {'Model'}"
    )
    print("-" * 86)
    for cid, gen, pid, spd, ire, pval, mem, niche_j, mid in rows:
        p_str = str(pid) if pid is not None else "-"
        niche_s = str(tuple(json.loads(niche_j)))
        print(f"{cid:>4} {gen:>4} {p_str:>6} {spd:>8.2f}x {ire:>8.2f}x {pval:>9.4g} {mem:>8.1f} {niche_s:<12} {mid}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"Error: scan path not found: {target}", file=sys.stderr)
        return 1
    if args.limit < 1:
        print("Error: --limit must be >= 1.", file=sys.stderr)
        return 1

    hotspots = scan_repository_hotspots(
        target,
        min_loop_depth=args.min_loop_depth,
        skip_fenced=args.skip_fenced,
    )

    if args.wrap_fn:
        if not target.is_file():
            print("Error: --wrap-fn requires a single Python file path.", file=sys.stderr)
            return 1
        original = target.read_text(encoding="utf-8")
        try:
            wrapped = wrap_function_with_evolve_block(original, args.wrap_fn)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        target.write_text(wrapped, encoding="utf-8")
        print(f"Wrapped `{args.wrap_fn}` in {target} with # EVOLVE-BLOCK markers.")
        return 0

    if args.json:
        print(json.dumps([asdict(h) for h in hotspots], indent=2, allow_nan=False))
        return 0

    if not hotspots:
        print(f"No hotspots found with loop depth >= {args.min_loop_depth} in {target}.")
        return 0

    print(f"{'Depth':>5} {'AST':>6} {'Lines':>11} {'Function':<28} {'File'}")
    print("-" * 86)
    for h in hotspots[: args.limit]:
        span = f"{h.start_line}-{h.end_line}"
        print(f"{h.loop_depth:>5} {h.ast_nodes:>6} {span:>11} {h.function_name:<28} {h.file_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verievolve",
        description="VeriEvolve: Proof-gated evolutionary code superoptimizer with SLSA/SARIF attestation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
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
    p_run.add_argument("--driver", choices=["auto", "container", "subprocess"], help="Override sandbox driver.")
    p_run.add_argument("--timeout", type=float, help="Override per-candidate sandbox timeout (seconds).")
    p_run.add_argument("--generations", type=int, help="Override total mutation proposals.")
    p_run.add_argument("--workers", type=int, help="Override parallel verification workers.")
    p_run.add_argument("--budget-usd", type=float, help="Hard USD spend circuit breaker.")
    p_run.add_argument("--export-dir", default="./verievolve_artifacts", help="Artifact output directory.")
    p_run.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary.")
    p_run.add_argument("--quiet", action="store_true")
    p_run.set_defaults(func=_cmd_run)

    p_led = sub.add_parser("verify-ledger", help="Cryptographically verify an audit_ledger.jsonl hash chain.")
    p_led.add_argument("ledger", help="Path to audit_ledger.jsonl.")
    p_led.add_argument("--signing-key", default=None, help="Optional HMAC signing key.")
    p_led.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    p_led.set_defaults(func=_cmd_verify_ledger)

    p_ins = sub.add_parser("inspect", help="Inspect top verified elites from a lineage.db archive.")
    p_ins.add_argument("db", help="Path to lineage.db.")
    p_ins.add_argument("--limit", type=int, default=15, help="Maximum leaderboard entries to show.")
    p_ins.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    p_ins.set_defaults(func=_cmd_inspect)

    p_scan = sub.add_parser("scan", help="Scan Python files for nested-loop optimization hotspots.")
    p_scan.add_argument("path", nargs="?", default=".", help="File or directory to scan.")
    p_scan.add_argument("--min-loop-depth", type=int, default=2, help="Minimum nested loop depth.")
    p_scan.add_argument("--skip-fenced", action="store_true", help="Skip files already containing EVOLVE-BLOCK.")
    p_scan.add_argument("--wrap-fn", default=None, help="Wrap specified function in EVOLVE-BLOCK fences.")
    p_scan.add_argument("--limit", type=int, default=20, help="Maximum hotspots to display.")
    p_scan.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    p_scan.set_defaults(func=_cmd_scan)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
