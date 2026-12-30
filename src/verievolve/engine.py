from __future__ import annotations

import json
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from verievolve.archive import CandidateRecord, LineageArchive, sha256_text
from verievolve.attestation import (
    AuditLedger,
    atomic_write_text,
    export_sarif_report,
    export_slsa_provenance,
    verify_ledger_file,
)
from verievolve.config import VeriEvolveConfig
from verievolve.patcher import (
    PatchApplicationError,
    apply_bounded_diffs,
    generate_unified_git_patch,
)
from verievolve.providers import (
    DeterministicDemoProvider,
    MutationProvider,
    build_mutation_prompt,
    create_default_provider,
)
from verievolve.verifier import EvalOutcome, VerificationCascade


@dataclass(frozen=True)
class EvolutionSummary:
    target_file: str
    target_fn: str
    sandbox_driver: str
    total_proposals: int
    verified_count: int
    rejected_count: int
    total_cost_usd: float
    champion: CandidateRecord
    ledger_verified: bool
    artifact_dir: Path
    elapsed_sec: float = 0.0
    cache_hits: int = 0


class EvolutionEngine:
    def __init__(
        self,
        target_source: str,
        target_fn: str,
        config: VeriEvolveConfig,
        export_dir: str | Path,
        target_filename: str = "target.py",
        harness_source: str | None = None,
        provider: MutationProvider | None = None,
    ) -> None:
        self.target_source = target_source
        self.target_fn = target_fn
        self.config = config
        self.export_dir = Path(export_dir)
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.target_filename = target_filename
        self.harness_source = harness_source
        self.provider = provider or create_default_provider("auto")

        self.cascade = VerificationCascade(
            baseline_source=target_source,
            target_fn=target_fn,
            config=config,
            harness_source=harness_source,
        )
        self.archive = LineageArchive(
            db_path=self.export_dir / "lineage.db",
            num_islands=config.evolution.num_islands,
        )
        self.ledger = AuditLedger(self.export_dir / "audit_ledger.jsonl")
        self._eval_cache: dict[str, EvalOutcome] = {}
        self._eval_inflight: dict[str, threading.Event] = {}
        self._eval_cache_lock = threading.Lock()

    def _evaluate_cached(self, candidate_src: str) -> tuple[EvalOutcome, bool]:
        """Single-flight SHA-256 deduplicated evaluation cache across concurrent workers."""
        digest = sha256_text(candidate_src)
        while True:
            with self._eval_cache_lock:
                cached = self._eval_cache.get(digest)
                if cached is not None:
                    return cached, True
                wait_ev = self._eval_inflight.get(digest)
                if wait_ev is None:
                    own_ev = threading.Event()
                    self._eval_inflight[digest] = own_ev
                    break
            wait_ev.wait()

        try:
            outcome = self.cascade.evaluate(candidate_src)
        except BaseException:
            with self._eval_cache_lock:
                self._eval_inflight.pop(digest, None)
                own_ev.set()
            raise

        with self._eval_cache_lock:
            self._eval_cache[digest] = outcome
            self._eval_inflight.pop(digest, None)
            own_ev.set()
        return outcome, False

    def _propose_and_verify_single(
        self,
        step_id: int,
        island_id: int,
        seed_rec: CandidateRecord,
        recent_rejections: list[str],
    ) -> dict[str, Any]:
        if isinstance(self.provider, DeterministicDemoProvider):
            all_elites = self.archive.snapshot_all_elites()
            if step_id % len(DeterministicDemoProvider.PATCHES) == 0 and len(all_elites) > 1:
                parent = next((c for c in all_elites if "max(values[i" in c.source), seed_rec)
            else:
                parent = seed_rec
            inspirations = [c for c in all_elites if c.candidate_id != parent.candidate_id][:2]
        else:
            parent, inspirations = self.archive.sample_parent_and_inspirations(island_id)

        prompt = build_mutation_prompt(
            target_fn=self.target_fn,
            parent=parent,
            inspirations=inspirations,
            allowed_imports=self.config.policy.allowed_imports,
            recent_rejections=recent_rejections,
        )
        try:
            proposal = self.provider.propose(prompt, step_id)
        except Exception as exc:  # noqa: BLE001 — isolate arbitrary third-party SDK/provider failures
            return {
                "step_id": step_id,
                "island_id": island_id,
                "parent_id": parent.candidate_id,
                "proposal": None,
                "provider_error": str(exc),
                "patch_error": None,
                "candidate_src": None,
                "outcome": None,
                "cache_hit": False,
            }

        try:
            candidate_src = apply_bounded_diffs(parent.source, proposal.raw_diff)
        except PatchApplicationError as exc:
            return {
                "step_id": step_id,
                "island_id": island_id,
                "parent_id": parent.candidate_id,
                "proposal": proposal,
                "provider_error": None,
                "patch_error": str(exc),
                "candidate_src": None,
                "outcome": None,
                "cache_hit": False,
            }

        outcome, cache_hit = self._evaluate_cached(candidate_src)
        return {
            "step_id": step_id,
            "island_id": island_id,
            "parent_id": parent.candidate_id,
            "proposal": proposal,
            "provider_error": None,
            "patch_error": None,
            "candidate_src": candidate_src,
            "outcome": outcome,
            "cache_hit": cache_hit,
        }

    def run(self, verbose: bool = True) -> EvolutionSummary:
        try:
            return self._run_impl(verbose=verbose)
        finally:
            self.archive.close()

    def _run_impl(self, verbose: bool = True) -> EvolutionSummary:
        t_start = time.perf_counter()
        seed_outcome = self.cascade.evaluate(self.target_source)
        if not seed_outcome.ok:
            raise RuntimeError(
                f"Baseline program failed initial verification ({seed_outcome.stage}): {seed_outcome.reason}"
            )

        seed_rec = self.archive.register_seed(self.target_source, seed_outcome)
        with self._eval_cache_lock:
            self._eval_cache[seed_rec.source_sha256] = seed_outcome

        self.ledger.record_event(
            "SEED_REGISTERED",
            {
                "candidate_id": seed_rec.candidate_id,
                "sha256": seed_rec.source_sha256,
                "baseline_median_ns": seed_outcome.baseline_median_ns,
                "baseline_instructions": seed_outcome.baseline_instructions,
                "sandbox_driver": seed_outcome.sandbox_driver,
            },
        )

        if verbose:
            print(
                f"[Seed | {seed_outcome.sandbox_driver}] "
                f"median={seed_outcome.candidate_median_ns / 1e6:.3f} ms | "
                f"instructions={seed_outcome.candidate_instructions:,} | "
                f"mem={seed_outcome.peak_memory_kb:.1f} KB | niche={seed_rec.niche}"
            )

        total_gens = self.config.evolution.generations
        max_workers = max(1, min(self.config.evolution.workers, max(1, total_gens)))
        spent_usd = 0.0
        verified_count = 0
        cache_hits = 0
        rejected_events: list[dict[str, Any]] = []
        recent_rejections: list[str] = []
        stagnant_steps = 0
        best_fitness = seed_rec.fitness
        is_demo = isinstance(self.provider, DeterministicDemoProvider)
        demo_cycle = len(DeterministicDemoProvider.PATCHES)

        step_cursor = 1
        completed_steps: set[int] = set()
        in_flight: dict[Future[dict[str, Any]], int] = {}

        def _can_submit_next() -> bool:
            if step_cursor > total_gens:
                return False
            if spent_usd >= self.config.evolution.max_budget_usd:
                return False
            if stagnant_steps >= self.config.evolution.plateau_patience:
                return False
            # Demo step 6 mutates step 3's intermediate elite; wait until step 3 completes.
            return not (
                is_demo
                and step_cursor % demo_cycle == 0
                and (step_cursor - 3) not in completed_steps
            )

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            while step_cursor <= total_gens or in_flight:
                while len(in_flight) < max_workers and _can_submit_next():
                    s_id = step_cursor
                    step_cursor += 1
                    isl = s_id % self.config.evolution.num_islands
                    fut = pool.submit(
                        self._propose_and_verify_single,
                        s_id,
                        isl,
                        seed_rec,
                        recent_rejections[-8:],
                    )
                    in_flight[fut] = s_id

                if not in_flight:
                    if verbose and spent_usd >= self.config.evolution.max_budget_usd:
                        print(f"[Circuit Breaker] Reached USD budget cap (${spent_usd:.4f}).")
                    elif verbose and stagnant_steps >= self.config.evolution.plateau_patience:
                        print(f"[Circuit Breaker] Plateau patience ({stagnant_steps}) reached.")
                    break

                done_futs, _ = wait(in_flight.keys(), return_when=FIRST_COMPLETED)
                done_results = [f.result() for f in done_futs]
                for f in done_futs:
                    del in_flight[f]
                done_results.sort(key=lambda r: r["step_id"])

                for res in done_results:
                    s_id = res["step_id"]
                    isl = res["island_id"]
                    completed_steps.add(s_id)

                    if res["provider_error"]:
                        rej = {
                            "generation": s_id,
                            "stage": "provider_request",
                            "rule_id": "VE_PROVIDER_ERROR",
                            "reason": res["provider_error"],
                            "model_id": "provider",
                        }
                        rejected_events.append(rej)
                        recent_rejections.append(f"ProviderError: {res['provider_error']}")
                        self.ledger.record_event("PROVIDER_ERROR", rej)
                        stagnant_steps += 1
                        if verbose:
                            print(f"[Gen {s_id}] PROVIDER ERROR: {res['provider_error']}")
                        continue

                    prop = res["proposal"]
                    spent_usd += prop.estimated_cost_usd
                    if res["cache_hit"]:
                        cache_hits += 1

                    if res["patch_error"]:
                        rej = {
                            "generation": s_id,
                            "stage": "patch_apply",
                            "rule_id": "VE000_PATCH_MISMATCH",
                            "reason": res["patch_error"],
                            "model_id": prop.model_id,
                        }
                        rejected_events.append(rej)
                        recent_rejections.append(f"PatchError: {res['patch_error']}")
                        self.ledger.record_event("CANDIDATE_REJECTED", rej)
                        stagnant_steps += 1
                        if verbose:
                            print(f"[Gen {s_id} | {prop.model_id}] REJECTED (patch_apply): {res['patch_error']}")
                        continue

                    outcome = res["outcome"]
                    if not outcome.ok:
                        rej = {
                            "generation": s_id,
                            "stage": outcome.stage,
                            "rule_id": outcome.rule_id,
                            "reason": outcome.reason,
                            "model_id": prop.model_id,
                            "cache_hit": res["cache_hit"],
                        }
                        rejected_events.append(rej)
                        recent_rejections.append(f"{outcome.rule_id}: {outcome.reason}")
                        self.ledger.record_event("CANDIDATE_REJECTED", rej)
                        stagnant_steps += 1
                        if verbose:
                            print(
                                f"[Gen {s_id} | {prop.model_id}] REJECTED "
                                f"({outcome.stage} / {outcome.rule_id}): {outcome.reason}"
                            )
                        continue

                    verified_count += 1
                    is_elite, rec = self.archive.insert_verified(
                        island_id=isl,
                        generation=s_id,
                        parent_id=res["parent_id"],
                        source=res["candidate_src"],
                        outcome=outcome,
                        model_id=prop.model_id,
                    )
                    self.ledger.record_event(
                        "CANDIDATE_VERIFIED",
                        {
                            "candidate_id": rec.candidate_id,
                            "generation": s_id,
                            "parent_id": rec.parent_id,
                            "sha256": rec.source_sha256,
                            "speedup_x": rec.speedup_x,
                            "instruction_reduction_x": rec.instruction_reduction_x,
                            "p_value": rec.p_value,
                            "statistically_significant": rec.statistically_significant,
                            "peak_memory_kb": rec.peak_memory_kb,
                            "niche": list(rec.niche),
                            "promoted_elite": is_elite,
                            "cache_hit": res["cache_hit"],
                        },
                    )
                    if rec.fitness > best_fitness:
                        best_fitness = rec.fitness
                        stagnant_steps = 0
                    else:
                        stagnant_steps += 1

                    if verbose:
                        badge = "NEW ELITE" if is_elite else "verified"
                        sig_tag = "SIG" if rec.statistically_significant else "ns"
                        cache_tag = " [cached]" if res["cache_hit"] else ""
                        print(
                            f"[Gen {s_id} | {prop.model_id}] {badge}{cache_tag} niche={rec.niche} | "
                            f"speedup={rec.speedup_x:.2f}x (p={rec.p_value:.4g}, {sig_tag}) | "
                            f"inst={rec.candidate_instructions:,} ({rec.instruction_reduction_x:.2f}x) | "
                            f"mem={rec.peak_memory_kb:.1f} KB"
                        )

                    if s_id % self.config.evolution.migration_interval == 0:
                        self.archive.migrate_ring()

        champ = self.archive.champion()
        pareto = self.archive.pareto_frontier()
        elapsed_sec = round(time.perf_counter() - t_start, 4)

        last_evt = self.ledger.record_event(
            "RUN_COMPLETED",
            {
                "champion_id": champ.candidate_id,
                "champion_sha256": champ.source_sha256,
                "speedup_x": champ.speedup_x,
                "p_value": champ.p_value,
                "verified_count": verified_count,
                "rejected_count": len(rejected_events),
                "cache_hits": cache_hits,
                "elapsed_sec": elapsed_sec,
                "total_cost_usd": round(spent_usd, 6),
            },
        )

        # Write enterprise deliverable bundle atomically
        atomic_write_text(self.export_dir / "champion.py", champ.source)
        git_patch = generate_unified_git_patch(self.target_source, champ.source, self.target_filename)
        atomic_write_text(self.export_dir / "champion.patch", git_patch)

        export_slsa_provenance(
            output_path=self.export_dir / "attestation.slsa.json",
            target_filename=self.target_filename,
            seed_source=self.target_source,
            champion=champ,
            sandbox_driver=seed_outcome.sandbox_driver,
            ledger_head_hash=str(last_evt["entry_hash"]),
        )
        export_sarif_report(
            output_path=self.export_dir / "verievolve.sarif.json",
            target_filename=self.target_filename,
            rejected_events=rejected_events,
            champion=champ,
        )

        ledger_ok, _, _ = verify_ledger_file(self.export_dir / "audit_ledger.jsonl")
        summary_json = {
            "target_file": self.target_filename,
            "target_fn": self.target_fn,
            "sandbox_driver": seed_outcome.sandbox_driver,
            "champion_id": champ.candidate_id,
            "champion_sha256": champ.source_sha256,
            "speedup_x": champ.speedup_x,
            "instruction_reduction_x": champ.instruction_reduction_x,
            "p_value": champ.p_value,
            "statistically_significant": champ.statistically_significant,
            "peak_memory_kb": champ.peak_memory_kb,
            "verified_count": verified_count,
            "rejected_count": len(rejected_events),
            "cache_hits": cache_hits,
            "elapsed_sec": elapsed_sec,
            "total_cost_usd": round(spent_usd, 6),
            "ledger_verified": ledger_ok,
            "pareto_frontier_ids": [c.candidate_id for c in pareto],
        }
        atomic_write_text(
            self.export_dir / "summary.json",
            json.dumps(summary_json, indent=2, allow_nan=False) + "\n",
        )

        return EvolutionSummary(
            target_file=self.target_filename,
            target_fn=self.target_fn,
            sandbox_driver=seed_outcome.sandbox_driver,
            total_proposals=verified_count + len(rejected_events),
            verified_count=verified_count,
            rejected_count=len(rejected_events),
            total_cost_usd=round(spent_usd, 6),
            champion=champ,
            ledger_verified=ledger_ok,
            artifact_dir=self.export_dir,
            elapsed_sec=elapsed_sec,
            cache_hits=cache_hits,
        )
