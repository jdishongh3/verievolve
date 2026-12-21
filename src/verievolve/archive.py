from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path

from verievolve.verifier import EvalOutcome


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CandidateRecord:
    candidate_id: int
    island_id: int
    generation: int
    parent_id: int | None
    source: str
    source_sha256: str
    fitness: float
    speedup_x: float
    instruction_reduction_x: float
    candidate_median_ns: int
    candidate_instructions: int
    peak_memory_kb: float
    p_value: float
    statistically_significant: bool
    ast_nodes: int
    cyclomatic_complexity: int
    niche: tuple[int, int, int]
    model_id: str


class LineageArchive:
    """Thread-safe SQLite WAL persistent lineage DAG, 3D MAP-Elites grid, and Pareto archive."""

    def __init__(self, db_path: str | Path, num_islands: int = 2, seed: int = 42) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.num_islands = max(1, num_islands)
        self._rng = random.Random(seed)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()
        self.islands: list[dict[tuple[int, int, int], CandidateRecord]] = [
            {} for _ in range(self.num_islands)
        ]

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS candidates (
                candidate_id INTEGER PRIMARY KEY AUTOINCREMENT,
                island_id INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                parent_id INTEGER,
                source TEXT NOT NULL,
                source_sha256 TEXT NOT NULL,
                fitness REAL NOT NULL,
                speedup_x REAL NOT NULL,
                instruction_reduction_x REAL NOT NULL,
                candidate_median_ns INTEGER NOT NULL,
                candidate_instructions INTEGER NOT NULL,
                peak_memory_kb REAL NOT NULL,
                p_value REAL NOT NULL,
                statistically_significant INTEGER NOT NULL,
                ast_nodes INTEGER NOT NULL,
                cyclomatic_complexity INTEGER NOT NULL,
                niche_json TEXT NOT NULL,
                model_id TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    @staticmethod
    def compute_fitness(outcome: EvalOutcome) -> float:
        """
        Computes composite evolutionary fitness anchored on wall-clock speedup.
        Caps the bytecode instruction-reduction bonus relative to wall-clock speedup
        so C-builtin offloading (low Python opcodes, high C time) cannot outscore
        genuinely faster asymptotic algorithms.
        """
        if outcome.candidate_instructions > 0 and outcome.baseline_instructions > 0:
            effective_inst = min(outcome.instruction_reduction_x, outcome.speedup_x * 1.25)
            return round(0.85 * outcome.speedup_x + 0.15 * effective_inst, 5)
        return round(outcome.speedup_x, 5)

    def register_seed(self, seed_source: str, outcome: EvalOutcome) -> CandidateRecord:
        with self._lock:
            digest = sha256_text(seed_source)
            cur = self._conn.execute(
                """
                INSERT INTO candidates (
                    island_id, generation, parent_id, source, source_sha256,
                    fitness, speedup_x, instruction_reduction_x,
                    candidate_median_ns, candidate_instructions, peak_memory_kb,
                    p_value, statistically_significant, ast_nodes,
                    cyclomatic_complexity, niche_json, model_id
                ) VALUES (?, 0, NULL, ?, ?, 1.0, 1.0, 1.0, ?, ?, ?, 0.5, 1, ?, ?, ?, 'seed')
                """,
                (
                    0,
                    seed_source,
                    digest,
                    outcome.candidate_median_ns,
                    outcome.candidate_instructions,
                    outcome.peak_memory_kb,
                    outcome.ast_nodes,
                    outcome.cyclomatic_complexity,
                    json.dumps(list(outcome.niche)),
                ),
            )
            self._conn.commit()
            assert cur.lastrowid is not None
            cid = int(cur.lastrowid)
            rec = CandidateRecord(
                candidate_id=cid,
                island_id=0,
                generation=0,
                parent_id=None,
                source=seed_source,
                source_sha256=digest,
                fitness=1.0,
                speedup_x=1.0,
                instruction_reduction_x=1.0,
                candidate_median_ns=outcome.candidate_median_ns,
                candidate_instructions=outcome.candidate_instructions,
                peak_memory_kb=outcome.peak_memory_kb,
                p_value=0.5,
                statistically_significant=True,
                ast_nodes=outcome.ast_nodes,
                cyclomatic_complexity=outcome.cyclomatic_complexity,
                niche=outcome.niche,
                model_id="seed",
            )
            for idx in range(self.num_islands):
                self.islands[idx][outcome.niche] = rec
            return rec

    def insert_verified(
        self,
        island_id: int,
        generation: int,
        parent_id: int,
        source: str,
        outcome: EvalOutcome,
        model_id: str,
    ) -> tuple[bool, CandidateRecord]:
        fitness = self.compute_fitness(outcome)
        digest = sha256_text(source)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO candidates (
                    island_id, generation, parent_id, source, source_sha256,
                    fitness, speedup_x, instruction_reduction_x,
                    candidate_median_ns, candidate_instructions, peak_memory_kb,
                    p_value, statistically_significant, ast_nodes,
                    cyclomatic_complexity, niche_json, model_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    island_id,
                    generation,
                    parent_id,
                    source,
                    digest,
                    fitness,
                    outcome.speedup_x,
                    outcome.instruction_reduction_x,
                    outcome.candidate_median_ns,
                    outcome.candidate_instructions,
                    outcome.peak_memory_kb,
                    outcome.p_value,
                    int(outcome.statistically_significant),
                    outcome.ast_nodes,
                    outcome.cyclomatic_complexity,
                    json.dumps(list(outcome.niche)),
                    model_id,
                ),
            )
            self._conn.commit()
            assert cur.lastrowid is not None
            cid = int(cur.lastrowid)
            rec = CandidateRecord(
                candidate_id=cid,
                island_id=island_id,
                generation=generation,
                parent_id=parent_id,
                source=source,
                source_sha256=digest,
                fitness=fitness,
                speedup_x=outcome.speedup_x,
                instruction_reduction_x=outcome.instruction_reduction_x,
                candidate_median_ns=outcome.candidate_median_ns,
                candidate_instructions=outcome.candidate_instructions,
                peak_memory_kb=outcome.peak_memory_kb,
                p_value=outcome.p_value,
                statistically_significant=outcome.statistically_significant,
                ast_nodes=outcome.ast_nodes,
                cyclomatic_complexity=outcome.cyclomatic_complexity,
                niche=outcome.niche,
                model_id=model_id,
            )

            grid = self.islands[island_id]
            incumbent = grid.get(outcome.niche)
            if incumbent is None or rec.fitness > incumbent.fitness:
                grid[outcome.niche] = rec
                return True, rec
            return False, rec

    def sample_parent_and_inspirations(
        self, island_id: int, k_inspirations: int = 2
    ) -> tuple[CandidateRecord, list[CandidateRecord]]:
        with self._lock:
            elites = list(self.islands[island_id].values())
            weights = [max(c.fitness, 0.05) for c in elites]
            parent = self._rng.choices(elites, weights=weights, k=1)[0]
            diverse = [c for c in elites if c.niche != parent.niche]
            inspirations = self._rng.sample(diverse, k=min(k_inspirations, len(diverse)))
            return parent, inspirations

    def migrate_ring(self) -> None:
        with self._lock:
            if self.num_islands < 2:
                return
            leaders = [max(g.values(), key=lambda c: c.fitness) for g in self.islands if g]
            for idx, migrant in enumerate(leaders):
                target_grid = self.islands[(idx + 1) % self.num_islands]
                incumbent = target_grid.get(migrant.niche)
                if incumbent is None or migrant.fitness > incumbent.fitness:
                    target_grid[migrant.niche] = migrant

    def champion(self) -> CandidateRecord:
        with self._lock:
            all_elites = [c for g in self.islands for c in g.values()]
            sig_elites = [c for c in all_elites if c.statistically_significant and c.candidate_id != 1]
            pool = sig_elites if sig_elites else all_elites
            return max(pool, key=lambda c: c.fitness)

    def pareto_frontier(self) -> list[CandidateRecord]:
        """Returns non-dominated verified candidates minimizing (median_ns, peak_memory_kb, ast_nodes)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT candidate_id, island_id, generation, parent_id, source, source_sha256, "
                "fitness, speedup_x, instruction_reduction_x, candidate_median_ns, "
                "candidate_instructions, peak_memory_kb, p_value, statistically_significant, "
                "ast_nodes, cyclomatic_complexity, niche_json, model_id FROM candidates"
            ).fetchall()

        records = [
            CandidateRecord(
                candidate_id=r[0],
                island_id=r[1],
                generation=r[2],
                parent_id=r[3],
                source=r[4],
                source_sha256=r[5],
                fitness=r[6],
                speedup_x=r[7],
                instruction_reduction_x=r[8],
                candidate_median_ns=r[9],
                candidate_instructions=r[10],
                peak_memory_kb=r[11],
                p_value=r[12],
                statistically_significant=bool(r[13]),
                ast_nodes=r[14],
                cyclomatic_complexity=r[15],
                niche=tuple(json.loads(r[16])),
                model_id=r[17],
            )
            for r in rows
        ]

        frontier: list[CandidateRecord] = []
        for cand in records:
            dominated = False
            for other in records:
                if other.candidate_id == cand.candidate_id:
                    continue
                no_worse = (
                    other.candidate_median_ns <= cand.candidate_median_ns
                    and other.peak_memory_kb <= cand.peak_memory_kb
                    and other.ast_nodes <= cand.ast_nodes
                )
                strictly_better = (
                    other.candidate_median_ns < cand.candidate_median_ns
                    or other.peak_memory_kb < cand.peak_memory_kb
                    or other.ast_nodes < cand.ast_nodes
                )
                if no_worse and strictly_better:
                    dominated = True
                    break
            if not dominated:
                frontier.append(cand)
        return sorted(frontier, key=lambda c: c.candidate_median_ns)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
