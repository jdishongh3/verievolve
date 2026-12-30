from __future__ import annotations

import bisect
import hashlib
import json
import random
import sqlite3
import threading
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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


def _row_to_record(r: tuple[Any, ...]) -> CandidateRecord:
    raw_niche = json.loads(r[16])
    niche = (int(raw_niche[0]), int(raw_niche[1]), int(raw_niche[2]))
    return CandidateRecord(
        candidate_id=int(r[0]),
        island_id=int(r[1]),
        generation=int(r[2]),
        parent_id=int(r[3]) if r[3] is not None else None,
        source=str(r[4]),
        source_sha256=str(r[5]),
        fitness=float(r[6]),
        speedup_x=float(r[7]),
        instruction_reduction_x=float(r[8]),
        candidate_median_ns=int(r[9]),
        candidate_instructions=int(r[10]),
        peak_memory_kb=float(r[11]),
        p_value=float(r[12]),
        statistically_significant=bool(r[13]),
        ast_nodes=int(r[14]),
        cyclomatic_complexity=int(r[15]),
        niche=niche,
        model_id=str(r[17]),
    )


def _pareto_skyline_ids(points: list[tuple[int, int, float, int]]) -> list[int]:
    """
    O(N log N) 3D Pareto frontier sweep-line over `(candidate_id, median_ns, peak_memory_kb, ast_nodes)`.

    Returns candidate IDs minimizing `(median_ns, peak_memory_kb, ast_nodes)` with exact tie
    preservation (duplicate identical 3D points are all retained as non-dominated).
    """
    if not points:
        return []

    # Sort ascending by primary objective `median_ns`, then `peak_memory_kb`, then `ast_nodes`.
    ordered = sorted(points, key=lambda p: (p[1], p[2], p[3]))

    # Maintain 2D skyline of non-dominated (mem, ast) pairs from strictly processed points:
    # `sky_mem` is strictly increasing and `sky_ast` is strictly decreasing.
    sky_mem: list[float] = []
    sky_ast: list[int] = []
    # Track exact (mem, ast) pairs accepted within the current `ns` group so duplicate 3D points
    # stay non-dominated using O(ties_per_ns) auxiliary memory instead of O(N).
    cur_ns: int | None = None
    cur_ns_coords: set[tuple[float, int]] = set()
    winner_ids: list[int] = []

    for cid, ns, mem, ast_n in ordered:
        if ns != cur_ns:
            cur_ns = ns
            cur_ns_coords.clear()
        sub_coord = (mem, ast_n)
        if sub_coord in cur_ns_coords:
            winner_ids.append(cid)
            continue

        # Find rightmost skyline entry with sky_mem[idx] <= mem
        pos = bisect.bisect_right(sky_mem, mem) - 1
        if pos >= 0 and sky_ast[pos] <= ast_n:
            # Dominated by an earlier point with <= ns, <= mem, <= ast_n (and not identical coord)
            continue

        cur_ns_coords.add(sub_coord)
        winner_ids.append(cid)

        # Insert (mem, ast_n) into the 2D skyline and prune any entries it dominates (mem_j >= mem and ast_j >= ast_n)
        insert_idx = pos + 1
        if pos >= 0 and sky_mem[pos] == mem:
            # Same mem, strictly smaller ast_n -> replace entry at pos
            sky_ast[pos] = ast_n
            prune_start = pos + 1
        else:
            sky_mem.insert(insert_idx, mem)
            sky_ast.insert(insert_idx, ast_n)
            prune_start = insert_idx + 1

        prune_end = prune_start
        while prune_end < len(sky_ast) and sky_ast[prune_end] >= ast_n:
            prune_end += 1
        if prune_end > prune_start:
            del sky_mem[prune_start:prune_end]
            del sky_ast[prune_start:prune_end]

    return winner_ids


class LineageArchive:
    """Thread-safe SQLite WAL persistent lineage DAG, 3D MAP-Elites grid, and O(N log N) Pareto archive."""

    def __init__(self, db_path: str | Path, num_islands: int = 2, seed: int = 42) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.num_islands = max(1, num_islands)
        self._rng = random.Random(seed)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()
        self.islands: list[dict[tuple[int, int, int], CandidateRecord]] = [
            {} for _ in range(self.num_islands)
        ]
        self._hydrate_existing_elites()

    def __enter__(self) -> LineageArchive:  # noqa: PYI034 — keep Python 3.10 stdlib compatibility
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: types.TracebackType | None,
    ) -> None:
        self.close()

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
            CREATE INDEX IF NOT EXISTS idx_candidates_fitness
                ON candidates(fitness DESC);
            CREATE INDEX IF NOT EXISTS idx_candidates_pareto
                ON candidates(candidate_median_ns ASC, peak_memory_kb ASC, ast_nodes ASC);
            CREATE INDEX IF NOT EXISTS idx_candidates_sha256
                ON candidates(source_sha256);
            """
        )
        self._conn.commit()

    def _hydrate_existing_elites(self) -> None:
        """Reloads top niche elites if reopening an existing lineage.db for resumable evolution."""
        rows = self._conn.execute(
            "SELECT candidate_id, island_id, generation, parent_id, source, source_sha256, "
            "fitness, speedup_x, instruction_reduction_x, candidate_median_ns, "
            "candidate_instructions, peak_memory_kb, p_value, statistically_significant, "
            "ast_nodes, cyclomatic_complexity, niche_json, model_id "
            "FROM candidates ORDER BY candidate_id ASC"
        ).fetchall()
        for row in rows:
            rec = _row_to_record(row)
            if rec.model_id == "seed":
                for idx in range(self.num_islands):
                    incumbent = self.islands[idx].get(rec.niche)
                    if incumbent is None or rec.fitness > incumbent.fitness:
                        self.islands[idx][rec.niche] = rec
            else:
                target_island = rec.island_id % self.num_islands
                grid = self.islands[target_island]
                incumbent = grid.get(rec.niche)
                if incumbent is None or rec.fitness > incumbent.fitness:
                    grid[rec.niche] = rec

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
                incumbent = self.islands[idx].get(outcome.niche)
                if incumbent is None or rec.fitness >= incumbent.fitness:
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

            grid = self.islands[island_id % self.num_islands]
            incumbent = grid.get(outcome.niche)
            if incumbent is None or rec.fitness > incumbent.fitness:
                grid[outcome.niche] = rec
                return True, rec
            return False, rec

    def sample_parent_and_inspirations(
        self, island_id: int, k_inspirations: int = 2
    ) -> tuple[CandidateRecord, list[CandidateRecord]]:
        with self._lock:
            elites = list(self.islands[island_id % self.num_islands].values())
            if not elites:
                elites = [c for g in self.islands for c in g.values()]
            if not elites:
                raise RuntimeError("Lineage archive contains no candidates to sample.")
            weights = [max(c.fitness, 0.05) for c in elites]
            parent = self._rng.choices(elites, weights=weights, k=1)[0]
            diverse = [c for c in elites if c.niche != parent.niche]
            inspirations = self._rng.sample(diverse, k=min(k_inspirations, len(diverse)))
            return parent, inspirations

    def snapshot_island_elites(self, island_id: int) -> list[CandidateRecord]:
        with self._lock:
            return list(self.islands[island_id % self.num_islands].values())

    def snapshot_all_elites(self) -> list[CandidateRecord]:
        with self._lock:
            seen: dict[int, CandidateRecord] = {}
            for grid in self.islands:
                for rec in grid.values():
                    seen[rec.candidate_id] = rec
            return list(seen.values())

    def migrate_ring(self) -> None:
        with self._lock:
            if self.num_islands < 2:
                return
            leaders: list[tuple[int, CandidateRecord]] = [
                (idx, max(g.values(), key=lambda c: c.fitness))
                for idx, g in enumerate(self.islands)
                if g
            ]
            for idx, migrant in leaders:
                target_grid = self.islands[(idx + 1) % self.num_islands]
                incumbent = target_grid.get(migrant.niche)
                if incumbent is None or migrant.fitness > incumbent.fitness:
                    target_grid[migrant.niche] = migrant

    def champion(self) -> CandidateRecord:
        with self._lock:
            all_elites = [c for g in self.islands for c in g.values()]
            if not all_elites:
                raise RuntimeError("Lineage archive contains no candidates.")
            sig_elites = [c for c in all_elites if c.statistically_significant and c.model_id != "seed"]
            pool = sig_elites if sig_elites else all_elites
            return max(pool, key=lambda c: c.fitness)

    def pareto_frontier(self) -> list[CandidateRecord]:
        """Returns non-dominated verified candidates minimizing (median_ns, peak_memory_kb, ast_nodes) in O(N log N)."""
        with self._lock:
            scalar_rows = self._conn.execute(
                "SELECT candidate_id, candidate_median_ns, peak_memory_kb, ast_nodes "
                "FROM candidates "
                "ORDER BY candidate_median_ns ASC, peak_memory_kb ASC, ast_nodes ASC"
            ).fetchall()
            points = [(int(r[0]), int(r[1]), float(r[2]), int(r[3])) for r in scalar_rows]
            winner_ids = _pareto_skyline_ids(points)
            if not winner_ids:
                return []

            # Fetch full CandidateRecords only for Pareto winners (chunked safely for SQLite param limits)
            records: list[CandidateRecord] = []
            chunk_size = 500
            for start in range(0, len(winner_ids), chunk_size):
                batch = winner_ids[start : start + chunk_size]
                placeholders = ",".join("?" for _ in batch)
                full_rows = self._conn.execute(
                    f"SELECT candidate_id, island_id, generation, parent_id, source, source_sha256, "
                    f"fitness, speedup_x, instruction_reduction_x, candidate_median_ns, "
                    f"candidate_instructions, peak_memory_kb, p_value, statistically_significant, "
                    f"ast_nodes, cyclomatic_complexity, niche_json, model_id "
                    f"FROM candidates WHERE candidate_id IN ({placeholders})",
                    batch,
                ).fetchall()
                records.extend(_row_to_record(r) for r in full_rows)

        return sorted(records, key=lambda c: (c.candidate_median_ns, c.peak_memory_kb, c.ast_nodes))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
