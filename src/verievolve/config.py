from __future__ import annotations

import ast
import importlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast


def _parse_toml_compat(text: str) -> dict[str, Any]:
    for mod_name in ("tomllib", "tomli"):
        try:
            mod = importlib.import_module(mod_name)
            return cast(dict[str, Any], mod.loads(text))
        except ImportError:
            continue

    # Lightweight zero-dependency TOML section/key-value parser for Python 3.10 air-gapped hosts
    root: dict[str, Any] = {}
    current = root
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            current = root.setdefault(sec, {})
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip()
            val_s = v.strip()
            if val_s.lower() == "true":
                current[key] = True
            elif val_s.lower() == "false":
                current[key] = False
            else:
                current[key] = ast.literal_eval(val_s)
    return root


@dataclass(frozen=True)
class PolicySettings:
    allowed_imports: frozenset[str] = frozenset(
        {"math", "collections", "itertools", "bisect", "heapq", "array", "operator"}
    )
    max_cyclomatic_complexity: int = 25
    max_ast_bloat_ratio: float = 3.5
    max_memory_kb: int = 65536
    float_rtol: float = 1e-9
    float_atol: float = 1e-12


@dataclass(frozen=True)
class SandboxSettings:
    driver: str = "auto"  # "auto" | "container" | "subprocess"
    require_container: bool = False
    container_image: str = "python:3.12-slim"
    container_runtime: str = ""
    timeout_sec: float = 6.0
    memory_limit_mb: int = 512
    cpu_limit: str = "1.0"


@dataclass(frozen=True)
class VerificationSettings:
    fuzz_iterations: int = 24
    benchmark_pairs: int = 11
    significance_alpha: float = 0.05
    min_speedup_x: float = 1.05
    enable_z3_check: bool = True


@dataclass(frozen=True)
class EvolutionSettings:
    generations: int = 6
    num_islands: int = 2
    migration_interval: int = 3
    workers: int = 4
    max_budget_usd: float = 2.50
    plateau_patience: int = 8


@dataclass(frozen=True)
class VeriEvolveConfig:
    policy: PolicySettings = field(default_factory=PolicySettings)
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    verification: VerificationSettings = field(default_factory=VerificationSettings)
    evolution: EvolutionSettings = field(default_factory=EvolutionSettings)


def load_config(path: str | Path | None = None) -> VeriEvolveConfig:
    if path is None:
        default_path = Path("verievolve.toml")
        if not default_path.exists():
            return VeriEvolveConfig()
        path = default_path

    raw = _parse_toml_compat(Path(path).read_text(encoding="utf-8"))
    pol = raw.get("policy", {})
    sbx = raw.get("sandbox", {})
    ver = raw.get("verification", {})
    evo = raw.get("evolution", {})

    allowed = pol.get("allowed_imports")
    policy_cfg = PolicySettings(
        allowed_imports=frozenset(allowed) if allowed is not None else PolicySettings().allowed_imports,
        max_cyclomatic_complexity=int(pol.get("max_cyclomatic_complexity", 25)),
        max_ast_bloat_ratio=float(pol.get("max_ast_bloat_ratio", 3.5)),
        max_memory_kb=int(pol.get("max_memory_kb", 65536)),
        float_rtol=float(pol.get("float_rtol", 1e-9)),
        float_atol=float(pol.get("float_atol", 1e-12)),
    )
    sandbox_cfg = SandboxSettings(
        driver=str(sbx.get("driver", "auto")),
        require_container=bool(sbx.get("require_container", False)),
        container_image=str(sbx.get("container_image", "python:3.12-slim")),
        container_runtime=str(sbx.get("container_runtime", "")),
        timeout_sec=float(sbx.get("timeout_sec", 6.0)),
        memory_limit_mb=int(sbx.get("memory_limit_mb", 512)),
        cpu_limit=str(sbx.get("cpu_limit", "1.0")),
    )
    ver_cfg = VerificationSettings(
        fuzz_iterations=int(ver.get("fuzz_iterations", 24)),
        benchmark_pairs=max(5, int(ver.get("benchmark_pairs", 11))),
        significance_alpha=float(ver.get("significance_alpha", 0.05)),
        min_speedup_x=float(ver.get("min_speedup_x", 1.05)),
        enable_z3_check=bool(ver.get("enable_z3_check", True)),
    )
    evo_cfg = EvolutionSettings(
        generations=int(evo.get("generations", 6)),
        num_islands=max(1, int(evo.get("num_islands", 2))),
        migration_interval=max(1, int(evo.get("migration_interval", 3))),
        workers=max(1, int(evo.get("workers", 4))),
        max_budget_usd=float(evo.get("max_budget_usd", 2.50)),
        plateau_patience=max(2, int(evo.get("plateau_patience", 8))),
    )
    return VeriEvolveConfig(
        policy=policy_cfg,
        sandbox=sandbox_cfg,
        verification=ver_cfg,
        evolution=evo_cfg,
    )
