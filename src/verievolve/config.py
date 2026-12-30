from __future__ import annotations

import ast
import importlib
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

VALID_SANDBOX_DRIVERS: frozenset[str] = frozenset({"auto", "container", "subprocess"})
_SAFE_RUNTIME_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def _strip_toml_comment(raw_line: str) -> str:
    """Strips an unquoted trailing `#` comment while preserving `#` inside quotes."""
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(raw_line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
            continue
        if ch == "#" and in_quote is None:
            return raw_line[:idx].strip()
    return raw_line.strip()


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
        line = _strip_toml_comment(raw_line)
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


def _require_strict_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"{field_name} must be an integer (got {type(val).__name__}).")
    return val


def _require_strict_float(val: Any, field_name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise TypeError(f"{field_name} must be a finite number (got {type(val).__name__}).")
    return float(val)


def _require_strict_bool(val: Any, field_name: str) -> bool:
    if not isinstance(val, bool):
        raise TypeError(f"{field_name} must be a boolean (got {type(val).__name__}).")
    return val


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

    def __post_init__(self) -> None:
        if _require_strict_int(self.max_cyclomatic_complexity, "policy.max_cyclomatic_complexity") < 1:
            raise ValueError("policy.max_cyclomatic_complexity must be >= 1.")
        bloat = _require_strict_float(self.max_ast_bloat_ratio, "policy.max_ast_bloat_ratio")
        if not math.isfinite(bloat) or bloat <= 0.0:
            raise ValueError("policy.max_ast_bloat_ratio must be finite and > 0.")
        if _require_strict_int(self.max_memory_kb, "policy.max_memory_kb") <= 0:
            raise ValueError("policy.max_memory_kb must be > 0.")
        rtol = _require_strict_float(self.float_rtol, "policy.float_rtol")
        atol = _require_strict_float(self.float_atol, "policy.float_atol")
        if not math.isfinite(rtol) or not math.isfinite(atol) or rtol < 0.0 or atol < 0.0:
            raise ValueError("policy.float_rtol and policy.float_atol must be finite and >= 0.")


@dataclass(frozen=True)
class SandboxSettings:
    driver: str = "auto"  # "auto" | "container" | "subprocess"
    require_container: bool = False
    container_image: str = "python:3.12-slim"
    container_runtime: str = ""
    timeout_sec: float = 6.0
    memory_limit_mb: int = 512
    cpu_limit: str = "1.0"

    def __post_init__(self) -> None:
        if self.driver.lower() not in VALID_SANDBOX_DRIVERS:
            raise ValueError(
                f"Invalid sandbox.driver {self.driver!r}. "
                f"Expected one of {sorted(VALID_SANDBOX_DRIVERS)}."
            )
        _require_strict_bool(self.require_container, "sandbox.require_container")
        timeout = _require_strict_float(self.timeout_sec, "sandbox.timeout_sec")
        if not math.isfinite(timeout) or timeout <= 0.0:
            raise ValueError("sandbox.timeout_sec must be finite and > 0.")
        if _require_strict_int(self.memory_limit_mb, "sandbox.memory_limit_mb") < 32:
            raise ValueError("sandbox.memory_limit_mb must be >= 32.")
        image = self.container_image.strip()
        if (
            not image
            or image.startswith("-")
            or any(ch.isspace() or ord(ch) < 32 for ch in image)
        ):
            raise ValueError(
                f"Invalid sandbox.container_image {self.container_image!r}: "
                "must be non-empty, not start with '-', and contain no whitespace/control chars."
            )
        if self.container_runtime:
            rt = self.container_runtime.strip()
            if rt.startswith("-") or not _SAFE_RUNTIME_RE.match(rt):
                raise ValueError(
                    f"Invalid sandbox.container_runtime {self.container_runtime!r}."
                )
        try:
            cpu_val = float(self.cpu_limit)
        except ValueError as exc:
            raise ValueError(f"Invalid sandbox.cpu_limit {self.cpu_limit!r}: must be a positive number.") from exc
        if not math.isfinite(cpu_val) or cpu_val <= 0.0:
            raise ValueError("sandbox.cpu_limit must be finite and > 0.")


@dataclass(frozen=True)
class VerificationSettings:
    fuzz_iterations: int = 24
    benchmark_pairs: int = 11
    significance_alpha: float = 0.05
    min_speedup_x: float = 1.05
    enable_z3_check: bool = True

    def __post_init__(self) -> None:
        if _require_strict_int(self.fuzz_iterations, "verification.fuzz_iterations") < 0:
            raise ValueError("verification.fuzz_iterations must be >= 0.")
        if _require_strict_int(self.benchmark_pairs, "verification.benchmark_pairs") < 2:
            raise ValueError("verification.benchmark_pairs must be >= 2.")
        alpha = _require_strict_float(self.significance_alpha, "verification.significance_alpha")
        if not math.isfinite(alpha) or not (0.0 < alpha < 1.0):
            raise ValueError("verification.significance_alpha must be strictly between 0 and 1.")
        min_spd = _require_strict_float(self.min_speedup_x, "verification.min_speedup_x")
        if not math.isfinite(min_spd) or min_spd <= 0.0:
            raise ValueError("verification.min_speedup_x must be finite and > 0.")
        _require_strict_bool(self.enable_z3_check, "verification.enable_z3_check")


@dataclass(frozen=True)
class EvolutionSettings:
    generations: int = 6
    num_islands: int = 2
    migration_interval: int = 3
    workers: int = 4
    max_budget_usd: float = 2.50
    plateau_patience: int = 8

    def __post_init__(self) -> None:
        if _require_strict_int(self.generations, "evolution.generations") < 0:
            raise ValueError("evolution.generations must be >= 0.")
        if _require_strict_int(self.num_islands, "evolution.num_islands") < 1:
            raise ValueError("evolution.num_islands must be >= 1.")
        if _require_strict_int(self.migration_interval, "evolution.migration_interval") < 1:
            raise ValueError("evolution.migration_interval must be >= 1.")
        if _require_strict_int(self.workers, "evolution.workers") < 1:
            raise ValueError("evolution.workers must be >= 1.")
        budget = _require_strict_float(self.max_budget_usd, "evolution.max_budget_usd")
        if not math.isfinite(budget) or budget < 0.0:
            raise ValueError("evolution.max_budget_usd must be finite and >= 0.")
        if _require_strict_int(self.plateau_patience, "evolution.plateau_patience") < 1:
            raise ValueError("evolution.plateau_patience must be >= 1.")


@dataclass(frozen=True)
class VeriEvolveConfig:
    policy: PolicySettings = field(default_factory=PolicySettings)
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    verification: VerificationSettings = field(default_factory=VerificationSettings)
    evolution: EvolutionSettings = field(default_factory=EvolutionSettings)


def _require_section_dict(raw: dict[str, Any], name: str) -> dict[str, Any]:
    sec = raw.get(name, {})
    if not isinstance(sec, dict):
        raise TypeError(f"Config section [{name}] must be a TOML table.")
    return sec


def load_config(path: str | Path | None = None) -> VeriEvolveConfig:
    if path is None:
        default_path = Path("verievolve.toml")
        if not default_path.exists():
            return VeriEvolveConfig()
        path = default_path

    raw = _parse_toml_compat(Path(path).read_text(encoding="utf-8"))
    pol = _require_section_dict(raw, "policy")
    sbx = _require_section_dict(raw, "sandbox")
    ver = _require_section_dict(raw, "verification")
    evo = _require_section_dict(raw, "evolution")

    allowed = pol.get("allowed_imports")
    if allowed is not None:
        if (
            not isinstance(allowed, (list, tuple, set, frozenset))
            or not all(isinstance(item, str) and item.strip() for item in allowed)
        ):
            raise ValueError("policy.allowed_imports must be a list of non-empty module names.")
        allowed_set = frozenset(item.strip() for item in allowed)
    else:
        allowed_set = PolicySettings().allowed_imports

    policy_cfg = PolicySettings(
        allowed_imports=allowed_set,
        max_cyclomatic_complexity=_require_strict_int(
            pol.get("max_cyclomatic_complexity", 25), "policy.max_cyclomatic_complexity"
        ),
        max_ast_bloat_ratio=_require_strict_float(
            pol.get("max_ast_bloat_ratio", 3.5), "policy.max_ast_bloat_ratio"
        ),
        max_memory_kb=_require_strict_int(pol.get("max_memory_kb", 65536), "policy.max_memory_kb"),
        float_rtol=_require_strict_float(pol.get("float_rtol", 1e-9), "policy.float_rtol"),
        float_atol=_require_strict_float(pol.get("float_atol", 1e-12), "policy.float_atol"),
    )
    sandbox_cfg = SandboxSettings(
        driver=str(sbx.get("driver", "auto")),
        require_container=_require_strict_bool(
            sbx.get("require_container", False), "sandbox.require_container"
        ),
        container_image=str(sbx.get("container_image", "python:3.12-slim")),
        container_runtime=str(sbx.get("container_runtime", "")),
        timeout_sec=_require_strict_float(sbx.get("timeout_sec", 6.0), "sandbox.timeout_sec"),
        memory_limit_mb=_require_strict_int(
            sbx.get("memory_limit_mb", 512), "sandbox.memory_limit_mb"
        ),
        cpu_limit=str(sbx.get("cpu_limit", "1.0")),
    )
    ver_cfg = VerificationSettings(
        fuzz_iterations=_require_strict_int(
            ver.get("fuzz_iterations", 24), "verification.fuzz_iterations"
        ),
        benchmark_pairs=_require_strict_int(
            ver.get("benchmark_pairs", 11), "verification.benchmark_pairs"
        ),
        significance_alpha=_require_strict_float(
            ver.get("significance_alpha", 0.05), "verification.significance_alpha"
        ),
        min_speedup_x=_require_strict_float(
            ver.get("min_speedup_x", 1.05), "verification.min_speedup_x"
        ),
        enable_z3_check=_require_strict_bool(
            ver.get("enable_z3_check", True), "verification.enable_z3_check"
        ),
    )
    evo_cfg = EvolutionSettings(
        generations=_require_strict_int(evo.get("generations", 6), "evolution.generations"),
        num_islands=_require_strict_int(evo.get("num_islands", 2), "evolution.num_islands"),
        migration_interval=_require_strict_int(
            evo.get("migration_interval", 3), "evolution.migration_interval"
        ),
        workers=_require_strict_int(evo.get("workers", 4), "evolution.workers"),
        max_budget_usd=_require_strict_float(
            evo.get("max_budget_usd", 2.50), "evolution.max_budget_usd"
        ),
        plateau_patience=_require_strict_int(
            evo.get("plateau_patience", 8), "evolution.plateau_patience"
        ),
    )
    return VeriEvolveConfig(
        policy=policy_cfg,
        sandbox=sandbox_cfg,
        verification=ver_cfg,
        evolution=evo_cfg,
    )
