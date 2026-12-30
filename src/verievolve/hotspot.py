from __future__ import annotations

import ast
import cProfile
import pstats
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from verievolve.patcher import START_MARKER

_LOOP_NODES = (
    ast.For, ast.AsyncFor, ast.While,
    ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
)
_SKIP_DIRS: frozenset[str] = frozenset({"tests", "venv", ".venv", "build", "dist", "__pycache__"})


@dataclass(frozen=True)
class HotspotCandidate:
    file_path: str
    function_name: str
    start_line: int
    end_line: int
    loop_depth: int
    ast_nodes: int
    cumulative_sec: float = 0.0


def _analyze_function_ast(fn_node: ast.AST) -> tuple[int, int]:
    """Single-pass iterative AST traversal returning `(max_loop_depth, ast_node_count)`."""
    max_depth = 0
    node_count = 0
    stack: list[tuple[ast.AST, int]] = [(fn_node, 0)]
    while stack:
        node, depth = stack.pop()
        node_count += 1
        nxt = depth + (1 if isinstance(node, _LOOP_NODES) else 0)
        max_depth = max(max_depth, nxt)
        for child in ast.iter_child_nodes(node):
            stack.append((child, nxt))
    return max_depth, node_count


def _has_evolve_fence(source: str) -> bool:
    """Matches `patcher.split_evolve_scaffold` line-exact fence marker detection."""
    return any(ln.strip() == START_MARKER for ln in source.replace("\r\n", "\n").splitlines())


def scan_repository_hotspots(
    root_dir: str | Path,
    min_loop_depth: int = 2,
    skip_fenced: bool = False,
) -> list[HotspotCandidate]:
    """Statically discovers top-level Python functions with nested loops suitable for superoptimization."""
    root = Path(root_dir)
    py_files = [root] if root.is_file() and root.suffix == ".py" else sorted(root.rglob("*.py"))
    found: list[HotspotCandidate] = []
    for py_file in py_files:
        if root.is_dir():
            rel_parts = py_file.relative_to(root).parts
            if any(part.startswith(".") or part in _SKIP_DIRS for part in rel_parts):
                continue
        try:
            source = py_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if skip_fenced and _has_evolve_fence(source):
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef) or node.name.startswith("_"):
                continue
            depth, node_count = _analyze_function_ast(node)
            if depth >= min_loop_depth and node.end_lineno is not None:
                found.append(
                    HotspotCandidate(
                        file_path=py_file.as_posix(),
                        function_name=node.name,
                        start_line=node.lineno,
                        end_line=node.end_lineno,
                        loop_depth=depth,
                        ast_nodes=node_count,
                    )
                )
    found.sort(key=lambda h: (h.loop_depth, h.ast_nodes), reverse=True)
    return found


def wrap_function_with_evolve_block(source: str, function_name: str) -> str:
    """Wraps a top-level Python function in `# EVOLVE-BLOCK-START / END` markers if not already fenced."""
    if _has_evolve_fence(source):
        return source
    tree = ast.parse(source)
    target = next(
        (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == function_name), None
    )
    if target is None or target.end_lineno is None:
        raise ValueError(f"Top-level function `{function_name}` not found.")
    lines = source.replace("\r\n", "\n").splitlines(keepends=True)
    start_idx = target.decorator_list[0].lineno - 1 if target.decorator_list else target.lineno - 1
    end_idx = target.end_lineno
    fn_lines = list(lines[start_idx:end_idx])
    if fn_lines and not fn_lines[-1].endswith("\n"):
        fn_lines[-1] = fn_lines[-1] + "\n"
    fenced = (
        lines[:start_idx]
        + ["# EVOLVE-BLOCK-START\n"]
        + fn_lines
        + ["# EVOLVE-BLOCK-END\n"]
        + lines[end_idx:]
    )
    return "".join(fenced)


def profile_callable_hotspots(
    entrypoint_fn: Callable[..., Any], *args: Any, **kwargs: Any
) -> list[tuple[str, int, float]]:
    """Profiles a callable with `cProfile` and returns `(func_name, line_no, cumtime_sec)` sorted by time."""
    prof = cProfile.Profile()
    prof.enable()
    try:
        entrypoint_fn(*args, **kwargs)
    finally:
        prof.disable()
    stats: Any = pstats.Stats(prof)
    ranked: list[tuple[str, int, float]] = []
    for (_, line_no, func_name), (_, _, _, cumtime, _) in stats.stats.items():
        if not func_name.startswith("<"):
            ranked.append((func_name, int(line_no), round(float(cumtime), 6)))
    ranked.sort(key=lambda item: item[2], reverse=True)
    return ranked[:15]
