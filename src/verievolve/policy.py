from __future__ import annotations

import ast
from dataclasses import dataclass

from verievolve.config import PolicySettings

BANNED_IDENTIFIERS = frozenset({
    "eval", "exec", "compile", "open", "__import__", "globals", "locals",
    "vars", "dir", "getattr", "setattr", "delattr", "breakpoint", "input",
    "memoryview", "print", "exit", "quit", "help", "classmethod", "staticmethod",
})

LOOP_NODES = (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
BRANCH_NODES = (
    ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
    ast.With, ast.AsyncWith, ast.Assert, ast.ListComp, ast.SetComp, ast.DictComp,
    ast.GeneratorExp,
)


@dataclass(frozen=True)
class StaticPolicyReport:
    ok: bool
    rule_id: str
    message: str
    ast_nodes: int = 0
    cyclomatic_complexity: int = 0
    max_loop_depth: int = 0


def _compute_loop_depth(node: ast.AST, depth: int = 0) -> int:
    nxt = depth + (1 if isinstance(node, LOOP_NODES) else 0)
    return max((_compute_loop_depth(child, nxt) for child in ast.iter_child_nodes(node)), default=nxt)


def _compute_cyclomatic_complexity(tree: ast.AST) -> int:
    score = 1
    for node in ast.walk(tree):
        if isinstance(node, BRANCH_NODES):
            score += 1
        elif isinstance(node, ast.BoolOp):
            score += max(0, len(node.values) - 1)
    return score


def _extract_signature_shape(tree: ast.Module, fn_name: str) -> tuple[list[str], int, int] | None:
    matches = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn_name]
    if len(matches) != 1:
        return None
    fn = matches[0]
    arg_names = [a.arg for a in fn.args.args]
    return (arg_names, len(fn.args.defaults), len(fn.args.kwonlyargs))


def analyze_static_policy(
    candidate_source: str,
    baseline_source: str,
    target_fn: str,
    policy: PolicySettings,
) -> StaticPolicyReport:
    try:
        cand_tree = ast.parse(candidate_source)
    except SyntaxError as exc:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE001_SYNTAX_ERROR",
            message=f"SyntaxError at line {exc.lineno}: {exc.msg}",
        )

    base_tree = ast.parse(baseline_source)
    base_sig = _extract_signature_shape(base_tree, target_fn)
    cand_sig = _extract_signature_shape(cand_tree, target_fn)
    if base_sig is None:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE002_MISSING_TARGET",
            message=f"Baseline is missing top-level function `{target_fn}`.",
        )
    if cand_sig != base_sig:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE003_SIGNATURE_DRIFT",
            message=f"Candidate altered signature of `{target_fn}`: expected {base_sig}, got {cand_sig}.",
        )

    base_nodes = sum(1 for _ in ast.walk(base_tree))
    cand_nodes = 0

    for node in ast.walk(cand_tree):
        cand_nodes += 1
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod not in policy.allowed_imports:
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE004_UNAUTHORIZED_IMPORT",
                        message=f"Import `{alias.name}` is blocked by enterprise policy.",
                    )
        elif isinstance(node, ast.ImportFrom):
            root_mod = (node.module or "").split(".")[0]
            if node.level != 0 or root_mod not in policy.allowed_imports:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE004_UNAUTHORIZED_IMPORT",
                    message=f"From-import `{node.module}` is blocked by enterprise policy.",
                )
        elif isinstance(node, ast.Name):
            if node.id == "__verievolve_inputs__":
                continue
            if node.id in BANNED_IDENTIFIERS or node.id.startswith("__"):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Identifier `{node.id}` is prohibited inside evolved modules.",
                )
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__"):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE006_DUNDER_TRAVERSAL",
                    message=f"Dunder attribute access `.{node.attr}` is prohibited.",
                )
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            if isinstance(node, ast.Global):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Global state mutation (`global` statement) is prohibited for thread safety.",
                )

    complexity = _compute_cyclomatic_complexity(cand_tree)
    if complexity > policy.max_cyclomatic_complexity:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE008_COMPLEXITY_CAP",
            message=f"Cyclomatic complexity {complexity} exceeds policy cap {policy.max_cyclomatic_complexity}.",
            ast_nodes=cand_nodes,
            cyclomatic_complexity=complexity,
        )

    bloat_ratio = cand_nodes / max(base_nodes, 1)
    if bloat_ratio > policy.max_ast_bloat_ratio:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE009_AST_BLOAT_CAP",
            message=f"AST size bloat {bloat_ratio:.2f}x exceeds policy cap {policy.max_ast_bloat_ratio:.2f}x.",
            ast_nodes=cand_nodes,
            cyclomatic_complexity=complexity,
        )

    loop_depth = _compute_loop_depth(cand_tree)
    return StaticPolicyReport(
        ok=True,
        rule_id="OK",
        message="Passed static policy gate",
        ast_nodes=cand_nodes,
        cyclomatic_complexity=complexity,
        max_loop_depth=loop_depth,
    )
