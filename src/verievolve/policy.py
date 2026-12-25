from __future__ import annotations

import ast
from dataclasses import dataclass
from functools import lru_cache

from verievolve.config import PolicySettings

BANNED_IDENTIFIERS: frozenset[str] = frozenset({
    "eval", "exec", "compile", "open", "__import__", "globals", "locals",
    "vars", "dir", "getattr", "setattr", "delattr", "breakpoint", "input",
    "memoryview", "print", "exit", "quit", "help", "classmethod", "staticmethod",
    "object", "super",
})

# Non-dunder frame, coroutine, generator, traceback, code, and MRO introspection attributes
# that can escape restricted namespaces without touching `__*` names.
BANNED_ATTRIBUTES: frozenset[str] = frozenset({
    "gi_frame", "gi_code", "gi_yieldfrom",
    "cr_frame", "cr_code", "cr_await",
    "ag_frame", "ag_code", "ag_await",
    "f_globals", "f_builtins", "f_locals", "f_back", "f_code", "f_trace",
    "tb_frame", "tb_next",
    "func_globals", "func_code", "func_closure",
    "co_consts", "co_code",
    "mro", "format", "format_map",
})

ALLOWED_SPECIAL_NAMES: frozenset[str] = frozenset({"__verievolve_inputs__"})
ALLOWED_CLASS_METHODS: frozenset[str] = frozenset({
    "__init__", "__lt__", "__le__", "__gt__", "__ge__", "__eq__", "__ne__", "__len__", "__hash__",
})

LOOP_NODES = (
    ast.For, ast.AsyncFor, ast.While,
    ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
)
BRANCH_NODES = (
    ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler,
    ast.With, ast.AsyncWith, ast.Assert,
    ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
)
MUTABLE_EXPR_NODES = (
    ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp, ast.Call,
)

SignatureShape = tuple[
    tuple[str, ...],          # posonlyargs
    tuple[str, ...],          # args
    str | None,               # vararg
    tuple[str, ...],          # kwonlyargs
    str | None,               # kwarg
    tuple[str, ...],          # default value dumps
    tuple[str | None, ...],   # kw_default value dumps
    tuple[str, ...],          # decorator dumps
]


@dataclass(frozen=True)
class BaselineProfile:
    """Precomputed baseline AST signature and node count cached across evaluations."""

    signature: SignatureShape | None
    ast_nodes: int


@dataclass(frozen=True)
class StaticPolicyReport:
    ok: bool
    rule_id: str
    message: str
    ast_nodes: int = 0
    cyclomatic_complexity: int = 0
    max_loop_depth: int = 0


def _extract_signature_shape(tree: ast.Module, fn_name: str) -> SignatureShape | None:
    matches = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn_name]
    if len(matches) != 1:
        return None
    fn = matches[0]
    args = fn.args
    return (
        tuple(a.arg for a in args.posonlyargs),
        tuple(a.arg for a in args.args),
        args.vararg.arg if args.vararg else None,
        tuple(a.arg for a in args.kwonlyargs),
        args.kwarg.arg if args.kwarg else None,
        tuple(ast.dump(d) for d in args.defaults),
        tuple(ast.dump(d) if d is not None else None for d in args.kw_defaults),
        tuple(ast.dump(dec) for dec in fn.decorator_list),
    )


def _is_immutable_literal_expr(node: ast.AST | None) -> bool:
    """Returns True only for side-effect-free immutable constant expressions."""
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub, ast.Not, ast.Invert)):
        return _is_immutable_literal_expr(node.operand)
    if isinstance(node, ast.BinOp):
        return _is_immutable_literal_expr(node.left) and _is_immutable_literal_expr(node.right)
    if isinstance(node, ast.Tuple):
        return all(_is_immutable_literal_expr(elt) for elt in node.elts)
    return False


def _has_mutable_default(args: ast.arguments) -> bool:
    for default in (*args.defaults, *(d for d in args.kw_defaults if d is not None)):
        if isinstance(default, MUTABLE_EXPR_NODES) or not _is_immutable_literal_expr(default):
            return True
    return False


@lru_cache(maxsize=64)
def build_baseline_profile(baseline_source: str, target_fn: str) -> BaselineProfile:
    """Parses and caches the baseline signature shape and AST size for repeated candidate checks."""
    base_tree = ast.parse(baseline_source)
    base_sig = _extract_signature_shape(base_tree, target_fn)
    base_nodes = sum(1 for _ in ast.walk(base_tree))
    return BaselineProfile(signature=base_sig, ast_nodes=base_nodes)


def _is_prohibited_name(name: str) -> bool:
    if name in ALLOWED_SPECIAL_NAMES:
        return False
    return name in BANNED_IDENTIFIERS or name.startswith("__")


def analyze_static_policy(
    candidate_source: str,
    baseline_source: str,
    target_fn: str,
    policy: PolicySettings,
    baseline_profile: BaselineProfile | None = None,
) -> StaticPolicyReport:
    """
    Single-pass iterative AST security, purity, signature, complexity, and bloat gate (Stage 0).
    """
    try:
        cand_tree = ast.parse(candidate_source)
    except SyntaxError as exc:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE001_SYNTAX_ERROR",
            message=f"SyntaxError at line {exc.lineno}: {exc.msg}",
        )

    profile = baseline_profile or build_baseline_profile(baseline_source, target_fn)
    if profile.signature is None:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE002_MISSING_TARGET",
            message=f"Baseline is missing top-level function `{target_fn}`.",
        )

    cand_sig = _extract_signature_shape(cand_tree, target_fn)
    if cand_sig != profile.signature:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE003_SIGNATURE_DRIFT",
            message=(
                f"Candidate altered signature of `{target_fn}`: "
                f"expected {profile.signature}, got {cand_sig}."
            ),
        )

    # Top-level module purity check: reject mutable module-level state (e.g. `_CACHE = {}` or `deque()`)
    for stmt in cand_tree.body:
        if isinstance(stmt, ast.Assign):
            if not _is_immutable_literal_expr(stmt.value):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Mutable module-level state assignment is prohibited for stateless thread safety.",
                )
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            if not _is_immutable_literal_expr(stmt.value):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Mutable module-level annotated assignment is prohibited for stateless thread safety.",
                )
        elif isinstance(stmt, ast.AugAssign):
            return StaticPolicyReport(
                ok=False,
                rule_id="VE007_MUTABLE_GLOBAL",
                message="Module-level augmented assignment is prohibited for stateless thread safety.",
            )

    # Single-pass iterative DFS: security scan + AST node count + cyclomatic complexity + max loop depth
    allowed_imports = policy.allowed_imports
    cand_nodes = 0
    complexity = 1
    max_loop_depth = 0

    stack: list[tuple[ast.AST, int, bool]] = [(cand_tree, 0, False)]
    while stack:
        node, depth, in_class = stack.pop()
        cand_nodes += 1

        next_depth = depth
        if isinstance(node, LOOP_NODES):
            next_depth = depth + 1
            max_loop_depth = max(max_loop_depth, next_depth)
            complexity += 1
        elif isinstance(node, BRANCH_NODES):
            complexity += 1
        elif isinstance(node, ast.BoolOp):
            complexity += max(0, len(node.values) - 1)

        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod not in allowed_imports:
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE004_UNAUTHORIZED_IMPORT",
                        message=f"Import `{alias.name}` is blocked by enterprise policy.",
                    )
                if alias.asname and _is_prohibited_name(alias.asname):
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE005_BANNED_IDENTIFIER",
                        message=f"Import alias `{alias.asname}` is prohibited inside evolved modules.",
                    )
        elif isinstance(node, ast.ImportFrom):
            root_mod = (node.module or "").split(".")[0]
            if node.level != 0 or root_mod not in allowed_imports:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE004_UNAUTHORIZED_IMPORT",
                    message=f"From-import `{node.module}` is blocked by enterprise policy.",
                )
            for alias in node.names:
                bound_name = alias.asname or alias.name
                if bound_name != "*" and _is_prohibited_name(bound_name):
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE005_BANNED_IDENTIFIER",
                        message=f"Imported name `{bound_name}` is prohibited inside evolved modules.",
                    )
        elif isinstance(node, ast.Name):
            if _is_prohibited_name(node.id):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Identifier `{node.id}` is prohibited inside evolved modules.",
                )
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") or node.attr in BANNED_ATTRIBUTES:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE006_DUNDER_TRAVERSAL",
                    message=f"Introspection or dunder attribute access `.{node.attr}` is prohibited.",
                )
            if isinstance(node.ctx, (ast.Store, ast.Del)) and not (
                in_class and isinstance(node.value, ast.Name) and node.value.id == "self"
            ):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message=(
                        f"Attribute mutation `.{node.attr}` outside class `self` is prohibited "
                        "(prevents cross-call function/object state caching)."
                    ),
                )
        elif isinstance(node, ast.Global):
            return StaticPolicyReport(
                ok=False,
                rule_id="VE007_MUTABLE_GLOBAL",
                message="Global state mutation (`global` statement) is prohibited for thread safety.",
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _is_prohibited_name(node.name) and not (in_class and node.name in ALLOWED_CLASS_METHODS):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Function name `{node.name}` is prohibited inside evolved modules.",
                )
            if _has_mutable_default(node.args):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message=(
                        f"Mutable default argument in `{node.name}` is prohibited "
                        "(prevents hidden cross-call cache state)."
                    ),
                )
        elif isinstance(node, ast.arg):
            if _is_prohibited_name(node.arg):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Parameter name `{node.arg}` is prohibited inside evolved modules.",
                )
        elif isinstance(node, ast.ClassDef) and _is_prohibited_name(node.name):
            return StaticPolicyReport(
                ok=False,
                rule_id="VE005_BANNED_IDENTIFIER",
                message=f"Class name `{node.name}` is prohibited inside evolved modules.",
            )

        child_in_class = in_class or isinstance(node, ast.ClassDef)
        for child in ast.iter_child_nodes(node):
            stack.append((child, next_depth, child_in_class))

    if complexity > policy.max_cyclomatic_complexity:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE008_COMPLEXITY_CAP",
            message=f"Cyclomatic complexity {complexity} exceeds policy cap {policy.max_cyclomatic_complexity}.",
            ast_nodes=cand_nodes,
            cyclomatic_complexity=complexity,
            max_loop_depth=max_loop_depth,
        )

    bloat_ratio = cand_nodes / max(profile.ast_nodes, 1)
    if bloat_ratio > policy.max_ast_bloat_ratio:
        return StaticPolicyReport(
            ok=False,
            rule_id="VE009_AST_BLOAT_CAP",
            message=f"AST size bloat {bloat_ratio:.2f}x exceeds policy cap {policy.max_ast_bloat_ratio:.2f}x.",
            ast_nodes=cand_nodes,
            cyclomatic_complexity=complexity,
            max_loop_depth=max_loop_depth,
        )

    return StaticPolicyReport(
        ok=True,
        rule_id="OK",
        message="Passed static policy gate",
        ast_nodes=cand_nodes,
        cyclomatic_complexity=complexity,
        max_loop_depth=max_loop_depth,
    )
