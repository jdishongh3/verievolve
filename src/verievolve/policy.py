from __future__ import annotations

import ast
from dataclasses import dataclass
from functools import lru_cache

from verievolve.config import PolicySettings

BANNED_IDENTIFIERS: frozenset[str] = frozenset({
    "eval", "exec", "compile", "open", "__import__", "globals", "locals",
    "vars", "dir", "getattr", "setattr", "delattr", "breakpoint", "input",
    "memoryview", "print", "exit", "quit", "help", "classmethod", "staticmethod",
    "object", "super", "attrgetter", "methodcaller",
})

# Non-dunder frame, coroutine, generator, traceback, code, MRO, and internal-module attributes
# that can escape restricted namespaces without touching `__*` names.
BANNED_ATTRIBUTES: frozenset[str] = frozenset({
    "gi_frame", "gi_code", "gi_yieldfrom",
    "cr_frame", "cr_code", "cr_await", "cr_origin",
    "ag_frame", "ag_code", "ag_await",
    "f_globals", "f_builtins", "f_locals", "f_back", "f_code", "f_trace",
    "f_lasti", "f_lineno", "f_trace_lines", "f_trace_opcodes",
    "tb_frame", "tb_next",
    "func_globals", "func_code", "func_closure",
    "co_consts", "co_code", "co_freevars", "co_cellvars", "co_varnames",
    "co_names", "co_filename", "co_firstlineno", "co_lnotab", "co_linetable",
    "cell_contents",
    "mro", "format", "format_map",
    "attrgetter", "methodcaller",
    "_sys", "sys", "builtins", "_builtins", "_collections_abc",
})

BANNED_IMPORT_NAMES: frozenset[str] = frozenset({
    "sys", "_sys", "os", "builtins", "_builtins", "_collections_abc",
    "attrgetter", "methodcaller",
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
    ast.With, ast.AsyncWith, ast.Assert, ast.match_case,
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
    helper_decorators: frozenset[tuple[str, tuple[str, ...]]] = frozenset()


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


def _is_static_annotation_expr(node: ast.AST | None) -> bool:
    """Returns True only if a type annotation cannot execute arbitrary calls/bindings at import time."""
    if node is None:
        return True
    return not any(isinstance(sub, (ast.Call, ast.NamedExpr)) for sub in ast.walk(node))


def _has_mutable_default(args: ast.arguments) -> bool:
    for default in (*args.defaults, *(d for d in args.kw_defaults if d is not None)):
        if isinstance(default, MUTABLE_EXPR_NODES) or not _is_immutable_literal_expr(default):
            return True
    return False


def _init_first_param_is_self(fn: ast.FunctionDef) -> bool:
    positional = [*fn.args.posonlyargs, *fn.args.args]
    if not positional or positional[0].arg != "self":
        return False
    other_params = [a.arg for a in positional[1:]] + [a.arg for a in fn.args.kwonlyargs]
    if fn.args.vararg is not None:
        other_params.append(fn.args.vararg.arg)
    if fn.args.kwarg is not None:
        other_params.append(fn.args.kwarg.arg)
    return "self" not in other_params


@lru_cache(maxsize=64)
def build_baseline_profile(baseline_source: str, target_fn: str) -> BaselineProfile:
    """Single-pass cached baseline AST profile (signature, node count, preexisting decorators)."""
    base_tree = ast.parse(baseline_source)
    base_sig = _extract_signature_shape(base_tree, target_fn)
    base_nodes = 0
    helper_decs: set[tuple[str, tuple[str, ...]]] = set()
    for node in ast.walk(base_tree):
        base_nodes += 1
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name != target_fn
            and node.decorator_list
        ):
            helper_decs.add((node.name, tuple(ast.dump(d) for d in node.decorator_list)))
    return BaselineProfile(
        signature=base_sig,
        ast_nodes=base_nodes,
        helper_decorators=frozenset(helper_decs),
    )


def _is_prohibited_name(name: str) -> bool:
    if name in ALLOWED_SPECIAL_NAMES:
        return False
    return name in BANNED_IDENTIFIERS or name.startswith("__")


def _targets_bind_name(targets: list[ast.expr], target_name: str) -> bool:
    for tgt in targets:
        for sub in ast.walk(tgt):
            if isinstance(sub, ast.Name) and sub.id == target_name:
                return True
    return False


def _check_non_function_scopes(
    stmts: list[ast.stmt],
    target_fn: str,
    *,
    in_class: bool = False,
    in_nested_block: bool = False,
) -> StaticPolicyReport | None:
    """
    Recursively audits all module-level and class-body statements (including inside nested
    `if`/`try`/`for`/`with`/`match` blocks) so mutable globals, class caches, walrus bindings,
    import-time calls, and conditional target shadowing cannot bypass Stage 0 purity checks.
    """
    for stmt in stmts:
        if isinstance(stmt, ast.Assign):
            if not in_class and _targets_bind_name(stmt.targets, target_fn):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE003_SIGNATURE_DRIFT",
                    message=f"Module-level reassignment of target function `{target_fn}` is prohibited.",
                )
            if not _is_immutable_literal_expr(stmt.value):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Mutable module-level or class-level state assignment is prohibited for stateless thread safety.",
                )
        elif isinstance(stmt, ast.AnnAssign):
            if not in_class and _targets_bind_name([stmt.target], target_fn):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE003_SIGNATURE_DRIFT",
                    message=f"Module-level reassignment of target function `{target_fn}` is prohibited.",
                )
            if stmt.value is not None and not _is_immutable_literal_expr(stmt.value):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Mutable module-level or class-level annotated assignment is prohibited for stateless thread safety.",
                )
        elif isinstance(stmt, ast.AugAssign):
            return StaticPolicyReport(
                ok=False,
                rule_id="VE007_MUTABLE_GLOBAL",
                message="Module-level or class-level augmented assignment is prohibited for stateless thread safety.",
            )
        elif isinstance(stmt, ast.Expr):
            if not _is_immutable_literal_expr(stmt.value):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Non-constant module-level or class-level expression is prohibited for stateless purity.",
                )
        elif isinstance(stmt, ast.ClassDef):
            if not in_class and stmt.name == target_fn:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE003_SIGNATURE_DRIFT",
                    message=f"Shadowing target function `{target_fn}` with a class is prohibited.",
                )
            err = _check_non_function_scopes(stmt.body, target_fn, in_class=True, in_nested_block=True)
            if err is not None:
                return err
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not in_class and in_nested_block and stmt.name == target_fn:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE003_SIGNATURE_DRIFT",
                    message=f"Conditional or nested redefinition of `{target_fn}` is prohibited.",
                )
            if not in_class and isinstance(stmt, ast.AsyncFunctionDef) and stmt.name == target_fn:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE003_SIGNATURE_DRIFT",
                    message=f"Redefining `{target_fn}` as async is prohibited.",
                )
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if not in_class:
                for alias in stmt.names:
                    bound = alias.asname or alias.name.split(".")[0]
                    if bound == target_fn:
                        return StaticPolicyReport(
                            ok=False,
                            rule_id="VE003_SIGNATURE_DRIFT",
                            message=f"Import shadowing target function `{target_fn}` is prohibited.",
                        )
        elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            for expr in ast.iter_child_nodes(stmt):
                if isinstance(expr, ast.expr) and any(isinstance(sub, ast.NamedExpr) for sub in ast.walk(expr)):
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE007_MUTABLE_GLOBAL",
                        message="Module-level or class-level walrus binding (`:=`) is prohibited.",
                    )
            for branch in (getattr(stmt, "body", []), getattr(stmt, "orelse", [])):
                if branch:
                    err = _check_non_function_scopes(
                        branch, target_fn, in_class=in_class, in_nested_block=True
                    )
                    if err is not None:
                        return err
        elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
            for branch in (stmt.body, stmt.orelse, stmt.finalbody):
                if branch:
                    err = _check_non_function_scopes(
                        branch, target_fn, in_class=in_class, in_nested_block=True
                    )
                    if err is not None:
                        return err
            for handler in stmt.handlers:
                err = _check_non_function_scopes(
                    handler.body, target_fn, in_class=in_class, in_nested_block=True
                )
                if err is not None:
                    return err
        elif isinstance(stmt, ast.Match):
            if any(isinstance(sub, ast.NamedExpr) for sub in ast.walk(stmt.subject)):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Module-level or class-level walrus binding (`:=`) is prohibited.",
                )
            for case in stmt.cases:
                err = _check_non_function_scopes(
                    case.body, target_fn, in_class=in_class, in_nested_block=True
                )
                if err is not None:
                    return err
    return None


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

    # Recursive module-scope & class-body purity + target-shadowing audit
    scope_err = _check_non_function_scopes(cand_tree.body, target_fn)
    if scope_err is not None:
        return scope_err

    # Single-pass iterative DFS: security scan + AST node count + cyclomatic complexity + max loop depth
    # Stack tracks `(node, loop_depth, in_class_body, in_class_init)` so `self.<attr>` writes are
    # permitted ONLY on the immutable `self` parameter directly inside `ClassDef.__init__`.
    allowed_imports = policy.allowed_imports
    cand_nodes = 0
    complexity = 1
    max_loop_depth = 0

    stack: list[tuple[ast.AST, int, bool, bool]] = [(cand_tree, 0, False, False)]
    while stack:
        node, depth, in_class, in_class_init = stack.pop()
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
                parts = alias.name.split(".")
                root_mod = parts[0]
                if root_mod not in allowed_imports or any(p.startswith("_") for p in parts):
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
                if in_class_init and (alias.asname or root_mod) == "self":
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE007_MUTABLE_GLOBAL",
                        message="Rebinding `self` inside `__init__` is prohibited.",
                    )
        elif isinstance(node, ast.ImportFrom):
            mod_parts = (node.module or "").split(".")
            root_mod = mod_parts[0]
            if (
                node.level != 0
                or root_mod not in allowed_imports
                or any(p.startswith("_") for p in mod_parts)
            ):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE004_UNAUTHORIZED_IMPORT",
                    message=f"From-import `{node.module}` is blocked by enterprise policy.",
                )
            for alias in node.names:
                if alias.name == "*":
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE004_UNAUTHORIZED_IMPORT",
                        message=f"Wildcard import `from {node.module} import *` is blocked by enterprise policy.",
                    )
                if _is_prohibited_name(alias.name):
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE005_BANNED_IDENTIFIER",
                        message=f"Imported symbol `{alias.name}` is prohibited inside evolved modules.",
                    )
                if alias.name.startswith("_") or alias.name in BANNED_IMPORT_NAMES:
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE004_UNAUTHORIZED_IMPORT",
                        message=f"Internal or restricted import `{node.module}.{alias.name}` is blocked by enterprise policy.",
                    )
                if alias.name in BANNED_ATTRIBUTES:
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE006_DUNDER_TRAVERSAL",
                        message=f"Introspection symbol `{node.module}.{alias.name}` is prohibited.",
                    )
                if alias.asname and _is_prohibited_name(alias.asname):
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE005_BANNED_IDENTIFIER",
                        message=f"Imported alias `{alias.asname}` is prohibited inside evolved modules.",
                    )
                if in_class_init and (alias.asname or alias.name) == "self":
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE007_MUTABLE_GLOBAL",
                        message="Rebinding `self` inside `__init__` is prohibited.",
                    )
        elif isinstance(node, ast.Name):
            if _is_prohibited_name(node.id):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Identifier `{node.id}` is prohibited inside evolved modules.",
                )
            if in_class_init and node.id == "self" and isinstance(node.ctx, (ast.Store, ast.Del)):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Rebinding or deleting `self` inside `__init__` is prohibited.",
                )
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") or node.attr in BANNED_ATTRIBUTES:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE006_DUNDER_TRAVERSAL",
                    message=f"Introspection or dunder attribute access `.{node.attr}` is prohibited.",
                )
            if isinstance(node.ctx, (ast.Store, ast.Del)) and not (
                in_class_init and isinstance(node.value, ast.Name) and node.value.id == "self"
            ):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message=(
                        f"Attribute mutation `.{node.attr}` outside class `__init__` `self` is prohibited "
                        "(prevents cross-call function/class/object state caching)."
                    ),
                )
        elif isinstance(node, ast.MatchClass):
            for kwd_attr in node.kwd_attrs:
                if kwd_attr.startswith("__") or kwd_attr in BANNED_ATTRIBUTES:
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE006_DUNDER_TRAVERSAL",
                        message=f"Pattern-matching attribute access `.{kwd_attr}` is prohibited.",
                    )
        elif isinstance(node, ast.MatchAs) and node.name is not None:
            if _is_prohibited_name(node.name):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Match pattern binding `{node.name}` is prohibited inside evolved modules.",
                )
            if in_class_init and node.name == "self":
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Rebinding `self` inside `__init__` is prohibited.",
                )
        elif isinstance(node, ast.MatchStar) and node.name is not None:
            if _is_prohibited_name(node.name):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Match star binding `{node.name}` is prohibited inside evolved modules.",
                )
            if in_class_init and node.name == "self":
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Rebinding `self` inside `__init__` is prohibited.",
                )
        elif isinstance(node, ast.MatchMapping) and node.rest is not None:
            if _is_prohibited_name(node.rest):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Match mapping binding `{node.rest}` is prohibited inside evolved modules.",
                )
            if in_class_init and node.rest == "self":
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Rebinding `self` inside `__init__` is prohibited.",
                )
        elif isinstance(node, ast.ExceptHandler) and node.name is not None:
            if _is_prohibited_name(node.name):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Exception handler binding `{node.name}` is prohibited inside evolved modules.",
                )
            if in_class_init and node.name == "self":
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Rebinding `self` inside `__init__` is prohibited.",
                )
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "type"
                and (len(node.args) != 1 or bool(node.keywords))
            ):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message="Dynamic multi-argument `type(...)` class construction is prohibited.",
                )
        elif isinstance(node, ast.AnnAssign):
            if not _is_static_annotation_expr(node.annotation):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Dynamic call or walrus expression inside type annotation is prohibited.",
                )
        elif isinstance(node, ast.Global):
            return StaticPolicyReport(
                ok=False,
                rule_id="VE007_MUTABLE_GLOBAL",
                message="Global state mutation (`global` statement) is prohibited for thread safety.",
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if in_class_init and node.name == "self":
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Rebinding `self` inside `__init__` is prohibited.",
                )
            if _is_prohibited_name(node.name) and not (in_class and node.name in ALLOWED_CLASS_METHODS):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Function name `{node.name}` is prohibited inside evolved modules.",
                )
            if not _is_static_annotation_expr(node.returns):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message=f"Dynamic call or walrus expression in return annotation of `{node.name}` is prohibited.",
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
            if node.name != target_fn and node.decorator_list:
                dec_key = (node.name, tuple(ast.dump(d) for d in node.decorator_list))
                if dec_key not in profile.helper_decorators:
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE007_MUTABLE_GLOBAL",
                        message=(
                            f"Injected decorator on helper `{node.name}` is prohibited "
                            "(prevents import-time closure caching)."
                        ),
                    )
        elif isinstance(node, ast.Lambda):
            if _has_mutable_default(node.args):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Mutable default argument in `lambda` is prohibited (prevents hidden cross-call cache state).",
                )
        elif isinstance(node, ast.arg):
            if _is_prohibited_name(node.arg):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Parameter name `{node.arg}` is prohibited inside evolved modules.",
                )
            if not _is_static_annotation_expr(node.annotation):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message=f"Dynamic call or walrus expression in annotation of `{node.arg}` is prohibited.",
                )
        elif isinstance(node, ast.ClassDef):
            if in_class_init and node.name == "self":
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message="Rebinding `self` inside `__init__` is prohibited.",
                )
            if _is_prohibited_name(node.name):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE005_BANNED_IDENTIFIER",
                    message=f"Class name `{node.name}` is prohibited inside evolved modules.",
                )
            if node.keywords:
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message=(
                        f"Class keyword arguments (e.g. `metaclass=`) on `{node.name}` are prohibited "
                        "(prevents import-time closure caching)."
                    ),
                )
            if any(not _is_static_annotation_expr(base) for base in node.bases):
                return StaticPolicyReport(
                    ok=False,
                    rule_id="VE007_MUTABLE_GLOBAL",
                    message=f"Dynamic expression in base class list of `{node.name}` is prohibited.",
                )
            if node.decorator_list:
                dec_key = (node.name, tuple(ast.dump(d) for d in node.decorator_list))
                if dec_key not in profile.helper_decorators:
                    return StaticPolicyReport(
                        ok=False,
                        rule_id="VE007_MUTABLE_GLOBAL",
                        message=(
                            f"Injected decorator on helper class `{node.name}` is prohibited "
                            "(prevents import-time closure caching)."
                        ),
                    )

        if isinstance(node, ast.ClassDef):
            child_in_class = True
            child_in_class_init = False
        elif isinstance(node, ast.FunctionDef):
            child_in_class = False
            child_in_class_init = in_class and node.name == "__init__" and _init_first_param_is_self(node)
        elif isinstance(node, (ast.AsyncFunctionDef, ast.Lambda)):
            child_in_class = False
            child_in_class_init = False
        else:
            child_in_class = in_class
            child_in_class_init = in_class_init

        for child in ast.iter_child_nodes(node):
            stack.append((child, next_depth, child_in_class, child_in_class_init))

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
