from __future__ import annotations

import builtins
import json
import math
import secrets
from dataclasses import dataclass

from verievolve.config import VeriEvolveConfig
from verievolve.policy import StaticPolicyReport, analyze_static_policy
from verievolve.sandbox import SandboxDriver, create_sandbox_driver

WORKER_HARNESS = r"""
import ast
import builtins
import copy
import gc
import json
import math
import random
import sys
import time
import tracemalloc
import types

payload = json.loads(sys.stdin.read())
mem_mb = int(payload["memory_limit_mb"])

try:
    import resource
    import signal
    timeout_f = max(0.5, float(payload["timeout_sec"]))
    cpu_sec = max(2, int(math.ceil(timeout_f)))
    # Distinct soft/hard limits ensure the Linux kernel delivers SIGXCPU before SIGKILL.
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_sec, cpu_sec + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    if hasattr(signal, "setitimer") and hasattr(signal, "ITIMER_REAL"):
        signal.setitimer(signal.ITIMER_REAL, timeout_f)
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (mem_mb * 1024 * 1024, mem_mb * 1024 * 1024))
except Exception:
    pass

ALLOWED_IMPORTS = set(payload["allowed_imports"])
_REAL_IMPORT = builtins.__import__

def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0 or name.split(".")[0] not in ALLOWED_IMPORTS:
        raise ImportError(f"Policy blocked runtime import: {name}")
    return _REAL_IMPORT(name, globals, locals, fromlist, level)

SAFE_BUILTINS = {
    "abs": abs, "all": all, "any": any, "bool": bool, "bytes": bytes,
    "chr": chr, "dict": dict, "divmod": divmod, "enumerate": enumerate,
    "filter": filter, "float": float, "frozenset": frozenset, "hash": hash,
    "hex": hex, "int": int, "isinstance": isinstance, "issubclass": issubclass,
    "iter": iter, "len": len, "list": list, "map": map, "max": max, "min": min,
    "next": next, "ord": ord, "pow": pow, "range": range, "repr": repr,
    "reversed": reversed, "round": round, "set": set, "slice": slice,
    "sorted": sorted, "str": str, "sum": sum, "tuple": tuple, "type": type,
    "zip": zip, "Exception": Exception, "ValueError": ValueError,
    "TypeError": TypeError, "IndexError": IndexError, "KeyError": KeyError,
    "ZeroDivisionError": ZeroDivisionError, "__import__": _guarded_import,
}

def _emit(result: dict) -> None:
    sys.stdout.write("\n__VERIEVOLVE_RESULT__:" + json.dumps(result) + "\n")
    sys.stdout.flush()

def _values_equal(expected, actual, rtol: float, atol: float) -> bool:
    if type(expected) is not type(actual):
        return False
    if isinstance(expected, float):
        if math.isnan(expected) and math.isnan(actual):
            return True
        return math.isclose(expected, actual, rel_tol=rtol, abs_tol=atol)
    if isinstance(expected, (list, tuple)):
        if len(expected) != len(actual):
            return False
        return all(_values_equal(e, a, rtol, atol) for e, a in zip(expected, actual))
    if isinstance(expected, dict):
        if expected.keys() != actual.keys():
            return False
        return all(_values_equal(expected[k], actual[k], rtol, atol) for k in expected)
    return expected == actual

def _synthesize_from_annotations(baseline_src: str, fn_name: str, rng: random.Random, mode: str):
    tree = ast.parse(baseline_src)
    fn_node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fn_name)
    scale = {"smoke": 8, "fuzz": 180, "bench": 2200, "inst": 500}[mode]
    count = {"smoke": 6, "fuzz": 16, "bench": int(payload["benchmark_pairs"]), "inst": 1}[mode]

    def _gen_ann(ann, n_len: int):
        if isinstance(ann, ast.Name):
            if ann.id == "int":
                return rng.randint(1, max(2, n_len // 3))
            if ann.id == "float":
                return rng.uniform(-1000.0, 1000.0)
            if ann.id == "str":
                alphabet = "abcdefXYZ0123"
                return "".join(rng.choice(alphabet) for _ in range(n_len))
            if ann.id == "bool":
                return bool(rng.getrandbits(1))
        if isinstance(ann, ast.Subscript) and isinstance(ann.value, ast.Name):
            container = ann.value.id
            if container == "list":
                inner = ann.slice
                if isinstance(inner, ast.Name) and inner.id == "float":
                    return [rng.uniform(-1e4, 1e4) for _ in range(n_len)]
                return [rng.randint(-50_000, 50_000) for _ in range(n_len)]
        return [rng.randint(-10_000, 10_000) for _ in range(n_len)]

    cases = []
    for idx in range(count):
        cur_len = 0 if (mode == "smoke" and idx == 0) else max(1, scale + rng.randint(-scale // 5, scale // 5))
        args = tuple(_gen_ann(arg.annotation, cur_len) for arg in fn_node.args.args)
        cases.append((args, {}))
    return cases

def _collect_code_objects(co: types.CodeType) -> list[types.CodeType]:
    acc = [co]
    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            acc.extend(_collect_code_objects(c))
    return acc

def _count_instructions(code_root: types.CodeType, fn, args: tuple, kwargs: dict) -> int:
    targets = set(c for c in _collect_code_objects(code_root) if c is not code_root)
    call_args = copy.deepcopy(args)
    call_kwargs = copy.deepcopy(kwargs)
    total = 0

    if hasattr(sys, "monitoring"):
        mon = sys.monitoring
        tool_id = next((tid for tid in range(5, -1, -1) if mon.get_tool(tid) is None), None)
        if tool_id is None:
            return -1

        def _cb(code, offset):
            nonlocal total
            total += 1

        mon.use_tool_id(tool_id, "verievolve_inst")
        try:
            mon.register_callback(tool_id, mon.events.INSTRUCTION, _cb)
            for c in targets:
                mon.set_local_events(tool_id, c, mon.events.INSTRUCTION)
            fn(*call_args, **call_kwargs)
        finally:
            for c in targets:
                mon.set_local_events(tool_id, c, 0)
            mon.set_events(tool_id, 0)
            mon.register_callback(tool_id, mon.events.INSTRUCTION, None)
            mon.free_tool_id(tool_id)
        return total

    # Python 3.10 / 3.11 deterministic bytecode opcode tracer fallback
    def _opcode_tracer(frame, event, arg):
        nonlocal total
        if frame.f_code in targets:
            frame.f_trace_opcodes = True
            if event == "opcode":
                total += 1
        return _opcode_tracer

    prev_trace = sys.gettrace()
    sys.settrace(_opcode_tracer)
    try:
        fn(*call_args, **call_kwargs)
    finally:
        sys.settrace(prev_trace)
    return total

def _measure_peak_memory_kb(fn, args: tuple, kwargs: dict) -> float:
    c_args = copy.deepcopy(args)
    c_kwargs = copy.deepcopy(kwargs)
    tracemalloc.start()
    try:
        fn(*c_args, **c_kwargs)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return round(peak_bytes / 1024.0, 3)

def _run() -> None:
    base_src = payload["baseline_source"]
    cand_src = payload["candidate_source"]
    harness_src = payload.get("harness_source") or ""
    fn_name = payload["target_fn"]
    rtol = float(payload["float_rtol"])
    atol = float(payload["float_atol"])
    nonce_seed = int(payload["nonce_seed"])

    base_ns = {"__builtins__": SAFE_BUILTINS}
    cand_ns = {"__builtins__": SAFE_BUILTINS}

    try:
        base_code = compile(base_src, "<baseline>", "exec")
        exec(base_code, base_ns)
        cand_code = compile(cand_src, "<candidate>", "exec")
        exec(cand_code, cand_ns)
    except Exception as exc:
        _emit({"ok": False, "stage": "stage1_compile", "reason": repr(exc)})
        return

    base_fn = base_ns.get(fn_name)
    cand_fn = cand_ns.get(fn_name)
    if not callable(base_fn) or not callable(cand_fn):
        _emit({"ok": False, "stage": "stage1_compile", "reason": f"`{fn_name}` is not callable."})
        return

    input_provider = None
    if harness_src.strip():
        harness_ns = {"__builtins__": builtins, "random": random}
        exec(compile(harness_src, "<harness>", "exec"), harness_ns)
        input_provider = harness_ns.get("generate_inputs")
    elif callable(base_ns.get("__verievolve_inputs__")):
        input_provider = base_ns["__verievolve_inputs__"]

    def _get_inputs(seed_val: int, mode: str):
        rng = random.Random(seed_val)
        if input_provider is not None:
            return input_provider(rng, mode)
        return _synthesize_from_annotations(base_src, fn_name, rng, mode)

    # Stage 1: Smoke, Immutability & Stateless Idempotency Check
    for idx, (args, kwargs) in enumerate(_get_inputs(104729, "smoke")):
        orig_args = copy.deepcopy(args)
        orig_kwargs = copy.deepcopy(kwargs)
        expected = base_fn(*copy.deepcopy(args), **copy.deepcopy(kwargs))
        try:
            cand_args = copy.deepcopy(args)
            cand_kwargs = copy.deepcopy(kwargs)
            got_first = cand_fn(*cand_args, **cand_kwargs)
            got_second = cand_fn(*copy.deepcopy(args), **copy.deepcopy(kwargs))
        except Exception as exc:
            _emit({"ok": False, "stage": "stage1_contract", "reason": f"Smoke #{idx} raised {exc!r}"})
            return

        if cand_args != orig_args or cand_kwargs != orig_kwargs:
            _emit({"ok": False, "stage": "stage1_contract", "reason": "Candidate mutated caller input arguments in-place."})
            return
        if not _values_equal(expected, got_first, rtol, atol):
            _emit({"ok": False, "stage": "stage1_contract", "reason": f"Output mismatch on smoke fixture #{idx}."})
            return
        if not _values_equal(got_first, got_second, rtol, atol):
            _emit({"ok": False, "stage": "stage1_contract", "reason": "Non-deterministic or stateful behavior across repeated calls."})
            return

    # Stage 2: Property-Based Adversarial Differential Oracle (Fixed + CSPRNG Nonce Seeds)
    fuzz_iters = int(payload["fuzz_iterations"])
    for seed_val in (20261219, nonce_seed):
        cases = _get_inputs(seed_val, "fuzz")[:fuzz_iters]
        for idx, (args, kwargs) in enumerate(cases):
            orig_args = copy.deepcopy(args)
            orig_kwargs = copy.deepcopy(kwargs)
            expected = base_fn(*copy.deepcopy(args), **copy.deepcopy(kwargs))
            try:
                cand_args = copy.deepcopy(args)
                cand_kwargs = copy.deepcopy(kwargs)
                got = cand_fn(*cand_args, **cand_kwargs)
            except Exception as exc:
                _emit({"ok": False, "stage": "stage2_differential_fuzz", "reason": f"Fuzz case #{idx} raised {exc!r}"})
                return
            if cand_args != orig_args or cand_kwargs != orig_kwargs or not _values_equal(expected, got, rtol, atol):
                _emit({"ok": False, "stage": "stage2_differential_fuzz", "reason": f"Differential mismatch on randomized fuzz case #{idx}."})
                return

    # Stage 3A: Interleaved AB/BA Paired Statistical Benchmark over DISTINCT trial inputs
    # Using distinct trial inputs defeats cross-call memoization / lookup-table cheats.
    pairs_k = int(payload["benchmark_pairs"])
    bench_cases = _get_inputs(99117733, "bench")
    while len(bench_cases) < pairs_k:
        bench_cases.extend(_get_inputs(99117733 + len(bench_cases), "bench"))
    bench_cases = bench_cases[:pairs_k]

    # Warmup on separate ephemeral input (never reused in timed trials)
    warm_args, warm_kwargs = _get_inputs(777777, "smoke")[-1]
    base_fn(*copy.deepcopy(warm_args), **copy.deepcopy(warm_kwargs))
    cand_fn(*copy.deepcopy(warm_args), **copy.deepcopy(warm_kwargs))

    base_samples_ns = []
    cand_samples_ns = []

    gc_was_on = gc.isenabled()
    gc.disable()
    try:
        for k, (b_args, b_kwargs) in enumerate(bench_cases):
            in_base_a = copy.deepcopy(b_args)
            in_base_kw = copy.deepcopy(b_kwargs)
            in_cand_a = copy.deepcopy(b_args)
            in_cand_kw = copy.deepcopy(b_kwargs)

            if k % 2 == 0:
                t0 = time.perf_counter_ns()
                out_base = base_fn(*in_base_a, **in_base_kw)
                t1 = time.perf_counter_ns()
                t2 = time.perf_counter_ns()
                out_cand = cand_fn(*in_cand_a, **in_cand_kw)
                t3 = time.perf_counter_ns()
                b_ns, c_ns = (t1 - t0), (t3 - t2)
            else:
                t0 = time.perf_counter_ns()
                out_cand = cand_fn(*in_cand_a, **in_cand_kw)
                t1 = time.perf_counter_ns()
                t2 = time.perf_counter_ns()
                out_base = base_fn(*in_base_a, **in_base_kw)
                t3 = time.perf_counter_ns()
                c_ns, b_ns = (t1 - t0), (t3 - t2)

            if not _values_equal(out_base, out_cand, rtol, atol):
                _emit({"ok": False, "stage": "stage3_benchmark", "reason": f"Output diverged during timed benchmark trial #{k}."})
                return

            base_samples_ns.append(max(1, b_ns))
            cand_samples_ns.append(max(1, c_ns))
    finally:
        if gc_was_on:
            gc.enable()

    # Stage 3B: Isolated Peak Memory Tracking (tracemalloc)
    inst_args, inst_kwargs = _get_inputs(445566, "inst")[0]
    base_mem_kb = _measure_peak_memory_kb(base_fn, inst_args, inst_kwargs)
    cand_mem_kb = _measure_peak_memory_kb(cand_fn, inst_args, inst_kwargs)

    # Stage 3C: Exact Bytecode Instruction Count (runs LAST so PEP 669 specialization never skews timing)
    base_inst = _count_instructions(base_code, base_fn, inst_args, inst_kwargs)
    cand_inst = _count_instructions(cand_code, cand_fn, inst_args, inst_kwargs)

    _emit({
        "ok": True,
        "base_samples_ns": base_samples_ns,
        "cand_samples_ns": cand_samples_ns,
        "base_mem_kb": base_mem_kb,
        "cand_mem_kb": cand_mem_kb,
        "base_instructions": base_inst,
        "cand_instructions": cand_inst,
    })

_run()
"""


def _paired_one_sided_pvalue(base_ns: list[int], cand_ns: list[int]) -> tuple[float, float]:
    """
    One-sided paired t-test testing H1: candidate latency < baseline latency
    (i.e. mean(base - cand) > 0), using Student-t normal/Cornish-Fisher tail approximation.
    Returns (t_statistic, p_value).
    """
    diffs = [float(b - c) for b, c in zip(base_ns, cand_ns)]
    n = len(diffs)
    if n < 2:
        return 0.0, 0.5
    mean_d = sum(diffs) / n
    var_d = sum((d - mean_d) ** 2 for d in diffs) / (n - 1)
    if var_d <= 0.0:
        return (99.0, 0.0) if mean_d > 0 else (-99.0, 1.0)
    se = math.sqrt(var_d / n)
    t_stat = mean_d / se
    df = n - 1
    # Accurate Wallace normal transformation for Student's t cumulative tail:
    # z = sign(t) * sqrt(df * ln(1 + t^2 / df)) * (1 - 1 / (4 * df))
    z = math.copysign(
        math.sqrt(df * math.log1p((t_stat * t_stat) / df)) * (1.0 - 1.0 / (4.0 * df)),
        t_stat,
    )
    p_one_sided = 0.5 * math.erfc(z / math.sqrt(2.0))
    return round(t_stat, 4), round(min(max(p_one_sided, 0.0), 1.0), 6)


def _optional_z3_check(harness_source: str | None, candidate_source: str, allowed_imports: frozenset[str]) -> tuple[bool, str]:
    """
    Executes optional Z3 formal equivalence assertion if `z3-solver` is installed
    and the user's harness defines `verify_with_z3(z3_module, candidate_fn) -> tuple[bool, str]`.
    """
    if not harness_source or "verify_with_z3" not in harness_source:
        return True, "skipped_no_z3_spec"
    try:
        import z3  # type: ignore
    except ImportError:
        return True, "skipped_z3_not_installed"

    harness_ns: dict = {}
    exec(compile(harness_source, "<z3_harness>", "exec"), harness_ns)  # noqa: S102
    hook = harness_ns.get("verify_with_z3")
    if not callable(hook):
        return True, "skipped_no_callable_hook"

    real_import = builtins.__import__

    def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):  # type: ignore[no-untyped-def]
        if level != 0 or name.split(".")[0] not in allowed_imports:
            raise ImportError(f"Policy blocked Z3-stage import: {name}")
        return real_import(name, globals, locals, fromlist, level)

    safe_builtins = {
        "abs": abs, "all": all, "any": any, "bool": bool, "bytes": bytes,
        "chr": chr, "dict": dict, "divmod": divmod, "enumerate": enumerate,
        "filter": filter, "float": float, "frozenset": frozenset, "hash": hash,
        "hex": hex, "int": int, "isinstance": isinstance, "issubclass": issubclass,
        "iter": iter, "len": len, "list": list, "map": map, "max": max, "min": min,
        "next": next, "ord": ord, "pow": pow, "range": range, "repr": repr,
        "reversed": reversed, "round": round, "set": set, "slice": slice,
        "sorted": sorted, "str": str, "sum": sum, "tuple": tuple, "type": type,
        "zip": zip, "Exception": Exception, "ValueError": ValueError,
        "TypeError": TypeError, "IndexError": IndexError, "KeyError": KeyError,
        "ZeroDivisionError": ZeroDivisionError, "__import__": _guarded_import,
    }

    cand_ns: dict = {"__builtins__": safe_builtins}
    exec(compile(candidate_source, "<z3_cand>", "exec"), cand_ns)  # noqa: S102
    ok, msg = hook(z3, cand_ns)
    return bool(ok), str(msg)


@dataclass(frozen=True)
class EvalOutcome:
    ok: bool
    stage: str
    rule_id: str
    reason: str
    sandbox_driver: str
    baseline_median_ns: int = 0
    candidate_median_ns: int = 0
    speedup_x: float = 1.0
    p_value: float = 1.0
    t_stat: float = 0.0
    statistically_significant: bool = False
    baseline_instructions: int = -1
    candidate_instructions: int = -1
    instruction_reduction_x: float = 1.0
    peak_memory_kb: float = 0.0
    ast_nodes: int = 0
    cyclomatic_complexity: int = 0
    max_loop_depth: int = 0
    z3_status: str = "not_run"
    niche: tuple[int, int, int] = (0, 0, 0)


class VerificationCascade:
    def __init__(
        self,
        baseline_source: str,
        target_fn: str,
        config: VeriEvolveConfig,
        harness_source: str | None = None,
        sandbox: SandboxDriver | None = None,
    ) -> None:
        self.baseline_source = baseline_source
        self.target_fn = target_fn
        self.config = config
        self.harness_source = harness_source
        self.sandbox = sandbox or create_sandbox_driver(config.sandbox)

    def _compute_niche(self, policy_rep: StaticPolicyReport, peak_mem_kb: float) -> tuple[int, int, int]:
        comp_bin = 0 if policy_rep.cyclomatic_complexity <= 5 else (1 if policy_rep.cyclomatic_complexity <= 12 else 2)
        loop_bin = min(policy_rep.max_loop_depth, 2)
        mem_bin = 0 if peak_mem_kb < 32.0 else (1 if peak_mem_kb < 256.0 else 2)
        return (comp_bin, loop_bin, mem_bin)

    def evaluate(self, candidate_source: str) -> EvalOutcome:
        # Stage 0: Static AST Security & Complexity Policy Gate
        pol_rep = analyze_static_policy(
            candidate_source=candidate_source,
            baseline_source=self.baseline_source,
            target_fn=self.target_fn,
            policy=self.config.policy,
        )
        if not pol_rep.ok:
            return EvalOutcome(
                ok=False,
                stage="stage0_policy",
                rule_id=pol_rep.rule_id,
                reason=pol_rep.message,
                sandbox_driver=self.sandbox.name,
                ast_nodes=pol_rep.ast_nodes,
                cyclomatic_complexity=pol_rep.cyclomatic_complexity,
            )

        # Stages 1-3: Isolated Worker Execution
        nonce_seed = secrets.randbits(64)
        payload = json.dumps({
            "baseline_source": self.baseline_source,
            "candidate_source": candidate_source,
            "harness_source": self.harness_source or "",
            "target_fn": self.target_fn,
            "allowed_imports": sorted(self.config.policy.allowed_imports),
            "float_rtol": self.config.policy.float_rtol,
            "float_atol": self.config.policy.float_atol,
            "fuzz_iterations": self.config.verification.fuzz_iterations,
            "benchmark_pairs": self.config.verification.benchmark_pairs,
            "timeout_sec": self.config.sandbox.timeout_sec,
            "memory_limit_mb": self.config.sandbox.memory_limit_mb,
            "nonce_seed": nonce_seed,
        })

        raw_res = self.sandbox.execute_worker(WORKER_HARNESS, payload)
        if raw_res.timed_out:
            return EvalOutcome(
                ok=False,
                stage="stage1_sandbox_timeout",
                rule_id="VE010_TIMEOUT",
                reason=raw_res.stderr,
                sandbox_driver=raw_res.driver_name,
            )

        marker = "__VERIEVOLVE_RESULT__:"
        if marker not in raw_res.stdout:
            err_tail = (raw_res.stderr or "Sandbox worker terminated abruptly.").strip().splitlines()[-1:]
            return EvalOutcome(
                ok=False,
                stage="stage1_sandbox_crash",
                rule_id="VE011_WORKER_CRASH",
                reason=err_tail[0] if err_tail else "Worker crash",
                sandbox_driver=raw_res.driver_name,
            )

        worker_data = json.loads(raw_res.stdout.rsplit(marker, 1)[1].strip())
        if not worker_data.get("ok"):
            return EvalOutcome(
                ok=False,
                stage=str(worker_data.get("stage", "worker_gate")),
                rule_id="VE012_SEMANTIC_MISMATCH",
                reason=str(worker_data.get("reason", "Verification failed")),
                sandbox_driver=raw_res.driver_name,
            )

        peak_mem_kb = float(worker_data["cand_mem_kb"])
        if peak_mem_kb > self.config.policy.max_memory_kb:
            return EvalOutcome(
                ok=False,
                stage="stage3_memory_cap",
                rule_id="VE013_MEMORY_CAP",
                reason=f"Peak memory {peak_mem_kb:.1f} KB exceeded cap {self.config.policy.max_memory_kb} KB.",
                sandbox_driver=raw_res.driver_name,
                peak_memory_kb=peak_mem_kb,
            )

        # Optional Stage 4: Z3 Symbolic Equivalence Gate
        z3_status = "disabled"
        if self.config.verification.enable_z3_check:
            z3_ok, z3_status = _optional_z3_check(
                self.harness_source, candidate_source, self.config.policy.allowed_imports
            )
            if not z3_ok:
                return EvalOutcome(
                    ok=False,
                    stage="stage4_z3_formal",
                    rule_id="VE014_FORMAL_COUNTEREXAMPLE",
                    reason=f"Z3 solver found counterexample: {z3_status}",
                    sandbox_driver=raw_res.driver_name,
                    z3_status=z3_status,
                )

        base_samples = [int(x) for x in worker_data["base_samples_ns"]]
        cand_samples = [int(x) for x in worker_data["cand_samples_ns"]]
        base_med = sorted(base_samples)[len(base_samples) // 2]
        cand_med = sorted(cand_samples)[len(cand_samples) // 2]
        speedup = round(base_med / max(cand_med, 1), 4)

        t_stat, p_val = _paired_one_sided_pvalue(base_samples, cand_samples)
        is_sig = (
            p_val <= self.config.verification.significance_alpha
            and speedup >= self.config.verification.min_speedup_x
        )

        base_inst = int(worker_data["base_instructions"])
        cand_inst = int(worker_data["cand_instructions"])
        inst_ratio = round(base_inst / max(cand_inst, 1), 4) if (base_inst > 0 and cand_inst > 0) else 1.0

        niche = self._compute_niche(pol_rep, peak_mem_kb)
        return EvalOutcome(
            ok=True,
            stage="verified",
            rule_id="OK",
            reason="Passed all deterministic, differential, and statistical verification gates.",
            sandbox_driver=raw_res.driver_name,
            baseline_median_ns=base_med,
            candidate_median_ns=cand_med,
            speedup_x=speedup,
            p_value=p_val,
            t_stat=t_stat,
            statistically_significant=is_sig,
            baseline_instructions=base_inst,
            candidate_instructions=cand_inst,
            instruction_reduction_x=inst_ratio,
            peak_memory_kb=peak_mem_kb,
            ast_nodes=pol_rep.ast_nodes,
            cyclomatic_complexity=pol_rep.cyclomatic_complexity,
            max_loop_depth=pol_rep.max_loop_depth,
            z3_status=z3_status,
            niche=niche,
        )
