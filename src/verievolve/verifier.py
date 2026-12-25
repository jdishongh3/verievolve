from __future__ import annotations

import builtins
import json
import math
import secrets
import threading
from dataclasses import dataclass
from typing import Any

from verievolve.config import VeriEvolveConfig
from verievolve.policy import (
    BaselineProfile,
    StaticPolicyReport,
    analyze_static_policy,
    build_baseline_profile,
)
from verievolve.sandbox import SandboxDriver, create_sandbox_driver

WORKER_HARNESS = r"""
import builtins
import gc
import json
import math
import random
import sys
import time
import tracemalloc
import types


def _main() -> None:
    _sys = sys
    _json = json
    _builtins = builtins
    _real_import = _builtins.__import__
    _stdout = _sys.stdout

    payload = _json.loads(_sys.stdin.read())
    result_token = str(payload["result_token"])
    mem_mb = int(payload["memory_limit_mb"])

    try:
        import resource
        import signal
        timeout_f = max(0.5, float(payload["timeout_sec"]))
        cpu_sec = max(2, int(math.ceil(timeout_f)))
        # Distinct soft/hard limits ensure the Linux kernel delivers SIGXCPU before SIGKILL.
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_sec, cpu_sec + 1))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
        if hasattr(resource, "RLIMIT_CORE"):
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if hasattr(signal, "setitimer") and hasattr(signal, "ITIMER_REAL"):
            signal.setitimer(signal.ITIMER_REAL, timeout_f)
        if _sys.platform.startswith("linux"):
            resource.setrlimit(resource.RLIMIT_AS, (mem_mb * 1024 * 1024, mem_mb * 1024 * 1024))
    except Exception:
        pass

    allowed_imports = frozenset(payload["allowed_imports"])
    base_src = payload["baseline_source"]
    cand_src = payload["candidate_source"]
    harness_src = payload.get("harness_source") or ""
    fn_name = payload["target_fn"]
    rtol = float(payload["float_rtol"])
    atol = float(payload["float_atol"])
    nonce_seed = int(payload["nonce_seed"])
    is_seed = bool(payload.get("is_seed", False))
    cached_base_inst = payload.get("cached_base_instructions")
    cached_base_mem = payload.get("cached_base_mem_kb")

    # Pre-import allowlisted stdlib modules and helper modules BEFORE arming the irreversible
    # CPython audit hook so allowlisted imports hit sys.modules with zero filesystem open() calls.
    for mod_name in allowed_imports:
        try:
            _real_import(mod_name, None, None, (), 0)
        except Exception:
            pass
    import copy as _copy_mod
    _ast_mod = None
    _synth_arg_specs: list[tuple[str, str | None]] | None = None
    if not harness_src.strip():
        import ast as _ast_mod
        _base_tree = _ast_mod.parse(base_src)
        _base_fn_node = next(
            n for n in _base_tree.body if isinstance(n, _ast_mod.FunctionDef) and n.name == fn_name
        )
        _synth_arg_specs = []
        for _arg in _base_fn_node.args.args:
            _ann = _arg.annotation
            if isinstance(_ann, _ast_mod.Name):
                _synth_arg_specs.append((_ann.id, None))
            elif isinstance(_ann, _ast_mod.Subscript) and isinstance(_ann.value, _ast_mod.Name):
                _inner = _ann.slice.id if isinstance(_ann.slice, _ast_mod.Name) else None
                _synth_arg_specs.append((_ann.value.id, _inner))
            else:
                _synth_arg_specs.append(("list", "int"))

    def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level != 0 or name.split(".")[0] not in allowed_imports:
            raise ImportError(f"Policy blocked runtime import: {name}")
        return _real_import(name, globals, locals, fromlist, level)

    def _safe_type(obj):
        return _builtins.type(obj)

    safe_builtins = {
        "abs": abs, "all": all, "any": any, "bool": bool, "bytes": bytes,
        "chr": chr, "dict": dict, "divmod": divmod, "enumerate": enumerate,
        "filter": filter, "float": float, "frozenset": frozenset, "hash": hash,
        "hex": hex, "int": int, "isinstance": isinstance, "issubclass": issubclass,
        "iter": iter, "len": len, "list": list, "map": map, "max": max, "min": min,
        "next": next, "ord": ord, "pow": pow, "range": range, "repr": repr,
        "reversed": reversed, "round": round, "set": set, "slice": slice,
        "sorted": sorted, "str": str, "sum": sum, "tuple": tuple, "type": _safe_type,
        "zip": zip, "Exception": Exception, "ValueError": ValueError,
        "TypeError": TypeError, "IndexError": IndexError, "KeyError": KeyError,
        "ZeroDivisionError": ZeroDivisionError, "__import__": _guarded_import,
    }

    def _emit(result: dict) -> None:
        _stdout.write(f"\n__VE_RES_{result_token}__:" + _json.dumps(result) + "\n")
        _stdout.flush()

    _atomic_types = {int, float, str, bytes, bool, type(None), complex}
    _exact_eq_types = {int, str, bytes, bool, type(None)}

    def _fast_clone(obj, _depth: int = 0):
        if _depth > 32:
            return _copy_mod.deepcopy(obj)
        t = type(obj)
        if t in _atomic_types:
            return obj
        if t is list:
            if not obj or set(map(type, obj)) <= _atomic_types:
                return obj.copy()
            return [_fast_clone(x, _depth + 1) for x in obj]
        if t is tuple:
            if not obj or set(map(type, obj)) <= _atomic_types:
                return obj
            return tuple(_fast_clone(x, _depth + 1) for x in obj)
        if t is dict:
            return {_fast_clone(k, _depth + 1): _fast_clone(v, _depth + 1) for k, v in obj.items()}
        if t is set:
            if not obj or set(map(type, obj)) <= _atomic_types:
                return obj.copy()
            return {_fast_clone(x, _depth + 1) for x in obj}
        return _copy_mod.deepcopy(obj)

    def _values_equal(expected, actual, rtol: float, atol: float) -> bool:
        t_exp = type(expected)
        if t_exp is not type(actual):
            return False
        if t_exp is float:
            if math.isnan(expected) and math.isnan(actual):
                return True
            return math.isclose(expected, actual, rel_tol=rtol, abs_tol=atol)
        if t_exp is list or t_exp is tuple:
            if len(expected) != len(actual):
                return False
            if not expected:
                return True
            exp_types = set(map(type, expected))
            if len(exp_types) == 1:
                only_t = next(iter(exp_types))
                if only_t in _exact_eq_types and set(map(type, actual)) == exp_types:
                    return expected == actual
            return all(_values_equal(e, a, rtol, atol) for e, a in zip(expected, actual))
        if t_exp is dict:
            if expected.keys() != actual.keys():
                return False
            return all(_values_equal(expected[k], actual[k], rtol, atol) for k in expected)
        return expected == actual

    def _synthesize_from_annotations(rng: random.Random, mode: str):
        specs = _synth_arg_specs or [("list", "int")]
        scale = {"smoke": 8, "fuzz": 180, "bench": 2200, "inst": 500}[mode]
        count = {"smoke": 6, "fuzz": 16, "bench": int(payload["benchmark_pairs"]), "inst": 1}[mode]

        def _gen_spec(kind: str, inner: str | None, n_len: int):
            if kind == "int":
                return rng.randint(1, max(2, n_len // 3))
            if kind == "float":
                return rng.uniform(-1000.0, 1000.0)
            if kind == "str":
                alphabet = "abcdefXYZ0123"
                return "".join(rng.choice(alphabet) for _ in range(n_len))
            if kind == "bool":
                return bool(rng.getrandbits(1))
            if kind == "list":
                if inner == "float":
                    return [rng.uniform(-1e4, 1e4) for _ in range(n_len)]
                return [rng.randint(-50_000, 50_000) for _ in range(n_len)]
            return [rng.randint(-10_000, 10_000) for _ in range(n_len)]

        cases = []
        for idx in range(count):
            cur_len = 0 if (mode == "smoke" and idx == 0) else max(1, scale + rng.randint(-scale // 5, scale // 5))
            args = tuple(_gen_spec(k, inner, cur_len) for k, inner in specs)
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
        call_args = _fast_clone(args)
        call_kwargs = _fast_clone(kwargs)
        total = 0

        if hasattr(_sys, "monitoring"):
            mon = _sys.monitoring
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

        prev_trace = _sys.gettrace()
        _sys.settrace(_opcode_tracer)
        try:
            fn(*call_args, **call_kwargs)
        finally:
            _sys.settrace(prev_trace)
        return total

    def _measure_peak_memory_kb(fn, args: tuple, kwargs: dict) -> float:
        c_args = _fast_clone(args)
        c_kwargs = _fast_clone(kwargs)
        tracemalloc.start()
        try:
            fn(*c_args, **c_kwargs)
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        return round(peak_bytes / 1024.0, 3)

    # Compile & load trusted baseline + harness BEFORE arming the irreversible audit hook.
    base_ns = {"__builtins__": safe_builtins}
    cand_ns = {"__builtins__": safe_builtins}
    try:
        base_code = compile(base_src, "<baseline>", "exec")
        exec(base_code, base_ns)
        input_provider = None
        if harness_src.strip():
            harness_ns = {"__builtins__": _builtins, "random": random}
            exec(compile(harness_src, "<harness>", "exec"), harness_ns)
            input_provider = harness_ns.get("generate_inputs")
        elif callable(base_ns.get("__verievolve_inputs__")):
            input_provider = base_ns["__verievolve_inputs__"]
        cand_code = compile(cand_src, "<candidate>", "exec")
    except Exception as exc:
        _emit({"ok": False, "stage": "stage1_compile", "reason": repr(exc)})
        return

    # Arm stateless, permanent, irreversible CPython audit hook (no mutable toggle to flip).
    _blocked_audit_events = frozenset({
        "open",
        "os.system", "os.popen", "os.fork", "os.forkpty", "os.spawn",
        "os.remove", "os.unlink", "os.rmdir", "os.rename", "os.replace",
        "os.mkdir", "os.chmod", "os.chown", "os.truncate", "os.kill", "os.killpg",
        "subprocess.Popen", "socket.connect", "socket.bind", "socket.getaddrinfo",
        "socket.sendmsg", "socket.sendto", "urllib.Request",
        "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function",
        "sys._getframe", "sys._current_frames", "code.__new__", "compile",
        "shutil.rmtree", "shutil.move", "shutil.copyfile", "webbrowser.open",
    })
    _permitted_exec = cand_code

    def _irreversible_audit_hook(event: str, args: tuple) -> None:
        if event in _blocked_audit_events:
            raise PermissionError(f"Blocked by VeriEvolve irreversible runtime audit hook: {event}")
        if event == "exec":
            if args and args[0] is _permitted_exec:
                return
            raise PermissionError("Blocked nested exec() by VeriEvolve irreversible runtime audit hook.")

    if hasattr(_sys, "addaudithook"):
        _sys.addaudithook(_irreversible_audit_hook)

    try:
        exec(cand_code, cand_ns)
    except Exception as exc:
        _emit({"ok": False, "stage": "stage1_compile", "reason": repr(exc)})
        return

    base_fn = base_ns.get(fn_name)
    cand_fn = cand_ns.get(fn_name)
    if not callable(base_fn) or not callable(cand_fn):
        _emit({"ok": False, "stage": "stage1_compile", "reason": f"`{fn_name}` is not callable."})
        return

    def _get_inputs(seed_val: int, mode: str):
        rng = random.Random(seed_val)
        if input_provider is not None:
            return input_provider(rng, mode)
        return _synthesize_from_annotations(rng, mode)

    # Stage 1: Smoke, Immutability & Stateless Idempotency Check
    smoke_cases = _get_inputs(104729, "smoke")
    for idx, (args, kwargs) in enumerate(smoke_cases):
        orig_args = _fast_clone(args)
        orig_kwargs = _fast_clone(kwargs)
        expected = base_fn(*_fast_clone(args), **_fast_clone(kwargs))
        try:
            cand_args = _fast_clone(args)
            cand_kwargs = _fast_clone(kwargs)
            got_first = cand_fn(*cand_args, **cand_kwargs)
            got_second = cand_fn(*_fast_clone(args), **_fast_clone(kwargs))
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
    if not is_seed and fuzz_iters > 0:
        for seed_val in (20261219, nonce_seed):
            cases = _get_inputs(seed_val, "fuzz")[:fuzz_iters]
            for idx, (args, kwargs) in enumerate(cases):
                orig_args = _fast_clone(args)
                orig_kwargs = _fast_clone(kwargs)
                expected = base_fn(*_fast_clone(args), **_fast_clone(kwargs))
                try:
                    cand_args = _fast_clone(args)
                    cand_kwargs = _fast_clone(kwargs)
                    got = cand_fn(*cand_args, **cand_kwargs)
                except Exception as exc:
                    _emit({"ok": False, "stage": "stage2_differential_fuzz", "reason": f"Fuzz case #{idx} raised {exc!r}"})
                    return
                if (
                    cand_args != orig_args
                    or cand_kwargs != orig_kwargs
                    or not _values_equal(expected, got, rtol, atol)
                ):
                    _emit({"ok": False, "stage": "stage2_differential_fuzz", "reason": f"Differential mismatch on randomized fuzz case #{idx}."})
                    return

    # Stage 3A: Interleaved AB/BA Paired Statistical Benchmark over DISTINCT trial inputs
    pairs_k = int(payload["benchmark_pairs"])
    bench_cases = _get_inputs(99117733, "bench")
    while len(bench_cases) < pairs_k:
        bench_cases.extend(_get_inputs(99117733 + len(bench_cases), "bench"))
    bench_cases = bench_cases[:pairs_k]

    # Warmup on separate ephemeral input (never reused in timed trials)
    warm_args, warm_kwargs = _get_inputs(777777, "smoke")[-1]
    base_fn(*_fast_clone(warm_args), **_fast_clone(warm_kwargs))
    if not is_seed:
        cand_fn(*_fast_clone(warm_args), **_fast_clone(warm_kwargs))

    base_samples_ns = []
    cand_samples_ns = []

    gc_was_on = gc.isenabled()
    gc.disable()
    try:
        for k, (b_args, b_kwargs) in enumerate(bench_cases):
            if is_seed:
                in_a = _fast_clone(b_args)
                in_kw = _fast_clone(b_kwargs)
                t0 = time.perf_counter_ns()
                base_fn(*in_a, **in_kw)
                t1 = time.perf_counter_ns()
                dt = max(1, t1 - t0)
                base_samples_ns.append(dt)
                cand_samples_ns.append(dt)
                continue

            in_base_a = _fast_clone(b_args)
            in_base_kw = _fast_clone(b_kwargs)
            in_cand_a = _fast_clone(b_args)
            in_cand_kw = _fast_clone(b_kwargs)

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
    if is_seed:
        base_mem_kb = _measure_peak_memory_kb(base_fn, inst_args, inst_kwargs)
        cand_mem_kb = base_mem_kb
    else:
        base_mem_kb = (
            float(cached_base_mem)
            if cached_base_mem is not None
            else _measure_peak_memory_kb(base_fn, inst_args, inst_kwargs)
        )
        cand_mem_kb = _measure_peak_memory_kb(cand_fn, inst_args, inst_kwargs)

    # Stage 3C: Exact Bytecode Instruction Count (runs LAST so PEP 669 specialization never skews timing)
    if is_seed:
        base_inst = _count_instructions(base_code, base_fn, inst_args, inst_kwargs)
        cand_inst = base_inst
    else:
        base_inst = (
            int(cached_base_inst)
            if cached_base_inst is not None and int(cached_base_inst) > 0
            else _count_instructions(base_code, base_fn, inst_args, inst_kwargs)
        )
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


_main()
"""


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction evaluation for the regularized incomplete beta function (Lentz's method)."""
    max_iter = 200
    eps = 1e-12
    fpmin = 1e-300

    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d

    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _regularized_betainc(a: float, b: float, x: float) -> float:
    """Exact pure-stdlib regularized incomplete beta function I_x(a, b) for 0 <= x <= 1."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    ln_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(ln_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def _student_t_one_sided_sf(t_stat: float, df: int) -> float:
    """Exact upper-tail survival probability P(T >= t_stat) for Student's t with `df` degrees of freedom."""
    if df < 1:
        return 0.5
    if t_stat == 0.0:
        return 0.5
    x = df / (df + t_stat * t_stat)
    two_sided = _regularized_betainc(0.5 * df, 0.5, x)
    if t_stat > 0.0:
        return min(max(0.5 * two_sided, 0.0), 1.0)
    return min(max(1.0 - 0.5 * two_sided, 0.0), 1.0)


def _paired_one_sided_pvalue(base_ns: list[int], cand_ns: list[int]) -> tuple[float, float]:
    """
    Exact one-sided paired Student's t-test testing H1: candidate latency < baseline latency
    (i.e. mean(base - cand) > 0), evaluated via the exact regularized incomplete beta function.
    Returns (t_statistic, p_value).
    """
    diffs = [float(b - c) for b, c in zip(base_ns, cand_ns)]
    n = len(diffs)
    if n < 2:
        return 0.0, 0.5
    mean_d = sum(diffs) / n
    var_d = sum((d - mean_d) ** 2 for d in diffs) / (n - 1)
    if var_d <= 0.0:
        if mean_d > 0.0:
            return 99.0, 0.0
        if mean_d < 0.0:
            return -99.0, 1.0
        return 0.0, 0.5
    se = math.sqrt(var_d / n)
    t_stat = mean_d / se
    p_one_sided = _student_t_one_sided_sf(t_stat, n - 1)
    return round(t_stat, 4), round(p_one_sided, 6)


def _optional_z3_check(
    harness_source: str | None,
    candidate_source: str,
    allowed_imports: frozenset[str],
) -> tuple[bool, str]:
    """
    Executes optional Z3 formal equivalence assertion if `z3-solver` is installed
    and the user's harness defines `verify_with_z3(z3_module, candidate_ns) -> tuple[bool, str]`.
    """
    if not harness_source or "verify_with_z3" not in harness_source:
        return True, "skipped_no_z3_spec"
    try:
        import z3  # type: ignore
    except ImportError:
        return True, "skipped_z3_not_installed"

    harness_ns: dict[str, Any] = {}
    exec(compile(harness_source, "<z3_harness>", "exec"), harness_ns)  # noqa: S102
    hook = harness_ns.get("verify_with_z3")
    if not callable(hook):
        return True, "skipped_no_callable_hook"

    real_import = builtins.__import__

    def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):  # type: ignore[no-untyped-def]
        if level != 0 or name.split(".")[0] not in allowed_imports:
            raise ImportError(f"Policy blocked Z3-stage import: {name}")
        return real_import(name, globals, locals, fromlist, level)

    def _safe_type(obj: Any) -> type[Any]:
        return type(obj)

    safe_builtins: dict[str, Any] = {
        "abs": abs, "all": all, "any": any, "bool": bool, "bytes": bytes,
        "chr": chr, "dict": dict, "divmod": divmod, "enumerate": enumerate,
        "filter": filter, "float": float, "frozenset": frozenset, "hash": hash,
        "hex": hex, "int": int, "isinstance": isinstance, "issubclass": issubclass,
        "iter": iter, "len": len, "list": list, "map": map, "max": max, "min": min,
        "next": next, "ord": ord, "pow": pow, "range": range, "repr": repr,
        "reversed": reversed, "round": round, "set": set, "slice": slice,
        "sorted": sorted, "str": str, "sum": sum, "tuple": tuple, "type": _safe_type,
        "zip": zip, "Exception": Exception, "ValueError": ValueError,
        "TypeError": TypeError, "IndexError": IndexError, "KeyError": KeyError,
        "ZeroDivisionError": ZeroDivisionError, "__import__": _guarded_import,
    }

    cand_ns: dict[str, Any] = {"__builtins__": safe_builtins}
    try:
        exec(compile(candidate_source, "<z3_cand>", "exec"), cand_ns)  # noqa: S102
        ok, msg = hook(z3, cand_ns)
        return bool(ok), str(msg)
    except Exception as exc:  # noqa: BLE001 — untrusted candidate/harness execution in Z3 stage
        return False, f"Z3 verification error: {exc!r}"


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
        self._baseline_profile: BaselineProfile = build_baseline_profile(baseline_source, target_fn)
        self._allowed_imports_sorted: list[str] = sorted(config.policy.allowed_imports)
        self._cache_lock = threading.Lock()
        self._cached_base_inst: int | None = None
        self._cached_base_mem_kb: float | None = None

    def _compute_niche(self, policy_rep: StaticPolicyReport, peak_mem_kb: float) -> tuple[int, int, int]:
        comp_bin = 0 if policy_rep.cyclomatic_complexity <= 5 else (1 if policy_rep.cyclomatic_complexity <= 12 else 2)
        loop_bin = min(policy_rep.max_loop_depth, 2)
        mem_bin = 0 if peak_mem_kb < 32.0 else (1 if peak_mem_kb < 256.0 else 2)
        return (comp_bin, loop_bin, mem_bin)

    def evaluate(self, candidate_source: str) -> EvalOutcome:
        # Stage 0: Static AST Security & Complexity Policy Gate (single-pass + cached baseline profile)
        pol_rep = analyze_static_policy(
            candidate_source=candidate_source,
            baseline_source=self.baseline_source,
            target_fn=self.target_fn,
            policy=self.config.policy,
            baseline_profile=self._baseline_profile,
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

        # Stages 1-3: Isolated Worker Execution with CSPRNG result framing & cached deterministic baseline metrics
        is_seed = candidate_source == self.baseline_source
        with self._cache_lock:
            cached_inst = self._cached_base_inst
            cached_mem = self._cached_base_mem_kb

        result_token = secrets.token_hex(16)
        nonce_seed = secrets.randbits(64)
        payload = json.dumps({
            "baseline_source": self.baseline_source,
            "candidate_source": candidate_source,
            "harness_source": self.harness_source or "",
            "target_fn": self.target_fn,
            "allowed_imports": self._allowed_imports_sorted,
            "float_rtol": self.config.policy.float_rtol,
            "float_atol": self.config.policy.float_atol,
            "fuzz_iterations": self.config.verification.fuzz_iterations,
            "benchmark_pairs": self.config.verification.benchmark_pairs,
            "timeout_sec": self.config.sandbox.timeout_sec,
            "memory_limit_mb": self.config.sandbox.memory_limit_mb,
            "nonce_seed": nonce_seed,
            "result_token": result_token,
            "is_seed": is_seed,
            "cached_base_instructions": None if is_seed else cached_inst,
            "cached_base_mem_kb": None if is_seed else cached_mem,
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

        marker = f"__VE_RES_{result_token}__:"
        if marker not in raw_res.stdout:
            err_tail = (raw_res.stderr or "Sandbox worker terminated abruptly.").strip().splitlines()[-1:]
            return EvalOutcome(
                ok=False,
                stage="stage1_sandbox_crash",
                rule_id="VE011_WORKER_CRASH",
                reason=err_tail[0] if err_tail else "Worker crash",
                sandbox_driver=raw_res.driver_name,
            )

        try:
            worker_data = json.loads(raw_res.stdout.rsplit(marker, 1)[1].strip())
        except json.JSONDecodeError as exc:
            return EvalOutcome(
                ok=False,
                stage="stage1_sandbox_crash",
                rule_id="VE011_WORKER_CRASH",
                reason=f"Malformed worker result JSON: {exc.msg}",
                sandbox_driver=raw_res.driver_name,
            )

        if not worker_data.get("ok"):
            return EvalOutcome(
                ok=False,
                stage=str(worker_data.get("stage", "worker_gate")),
                rule_id="VE012_SEMANTIC_MISMATCH",
                reason=str(worker_data.get("reason", "Verification failed")),
                sandbox_driver=raw_res.driver_name,
            )

        base_inst = int(worker_data["base_instructions"])
        base_mem_kb = float(worker_data["base_mem_kb"])
        if base_inst > 0:
            with self._cache_lock:
                if self._cached_base_inst is None:
                    self._cached_base_inst = base_inst
                if self._cached_base_mem_kb is None:
                    self._cached_base_mem_kb = base_mem_kb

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
        speedup = 1.0 if is_seed else round(base_med / max(cand_med, 1), 4)

        if is_seed:
            t_stat, p_val, is_sig = 0.0, 0.5, False
        else:
            t_stat, p_val = _paired_one_sided_pvalue(base_samples, cand_samples)
            is_sig = (
                p_val <= self.config.verification.significance_alpha
                and speedup >= self.config.verification.min_speedup_x
            )

        cand_inst = int(worker_data["cand_instructions"])
        inst_ratio = (
            1.0
            if is_seed
            else (round(base_inst / max(cand_inst, 1), 4) if (base_inst > 0 and cand_inst > 0) else 1.0)
        )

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
