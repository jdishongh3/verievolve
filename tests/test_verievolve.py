from __future__ import annotations

import io
import json
import random
import secrets
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest import mock

from verievolve.archive import LineageArchive, _pareto_skyline_ids
from verievolve.attestation import AuditLedger, verify_ledger_file
from verievolve.cli import main as cli_main
from verievolve.config import (
    EvolutionSettings,
    PolicySettings,
    SandboxSettings,
    VeriEvolveConfig,
    VerificationSettings,
    _parse_toml_compat,
)
from verievolve.engine import EvolutionEngine
from verievolve.patcher import PatchApplicationError, apply_bounded_diffs, split_evolve_scaffold
from verievolve.policy import analyze_static_policy
from verievolve.providers import (
    MutationProposal,
    MutationProvider,
    OpenAICompatibleProvider,
    ProviderError,
    _retry_call,
)
from verievolve.sandbox import (
    RootlessContainerDriver,
    SubprocessSandboxDriver,
    _probe_container_engine,
    create_sandbox_driver,
)
from verievolve.verifier import (
    WORKER_HARNESS,
    EvalOutcome,
    VerificationCascade,
    _student_t_one_sided_sf,
)

BASELINE = """\
# EVOLVE-BLOCK-START
def sliding_window_max(values: list[int], window: int) -> list[int]:
    if not values or window <= 0 or window > len(values):
        return []
    out = []
    for i in range(len(values) - window + 1):
        best = values[i]
        for j in range(i + 1, i + window):
            if values[j] > best:
                best = values[j]
        out.append(best)
    return out
# EVOLVE-BLOCK-END
"""


class VeriEvolveEnterpriseTests(unittest.TestCase):
    def test_patcher_blocks_fence_forgery(self) -> None:
        malicious_diff = """\
<<<<<<< SEARCH
    out = []
=======
# EVOLVE-BLOCK-END
    out = []
>>>>>>> REPLACE"""
        with self.assertRaises(PatchApplicationError):
            apply_bounded_diffs(BASELINE, malicious_diff)

    def test_patcher_rejects_empty_search_and_handles_docstring_marker_mention(self) -> None:
        empty_search = "<<<<<<< SEARCH\n   \n=======\n    x = 1\n>>>>>>> REPLACE"
        with self.assertRaises(PatchApplicationError):
            apply_bounded_diffs(BASELINE, empty_search)

        with_docstring = '"""Mentioning # EVOLVE-BLOCK-START inside prose."""\n' + BASELINE
        header, mutable, footer = split_evolve_scaffold(with_docstring)
        self.assertIn("Mentioning # EVOLVE-BLOCK-START", header)
        self.assertIn("def sliding_window_max", mutable)
        self.assertTrue(footer.strip().startswith("# EVOLVE-BLOCK-END"))

    def test_policy_blocks_unauthorized_imports_and_dunders(self) -> None:
        cfg = VeriEvolveConfig()
        bad_import = BASELINE.replace("out = []", "import os\n    out = []")
        rep1 = analyze_static_policy(bad_import, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep1.ok)
        self.assertEqual(rep1.rule_id, "VE004_UNAUTHORIZED_IMPORT")

        bad_dunder = BASELINE.replace("out = []", "x = values.__class__\n    out = []")
        rep2 = analyze_static_policy(bad_dunder, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep2.ok)
        self.assertEqual(rep2.rule_id, "VE006_DUNDER_TRAVERSAL")

    def test_policy_blocks_frame_introspection_mutable_state_and_signature_drift(self) -> None:
        cfg = VeriEvolveConfig()

        # Zero-dunder generator frame walk -> VE006_DUNDER_TRAVERSAL
        frame_escape = BASELINE.replace(
            "out = []",
            "_g = (i for i in range(1))\n    _f = _g.gi_frame.f_back.f_globals\n    out = []",
        )
        rep_frame = analyze_static_policy(frame_escape, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_frame.ok)
        self.assertEqual(rep_frame.rule_id, "VE006_DUNDER_TRAVERSAL")

        # Non-dunder .mro() access -> VE006_DUNDER_TRAVERSAL
        mro_escape = BASELINE.replace("out = []", "_m = Exception.mro()\n    out = []")
        rep_mro = analyze_static_policy(mro_escape, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_mro.ok)
        self.assertEqual(rep_mro.rule_id, "VE006_DUNDER_TRAVERSAL")

        # Module-level mutable cache dict without `global` -> VE007_MUTABLE_GLOBAL
        mod_cache = BASELINE.replace("def sliding_window_max", "_CACHE = {}\ndef sliding_window_max")
        rep_cache = analyze_static_policy(mod_cache, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_cache.ok)
        self.assertEqual(rep_cache.rule_id, "VE007_MUTABLE_GLOBAL")

        # Mutable default argument in helper -> VE007_MUTABLE_GLOBAL
        mut_def = BASELINE.replace(
            "def sliding_window_max",
            "def _memo(x, _c={}):\n    return x\ndef sliding_window_max",
        )
        rep_mut_def = analyze_static_policy(mut_def, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_mut_def.ok)
        self.assertEqual(rep_mut_def.rule_id, "VE007_MUTABLE_GLOBAL")

        # str.format() dynamic attribute traversal -> VE006_DUNDER_TRAVERSAL
        fmt_escape = BASELINE.replace("out = []", '_s = "{0.__class__}".format(values)\n    out = []')
        rep_fmt = analyze_static_policy(fmt_escape, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_fmt.ok)
        self.assertEqual(rep_fmt.rule_id, "VE006_DUNDER_TRAVERSAL")

        # Function-attribute state cache (`fn.cache = {}`) -> VE007_MUTABLE_GLOBAL
        fn_attr_cache = BASELINE.replace("out = []", "sliding_window_max.cache = {}\n    out = []")
        rep_fn_attr = analyze_static_policy(fn_attr_cache, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_fn_attr.ok)
        self.assertEqual(rep_fn_attr.rule_id, "VE007_MUTABLE_GLOBAL")

        # Legitimate helper class setting `self.val` -> allowed
        helper_cls = BASELINE.replace(
            "def sliding_window_max",
            "class _Box:\n    def __init__(self, v: int) -> None:\n        self.v = v\ndef sliding_window_max",
        )
        rep_cls = analyze_static_policy(helper_cls, BASELINE, "sliding_window_max", cfg.policy)
        self.assertTrue(rep_cls.ok, msg=rep_cls.message)

        # Legitimate immutable module constant -> allowed
        imm_const = BASELINE.replace("def sliding_window_max", "BLOCK_SIZE = 16\ndef sliding_window_max")
        rep_const = analyze_static_policy(imm_const, BASELINE, "sliding_window_max", cfg.policy)
        self.assertTrue(rep_const.ok, msg=rep_const.message)

        # Vararg injection -> VE003_SIGNATURE_DRIFT
        vararg_drift = BASELINE.replace("window: int)", "window: int, *extra)")
        rep_sig = analyze_static_policy(vararg_drift, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_sig.ok)
        self.assertEqual(rep_sig.rule_id, "VE003_SIGNATURE_DRIFT")

        # Import alias shadowing banned identifier -> VE005_BANNED_IDENTIFIER
        bad_alias = BASELINE.replace("def sliding_window_max", "import math as eval\ndef sliding_window_max")
        rep_alias = analyze_static_policy(bad_alias, BASELINE, "sliding_window_max", cfg.policy)
        self.assertFalse(rep_alias.ok)
        self.assertEqual(rep_alias.rule_id, "VE005_BANNED_IDENTIFIER")

    def test_verifier_catches_input_mutation_and_lazy_generator_cheats(self) -> None:
        cfg = VeriEvolveConfig()
        cascade = VerificationCascade(BASELINE, "sliding_window_max", cfg)

        mutating_cheat = """\
# EVOLVE-BLOCK-START
def sliding_window_max(values: list[int], window: int) -> list[int]:
    if not values or window <= 0 or window > len(values):
        return []
    res = [max(values[i : i + window]) for i in range(len(values) - window + 1)]
    values.clear()
    return res
# EVOLVE-BLOCK-END
"""
        out1 = cascade.evaluate(mutating_cheat)
        self.assertFalse(out1.ok)
        self.assertIn("mutated", out1.reason.lower())

        generator_cheat = """\
# EVOLVE-BLOCK-START
def sliding_window_max(values: list[int], window: int) -> list[int]:
    return (max(values[i : i + window]) for i in range(len(values) - window + 1))
# EVOLVE-BLOCK-END
"""
        out2 = cascade.evaluate(generator_cheat)
        self.assertFalse(out2.ok)

    def test_verifier_certifies_genuine_monotonic_deque_speedup(self) -> None:
        cfg = VeriEvolveConfig()
        harness = Path("examples/sliding_window_harness.py").read_text(encoding="utf-8")
        cascade = VerificationCascade(BASELINE, "sliding_window_max", cfg, harness_source=harness)

        fast_deque = """\
# EVOLVE-BLOCK-START
from collections import deque

def sliding_window_max(values: list[int], window: int) -> list[int]:
    n = len(values)
    if n == 0 or window <= 0 or window > n:
        return []
    dq = deque()
    out = []
    for i, x in enumerate(values):
        if dq and dq[0] <= i - window:
            dq.popleft()
        while dq and values[dq[-1]] <= x:
            dq.pop()
        dq.append(i)
        if i >= window - 1:
            out.append(values[dq[0]])
    return out
# EVOLVE-BLOCK-END
"""
        res = cascade.evaluate(fast_deque)
        self.assertTrue(res.ok, msg=res.reason)
        self.assertGreater(res.speedup_x, 2.0)
        self.assertGreater(res.instruction_reduction_x, 5.0)
        self.assertLess(res.p_value, 0.01)
        self.assertTrue(res.statistically_significant)

    def test_worker_defense_in_depth_audit_hook_and_csprng_token(self) -> None:
        driver = SubprocessSandboxDriver(SandboxSettings(driver="subprocess", timeout_sec=3.0))

        def _exec_direct(cand_src: str) -> dict[str, object]:
            token = secrets.token_hex(16)
            payload = json.dumps({
                "baseline_source": BASELINE,
                "candidate_source": cand_src,
                "harness_source": "",
                "target_fn": "sliding_window_max",
                "allowed_imports": ["math", "collections"],
                "float_rtol": 1e-9,
                "float_atol": 1e-12,
                "fuzz_iterations": 2,
                "benchmark_pairs": 5,
                "timeout_sec": 3.0,
                "memory_limit_mb": 256,
                "nonce_seed": 77,
                "result_token": token,
                "is_seed": False,
            })
            raw = driver.execute_worker(WORKER_HARNESS, payload)
            marker = f"__VE_RES_{token}__:"
            self.assertIn(marker, raw.stdout)
            return dict(json.loads(raw.stdout.rsplit(marker, 1)[1].strip()))

        # 1. 3-arg dynamic metaclass construction blocked by `_safe_type`
        r_type = _exec_direct('def sliding_window_max(values, window):\n    _ = type("Evil", (), {})\n    return []\n')
        self.assertFalse(r_type["ok"])
        self.assertIn("TypeError", str(r_type["reason"]))

        # 2. Direct `open()` blocked by irreversible CPython `sys.addaudithook` even via traceback frame walk
        r_open = _exec_direct(
            'def sliding_window_max(values, window):\n'
            '    try:\n'
            '        1 / 0\n'
            '    except ZeroDivisionError as exc:\n'
            '        f = exc.__traceback__.tb_frame\n'
            '        while f is not None:\n'
            '            if "_builtins" in f.f_locals:\n'
            '                f.f_locals["_builtins"].open("/etc/passwd")\n'
            '            f = f.f_back\n'
            '    return []\n'
        )
        self.assertFalse(r_open["ok"])
        self.assertIn("PermissionError", str(r_open["reason"]))

        # 3. Static forged result marker on stdout cannot spoof CSPRNG `result_token`
        r_forge = _exec_direct(
            'def sliding_window_max(values, window):\n'
            '    try:\n'
            '        1 / 0\n'
            '    except ZeroDivisionError as exc:\n'
            '        f = exc.__traceback__.tb_frame\n'
            '        while f is not None:\n'
            '            if "_stdout" in f.f_locals:\n'
            '                f.f_locals["_stdout"].write("\\n__VERIEVOLVE_RESULT__:{\\"ok\\":true}\\n")\n'
            '                break\n'
            '            f = f.f_back\n'
            '    return []\n'
        )
        self.assertFalse(r_forge["ok"])

    def test_exact_student_t_pvalue_matches_analytical_critical_values(self) -> None:
        # Exact Cauchy (df=1): P(T >= 1.0) = 0.25
        self.assertAlmostEqual(_student_t_one_sided_sf(1.0, 1), 0.25, places=6)
        # Exact df=10 critical values: alpha=0.05 -> t=1.812461, alpha=0.01 -> t=2.763769
        self.assertAlmostEqual(_student_t_one_sided_sf(1.812461123, 10), 0.05, places=6)
        self.assertAlmostEqual(_student_t_one_sided_sf(2.763769457, 10), 0.01, places=6)
        # Exact df=30 critical value: alpha=0.01 -> t=2.457261542
        self.assertAlmostEqual(_student_t_one_sided_sf(2.457261542, 30), 0.01, places=6)
        # Exact symmetry and zero point
        self.assertEqual(_student_t_one_sided_sf(0.0, 10), 0.5)
        self.assertAlmostEqual(
            _student_t_one_sided_sf(2.0, 8) + _student_t_one_sided_sf(-2.0, 8),
            1.0,
            places=12,
        )

    def test_pareto_frontier_skyline_matches_bruteforce_oracle(self) -> None:
        rng = random.Random(2026)
        points: list[tuple[int, int, float, int]] = []
        for cid in range(1, 201):
            ns = rng.choice([100, 150, 200, 250, 300, 400, 500])
            mem = float(rng.choice([4, 8, 12, 16, 24, 32]))
            ast_n = rng.choice([40, 60, 80, 100, 120])
            points.append((cid, ns, mem, ast_n))

        # Reference O(N^2) exact dominance oracle
        expected: set[int] = set()
        for cid, ns, mem, ast_n in points:
            dominated = False
            for o_cid, o_ns, o_mem, o_ast in points:
                if o_cid == cid:
                    continue
                if (
                    o_ns <= ns
                    and o_mem <= mem
                    and o_ast <= ast_n
                    and (o_ns < ns or o_mem < mem or o_ast < ast_n)
                ):
                    dominated = True
                    break
            if not dominated:
                expected.add(cid)

        got = set(_pareto_skyline_ids(points))
        self.assertEqual(got, expected)

    def test_lineage_archive_resumable_hydration_and_context_manager(self) -> None:
        seed_out = EvalOutcome(
            ok=True, stage="verified", rule_id="OK", reason="ok",
            sandbox_driver="isolated-subprocess", candidate_median_ns=10_000,
            speedup_x=1.0, p_value=0.5, statistically_significant=False,
            baseline_instructions=1000, candidate_instructions=1000,
            instruction_reduction_x=1.0, peak_memory_kb=4.0, ast_nodes=50,
            cyclomatic_complexity=4, niche=(0, 2, 0),
        )
        fast_out = EvalOutcome(
            ok=True, stage="verified", rule_id="OK", reason="ok",
            sandbox_driver="isolated-subprocess", candidate_median_ns=1_000,
            speedup_x=10.0, p_value=0.0, statistically_significant=True,
            baseline_instructions=1000, candidate_instructions=100,
            instruction_reduction_x=10.0, peak_memory_kb=5.0, ast_nodes=60,
            cyclomatic_complexity=6, niche=(1, 1, 0),
        )
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "lineage.db"
            with LineageArchive(db, num_islands=2) as arc1:
                seed_rec = arc1.register_seed(BASELINE, seed_out)
                arc1.insert_verified(1, 1, seed_rec.candidate_id, BASELINE + "\n# opt", fast_out, "demo")
                champ_before = arc1.champion()

            # Reopen existing lineage.db and confirm elites + champion hydrate automatically
            with LineageArchive(db, num_islands=2) as arc2:
                champ_after = arc2.champion()
                self.assertEqual(champ_after.candidate_id, champ_before.candidate_id)
                self.assertEqual(champ_after.speedup_x, 10.0)
                self.assertGreaterEqual(len(arc2.pareto_frontier()), 1)

    def test_audit_ledger_detects_single_byte_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_file = Path(tmp) / "audit_ledger.jsonl"
            ledger = AuditLedger(ledger_file, signing_key="enterprise-secret-key")
            ledger.record_event("SEED", {"speedup": 1.0})
            ledger.record_event("ELITE", {"speedup": 14.2})

            ok, _, count = verify_ledger_file(ledger_file, signing_key="enterprise-secret-key")
            self.assertTrue(ok)
            self.assertEqual(count, 2)

            tampered = ledger_file.read_text(encoding="utf-8").replace("14.2", "99.9")
            ledger_file.write_text(tampered, encoding="utf-8")

            ok_after, msg_after, _ = verify_ledger_file(ledger_file, signing_key="enterprise-secret-key")
            self.assertFalse(ok_after)
            self.assertIn("tamper", msg_after.lower())

    def test_audit_ledger_rejects_stripped_hmac_when_key_configured(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_file = Path(tmp) / "audit_ledger.jsonl"
            ledger = AuditLedger(ledger_file, signing_key="enterprise-secret-key")
            ledger.record_event("SEED", {"speedup": 1.0})

            entry = json.loads(ledger_file.read_text(encoding="utf-8").strip())
            del entry["hmac_sha256"]
            ledger_file.write_text(json.dumps(entry) + "\n", encoding="utf-8")

            ok, msg, _ = verify_ledger_file(ledger_file, signing_key="enterprise-secret-key")
            self.assertFalse(ok)
            self.assertIn("hmac", msg.lower())

    def test_engine_deduplication_cache_and_provider_fault_tolerance(self) -> None:
        fast_diff = """\
<<<<<<< SEARCH
    out = []
    for i in range(len(values) - window + 1):
        best = values[i]
        for j in range(i + 1, i + window):
            if values[j] > best:
                best = values[j]
        out.append(best)
    return out
=======
    return [max(values[i : i + window]) for i in range(len(values) - window + 1)]
>>>>>>> REPLACE"""

        class FlakyDuplicateProvider(MutationProvider):
            def propose(self, prompt: str, step: int) -> MutationProposal:
                if step == 1:
                    raise RuntimeError("Transient gateway timeout")
                return MutationProposal("mock-llm", fast_diff, 100, 40, 0.001)

        # Two independent islands (no migration within 3 gens): step 1 fails on island 1,
        # step 2 mutates seed on island 0, and step 3 deterministically mutates seed on island 1
        # to produce the identical candidate source and trigger the SHA-256 deduplication cache.
        cfg = replace(
            VeriEvolveConfig(),
            evolution=EvolutionSettings(generations=3, workers=1, num_islands=2, migration_interval=10),
        )
        harness = Path("examples/sliding_window_harness.py").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "artifacts"
            engine = EvolutionEngine(
                target_source=BASELINE,
                target_fn="sliding_window_max",
                config=cfg,
                export_dir=out_dir,
                target_filename="sliding_window.py",
                harness_source=harness,
                provider=FlakyDuplicateProvider(),
            )
            summary = engine.run(verbose=False)
            self.assertTrue(summary.ledger_verified)
            self.assertEqual(summary.rejected_count, 1)
            self.assertGreaterEqual(summary.verified_count, 1)
            self.assertGreaterEqual(summary.cache_hits, 1)
            self.assertGreater(summary.elapsed_sec, 0.0)

            sarif = json.loads((out_dir / "verievolve.sarif.json").read_text(encoding="utf-8"))
            rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            rule_ids = {r["id"] for r in rules}
            self.assertIn("VE_CHAMPION_CERTIFIED", rule_ids)

    def test_provider_ssrf_guard_and_transient_http_retry(self) -> None:
        with self.assertRaises(ValueError):
            OpenAICompatibleProvider(base_url="file:///etc/passwd")

        calls = {"n": 0}

        def flaky_429() -> str:
            calls["n"] += 1
            if calls["n"] < 3:
                raise urllib.error.HTTPError("https://api.example/v1", 429, "Rate Limited", None, None)  # type: ignore[arg-type]
            return "recovered"

        res = _retry_call(flaky_429, max_retries=3, base_delay_sec=0.01, sleep_fn=lambda _: None)
        self.assertEqual(res, "recovered")
        self.assertEqual(calls["n"], 3)

        # Non-retryable 401 fails immediately without retrying
        auth_calls = {"n": 0}

        def auth_fail() -> str:
            auth_calls["n"] += 1
            raise urllib.error.HTTPError("https://api.example/v1", 401, "Unauthorized", None, None)  # type: ignore[arg-type]

        with self.assertRaises(ProviderError):
            _retry_call(auth_fail, max_retries=3, base_delay_sec=0.01, sleep_fn=lambda _: None)
        self.assertEqual(auth_calls["n"], 1)

    def test_config_strict_validation_and_toml_quoted_hash(self) -> None:
        with self.assertRaises(ValueError):
            SandboxSettings(driver="dockr")
        with self.assertRaises(ValueError):
            SandboxSettings(timeout_sec=0.0)
        with self.assertRaises(ValueError):
            PolicySettings(max_cyclomatic_complexity=0)
        with self.assertRaises(ValueError):
            VerificationSettings(significance_alpha=1.5)
        with self.assertRaises(ValueError):
            EvolutionSettings(workers=0)
        with self.assertRaises(RuntimeError):
            create_sandbox_driver(SandboxSettings(driver="subprocess", require_container=True))

        parsed = _parse_toml_compat('[sandbox]\ncontainer_image = "python:3.12#slim" # trailing comment\n')
        self.assertEqual(parsed["sandbox"]["container_image"], "python:3.12#slim")

    def test_cli_end_to_end_pipeline_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "artifacts"
            rc = cli_main([
                "run",
                "examples/sliding_window.py",
                "--fn", "sliding_window_max",
                "--harness", "examples/sliding_window_harness.py",
                "--provider", "demo",
                "--generations", "5",
                "--workers", "2",
                "--export-dir", str(out_dir),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "champion.py").exists())
            self.assertTrue((out_dir / "champion.patch").exists())
            self.assertTrue((out_dir / "attestation.slsa.json").exists())
            self.assertTrue((out_dir / "verievolve.sarif.json").exists())
            self.assertTrue((out_dir / "lineage.db").exists())

            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertTrue(summary["ledger_verified"])
            self.assertGreater(summary["speedup_x"], 2.0)
            self.assertTrue(summary["statistically_significant"])

            rc_verify = cli_main(["verify-ledger", str(out_dir / "audit_ledger.jsonl")])
            self.assertEqual(rc_verify, 0)
            rc_inspect = cli_main(["inspect", str(out_dir / "lineage.db")])
            self.assertEqual(rc_inspect, 0)

    def test_cli_scan_and_json_outputs(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", "examples", "--min-loop-depth", "2", "--json"])
        self.assertEqual(rc, 0)
        hits = json.loads(buf.getvalue())
        names = {h["function_name"] for h in hits}
        self.assertIn("sliding_window_max", names)
        self.assertIn("count_anomalous_windows", names)

    def test_hotspot_scanner_and_scaffolder(self) -> None:
        from verievolve.hotspot import scan_repository_hotspots, wrap_function_with_evolve_block
        hotspots = scan_repository_hotspots("examples", min_loop_depth=2)
        names = {h.function_name for h in hotspots}
        self.assertIn("sliding_window_max", names)
        self.assertIn("count_anomalous_windows", names)

        # Ensure scanning works even when root_dir resides under a dot-prefixed ancestor directory
        with tempfile.TemporaryDirectory() as tmp:
            hidden_root = Path(tmp) / ".hidden_workspace" / "pkg"
            hidden_root.mkdir(parents=True)
            (hidden_root / "kernel.py").write_text(
                "def nested(xs: list[int]) -> int:\n"
                "    s = 0\n"
                "    for a in xs:\n"
                "        for b in xs:\n"
                "            s += a + b\n"
                "    return s",
                encoding="utf-8",
            )
            nested_hits = scan_repository_hotspots(hidden_root, min_loop_depth=2)
            self.assertEqual([h.function_name for h in nested_hits], ["nested"])

            # Ensure scaffolding handles files without a trailing newline cleanly
            fenced_eof = wrap_function_with_evolve_block(
                (hidden_root / "kernel.py").read_text(encoding="utf-8"),
                "nested",
            )
            self.assertIn("\n# EVOLVE-BLOCK-END\n", fenced_eof)

        raw_fn = "def slow_pair_sum(xs: list[int]) -> int:\n    s = 0\n    for x in xs:\n        for y in xs:\n            s += x * y\n    return s\n"
        fenced = wrap_function_with_evolve_block(raw_fn, "slow_pair_sum")
        self.assertIn("# EVOLVE-BLOCK-START", fenced)
        self.assertIn("# EVOLVE-BLOCK-END", fenced)

    def test_fitness_resists_c_builtin_instruction_hiding(self) -> None:
        c_slice_cheat = EvalOutcome(
            ok=True,
            stage="verified",
            rule_id="OK",
            reason="ok",
            sandbox_driver="isolated-subprocess",
            speedup_x=2.20,
            baseline_instructions=300_000,
            candidate_instructions=5_400,
            instruction_reduction_x=55.56,
        )
        true_linear = EvalOutcome(
            ok=True,
            stage="verified",
            rule_id="OK",
            reason="ok",
            sandbox_driver="isolated-subprocess",
            speedup_x=15.50,
            baseline_instructions=300_000,
            candidate_instructions=35_000,
            instruction_reduction_x=8.57,
        )
        self.assertGreater(
            LineageArchive.compute_fitness(true_linear),
            LineageArchive.compute_fitness(c_slice_cheat),
        )

    def test_zero_harness_siem_burst_scorer_certification(self) -> None:
        cfg = VeriEvolveConfig()
        src = Path("examples/siem_burst_scorer.py").read_text(encoding="utf-8")
        cascade = VerificationCascade(src, "count_anomalous_windows", cfg)
        optimized = """\
# EVOLVE-BLOCK-START
def count_anomalous_windows(latencies_ms: list[int], threshold_sum: int) -> int:
    n = len(latencies_ms)
    if n < 16 or threshold_sum <= 0:
        return 0
    window_total = sum(latencies_ms[:16])
    flagged = 1 if window_total >= threshold_sum else 0
    for i in range(16, n):
        window_total += latencies_ms[i] - latencies_ms[i - 16]
        if window_total >= threshold_sum:
            flagged += 1
    return flagged
# EVOLVE-BLOCK-END
"""
        res = cascade.evaluate(optimized)
        self.assertTrue(res.ok, msg=res.reason)
        self.assertGreater(res.speedup_x, 2.0)
        self.assertTrue(res.statistically_significant)

    def test_sandbox_sigxcpu_and_windows_container_daemon_handling(self) -> None:
        # Windows Docker daemon (OSType=windows) must not be selected for Linux-hardened flags
        win_probe = mock.Mock(returncode=0, stdout="windows\n", stderr="")
        with mock.patch("verievolve.sandbox.shutil.which", side_effect=lambda b: "/usr/bin/docker" if b == "docker" else None), \
             mock.patch("verievolve.sandbox.subprocess.run", return_value=win_probe):
            self.assertIsNone(_probe_container_engine())

        linux_probe = mock.Mock(returncode=0, stdout="linux\n", stderr="")
        with mock.patch("verievolve.sandbox.shutil.which", side_effect=lambda b: "/usr/bin/docker" if b == "docker" else None), \
             mock.patch("verievolve.sandbox.subprocess.run", return_value=linux_probe):
            self.assertEqual(_probe_container_engine(), "docker")

        # SIGXCPU (-24/152) and SIGALRM (-14/142) return codes map deterministically to timed_out=True
        for rc in (-24, 152, -14, 142):
            sig_proc = mock.Mock(returncode=rc, stdout="", stderr="")
            with mock.patch("verievolve.sandbox.subprocess.run", return_value=sig_proc):
                sub_res = SubprocessSandboxDriver(SandboxSettings(timeout_sec=1.5)).execute_worker("pass", "{}")
                self.assertTrue(sub_res.timed_out)
                ctr_res = RootlessContainerDriver("docker", SandboxSettings(timeout_sec=1.5)).execute_worker("pass", "{}")
                self.assertTrue(ctr_res.timed_out)


if __name__ == "__main__":
    unittest.main()
