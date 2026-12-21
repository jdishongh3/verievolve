from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from verievolve.attestation import AuditLedger, verify_ledger_file
from verievolve.cli import main as cli_main
from verievolve.config import VeriEvolveConfig
from verievolve.patcher import PatchApplicationError, apply_bounded_diffs
from verievolve.policy import analyze_static_policy
from verievolve.verifier import VerificationCascade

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
        from verievolve.archive import LineageArchive
        from verievolve.verifier import EvalOutcome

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
        from unittest import mock

        from verievolve.config import SandboxSettings
        from verievolve.sandbox import (
            RootlessContainerDriver,
            SubprocessSandboxDriver,
            _probe_container_engine,
        )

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
