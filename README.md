<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="VeriEvolve shield logo"/>
</p>

<h1 align="center">VeriEvolve</h1>

<p align="center">
  <strong>Enterprise Proof-Gated Evolutionary Code Superoptimizer</strong><br/>
  Zero-trust sandboxing &bull; Differential &amp; Z3 verification &bull; Interleaved AB/BA statistical benchmarking &bull; SLSA v1.0 &amp; SARIF provenance
</p>

<p align="center">
  <a href="https://github.com/jdishongh3/verievolve/actions/workflows/ci.yml"><img src="https://github.com/jdishongh3/verievolve/actions/workflows/ci.yml/badge.svg" alt="CI &amp; Security Attestation"/></a>
  <a href="https://github.com/jdishongh3/verievolve/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.0.0-10b981.svg" alt="Release v1.0.0"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="Apache-2.0 License"/></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-SECURITY.md-f59e0b.svg" alt="Security Policy"/></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB.svg" alt="Python 3.10+"/></a>
</p>

---

**VeriEvolve** decouples stochastic AI code generation from production code trust. Point it at an existing bottleneck function in your Python codebase: VeriEvolve uses your baseline implementation as a differential ground-truth oracle, evolves bounded `SEARCH`/`REPLACE` patches across a multi-island 3D MAP-Elites archive, and promotes **only** mutations that survive static AST policy gates, adversarial fuzzing, and interleaved paired statistical benchmarking.

## Enterprise Capabilities

* **Baseline-as-Oracle (Zero Hardcoded Oracles):** Uses your existing baseline function as the differential specification alongside automatic type-driven input synthesis or custom domain harnesses.
* **Anti-Reward-Hacking Verification Cascade:** Defeats cross-call memoization cheats (distinct per-trial inputs), lazy generator returns (strict recursive type/value equivalence), in-place caller input mutation, and OS scheduling jitter (interleaved `AB / BA` paired trials with one-sided paired t-test $p$-values and PEP 669 `sys.monitoring` bytecode instruction counts).
* **Zero-Trust Pluggable Sandboxes:** Auto-detects rootless **Podman / Docker** (`--network=none --read-only --cap-drop=ALL --pids-limit=32`, optional gVisor `runsc`) with seamless fallback to hardened isolated `python -I` subprocess workers.
* **Audit-Ready Compliance Artifacts:** Every run emits a ready-to-apply `champion.patch`, an append-only SHA-256/HMAC `audit_ledger.jsonl`, an in-toto **SLSA v1.0** provenance statement (`attestation.slsa.json`), a **GitHub Code Scanning SARIF v2.1.0** report (`verievolve.sarif.json`), and a persistent SQLite WAL `lineage.db`.
* **Air-Gapped & Multi-Model Ready:** Routes across Google Gemini (`google-genai`), OpenAI-compatible VPC gateways (vLLM, Ollama, LiteLLM, Azure), and a zero-key deterministic verification replay mode.

## Quickstart

```bash
pip install -e ".[dev]"

# Run end-to-end superoptimization (uses zero-key deterministic mode unless GEMINI_API_KEY / OPENAI_API_KEY is set)
verievolve run examples/sliding_window.py \
  --fn sliding_window_max \
  --harness examples/sliding_window_harness.py \
  --generations 6 \
  --workers 4 \
  --export-dir ./artifacts

# Cryptographically verify the tamper-evident audit ledger
verievolve verify-ledger ./artifacts/audit_ledger.jsonl

# Inspect the 3D MAP-Elites & Pareto leaderboard
verievolve inspect ./artifacts/lineage.db

# Run the 12-vector adversarial security red-team suite
python benchmarks/adversarial_redteam_suite.py
```

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for verified benchmark telemetry and [SECURITY.md](SECURITY.md) for the complete `VE000`–`VE014` policy rule registry and `RT01`–`RT12` red-team matrix.

## GitHub Actions CI Integration

```yaml
- uses: jdishongh3/verievolve@v1.0.0
  with:
    target: src/analytics/sliding_window.py
    function: sliding_window_max
    generations: "12"
    export_dir: verievolve_artifacts
```

## License

Apache License 2.0. See [COMMERCIAL.md](COMMERCIAL.md) for enterprise VPC fleet licensing.
