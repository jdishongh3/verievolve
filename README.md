<p align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="TrajectoryGate Lab emblem"/>
</p>

<h1 align="center">VeriEvolve</h1>

<p align="center">
  <strong>Deterministic Verification Sieve for Untrusted Generative Code</strong><br/>
  TrajectoryGate Lab Reference Architecture &bull; AST Static Safety Gates &bull; Isolated Sandbox Execution &bull; Paired AB/BA Statistical Verification &bull; MAP-Elites &bull; SLSA v1.0 &amp; SARIF Provenance
</p>

<p align="center">
  <a href="https://github.com/jdishongh3/verievolve/actions/workflows/ci.yml"><img src="https://github.com/jdishongh3/verievolve/actions/workflows/ci.yml/badge.svg" alt="CI &amp; Security Attestation"/></a>
  <a href="https://github.com/jdishongh3/verievolve/releases/tag/v1.1.0"><img src="https://img.shields.io/badge/Release-v1.1.0-10b981.svg" alt="Release v1.1.0"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="Apache-2.0 License"/></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-SECURITY.md-f59e0b.svg" alt="Security Policy"/></a>
  <a href="GOVERNANCE_AND_IP.md"><img src="https://img.shields.io/badge/Governance-Exhibit_A_Clean_IP-64748b.svg" alt="Governance and IP"/></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB.svg" alt="Python 3.10+"/></a>
</p>

---

**VeriEvolve** treats frontier LLMs as interchangeable, **untrusted proposal commodities** and places all production code trust inside a deterministic verification sieve. Point it at an existing Python hotspot function: VeriEvolve locks the baseline implementation as a differential ground-truth oracle, evolves bounded `SEARCH`/`REPLACE` mutations across a multi-island 3D **MAP-Elites** archive, and promotes **only** candidates that pass static AST safety enforcement, isolated container/subprocess execution, adversarial fuzzing, and interleaved paired statistical benchmarking.

## Verification Sieve Architecture

1. **Untrusted Proposal Decoupling:** Any model provider (Gemini, OpenAI-compatible internal vLLM/Ollama gateways, or zero-key deterministic replay) proposes bounded diffs inside explicit `# EVOLVE-BLOCK-START` / `# EVOLVE-BLOCK-END` fences. Proposal outputs never execute with host privileges.
2. **Stage 0 — Deterministic AST Static Safety Gate (`VE000`–`VE014`):** Rejects unauthorized imports, dunder attribute traversal, mutable `global` state, banned builtins (`eval`/`exec`/`__import__`), excessive cyclomatic complexity, and AST bloat before a single byte executes.
3. **Stage 1 & 2 — Zero-Trust Sandbox Execution & Baseline-as-Oracle Equivalence:** Auto-detects rootless **Podman / Docker** (`--network=none --read-only --cap-drop=ALL --pids-limit=32`, optional gVisor `runsc`) with automatic fallback to hardened `python -I -B` isolated subprocess workers enforcing CPU/wall-clock limits and scrubbed environments. Defeats cross-call memoization cheats, lazy generator evasion, and in-place input mutation.
4. **Stage 3 — Interleaved `AB / BA` Statistical & Bytecode Evaluation:** Measures paired wall-clock throughput with one-sided paired Student's $t$-tests alongside PEP 669 `sys.monitoring` instruction counts and optional Z3 formal equivalence hooks.
5. **Stage 4 — MAP-Elites Diversity Archive & Cryptographic Provenance:** Persists verified elites into a 3D MAP-Elites SQLite WAL `lineage.db` and emits a ready-to-apply `champion.patch`, an append-only SHA-256/HMAC `audit_ledger.jsonl`, an in-toto **SLSA v1.0** provenance statement (`attestation.slsa.json`), and a **SARIF v2.1.0** report (`verievolve.sarif.json`).

## Quickstart & Local Verification

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Static lint, typing & unit/adversarial test suite
ruff check src tests
mypy src
pytest -v

# Run end-to-end deterministic verification sieve (zero-key demo provider unless API key is configured)
verievolve run examples/sliding_window.py \
  --fn sliding_window_max \
  --harness examples/sliding_window_harness.py \
  --provider demo \
  --generations 6 \
  --workers 4 \
  --export-dir ./artifacts

# Cryptographically verify the tamper-evident audit ledger & inspect MAP-Elites archive
verievolve verify-ledger ./artifacts/audit_ledger.jsonl
verievolve inspect ./artifacts/lineage.db

# Discover nested-loop hotspots across a repository
verievolve scan examples --min-loop-depth 2

# Run the 18-vector adversarial red-team security suite (RT01-RT18)
python benchmarks/adversarial_redteam_suite.py
```

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for verified benchmark telemetry, [SECURITY.md](SECURITY.md) for the `VE000`–`VE014` policy registry and `RT01`–`RT18` red-team matrix, and [GOVERNANCE_AND_IP.md](GOVERNANCE_AND_IP.md) for open-architecture IP boundaries.

## GitHub Actions CI Integration

```yaml
- uses: jdishongh3/verievolve@v1.1.0
  with:
    target: src/analytics/sliding_window.py
    function: sliding_window_max
    generations: "12"
    export_dir: verievolve_artifacts
```

## License & Governance

Apache License 2.0 ([LICENSE](LICENSE)) — Copyright 2026 Jacob William Dishongh (TrajectoryGate Lab). See [GOVERNANCE_AND_IP.md](GOVERNANCE_AND_IP.md) for `Exhibit A` prior-inventions boundaries and advisory/deployment inquiries.
