# VeriEvolve — Antigravity Autonomous Engineering Contract

You are operating inside the **VeriEvolve** enterprise proof-gated evolutionary code superoptimizer repository (`github.com/jdishongh3/verievolve`).

## 1. Mission & Completion Definition
A task in this repository is complete only when backed by deterministic execution evidence:
1. All modules under `src/verievolve/` compile cleanly and pass `unittest` / `pytest` without skipped assertions or mocked verification gates.
2. The adversarial red-team verification suite (`benchmarks/adversarial_redteam_suite.py`) blocks all 12 unauthorized import, dunder introspection, input-mutation, lazy-generator, DoS timeout, fence-forgery, and ledger-tampering vectors.
3. End-to-end superoptimization runs (`verievolve run`) emit verified `champion.patch`, `audit_ledger.jsonl`, `attestation.slsa.json`, `verievolve.sarif.json`, and `lineage.db`, and `verievolve verify-ledger` exits `0`.
4. Before any `git commit` or GitHub push, `.gitignore` excludes virtual environments (`.venv/`), SQLite databases (`*.db*`), build directories (`dist/`, `build/`, `*.egg-info/`), and temporary artifact folders (`verievolve_artifacts/`, `ci_artifacts/`, `release_artifacts/`).

## 2. Architecture Invariants
- **Zero Mandatory Runtime Dependencies:** Keep core `src/verievolve/` compatible with Python 3.10 through 3.13+ standard library; isolate optional integrations (`google-genai`, `z3-solver`) behind runtime capability checks.
- **Zero-Trust Candidate Isolation:** Treat every mutated code candidate as untrusted input. Route candidate execution exclusively through `SandboxDriver` (`RootlessContainerDriver` or `SubprocessSandboxDriver` with `python -I -B`).
- **Timing Integrity:** Keep `perf_counter_ns` interleaved `AB/BA` benchmark loops ahead of PEP 669 `sys.monitoring` or opcode-tracing hooks so bytecode instrumentation does not distort latency measurements.

## 3. Terminal & Cross-Platform Execution Discipline (Windows & Linux/Kali)
- Use flat, non-interactive commands via the workspace virtual environment Python interpreter (`.venv\Scripts\python.exe` on Windows; `.venv/bin/python` on Linux/macOS) or `python -m ...`.
- Pass `--no-pager` to `git` when inspecting diffs, and avoid interactive prompts on `gh` commands (`GH_PROMPT_DISABLED=1`).
- Keep credentials out of tracked files; rely on `gh auth status` for GitHub operations and environment variables (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `VERIEVOLVE_SIGNING_KEY`) at runtime.
