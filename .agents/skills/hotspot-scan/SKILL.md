---
name: hotspot-scan
description: Scans a Python codebase for nested-loop algorithmic bottlenecks, wraps candidate functions in EVOLVE-BLOCK fences, and runs VeriEvolve superoptimization to produce a verified git patch and SLSA attestation.
---

# Automated Hotspot Discovery & Superoptimization (`/hotspot-scan`)

1. Run `verievolve.hotspot.scan_repository_hotspots(".")` to rank candidate functions by loop nesting depth and AST node count.
2. Wrap the selected bottleneck function using `verievolve.hotspot.wrap_function_with_evolve_block(source, fn_name)`.
3. Run `verievolve run <target.py> --fn <fn_name> --export-dir ./verievolve_artifacts` and verify `audit_ledger.jsonl` before proposing a PR with `champion.patch`.
