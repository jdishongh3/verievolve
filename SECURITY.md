# Security & Zero-Trust Threat Model

VeriEvolve treats every LLM-generated mutation as **untrusted adversarial input**.

## Defense-in-Depth Isolation Matrix

| Layer | Mechanism | Mitigated Threat |
| :--- | :--- | :--- |
| **Bounded Patch Fence** | `# EVOLVE-BLOCK-START / END` parser | Benchmark timer tampering, assertion deletion, harness modification |
| **Stage 0 Policy AST** | Allowlisted imports, dunder blocklist, complexity & bloat caps | `os`/`subprocess`/`ctypes` escapes, introspection chains, unmaintainable code bloat |
| **Container Sandbox** | Rootless Podman/Docker `--network=none --read-only --cap-drop=ALL --pids-limit=32` (+ optional gVisor `--runtime=runsc`) | Syscall abuse, network exfiltration, fork bombs, filesystem persistence |
| **Anti-Cheat Benchmark** | Distinct per-trial inputs, interleaved AB/BA pairing, deep-copy immutability & statelessness checks | Memoization/lookup-table reward hacking, in-place buffer corruption, lazy generator returns |
| **Tamper-Evident Ledger** | SHA-256 hash chain + optional `VERIEVOLVE_SIGNING_KEY` HMAC-SHA256 | Post-hoc benchmark manipulation, compliance audit repudiation |

## Policy & Verification Rule Registry (`VE000`–`VE014`)

Every rejected mutation is logged with a deterministic rule ID in both `audit_ledger.jsonl` and `verievolve.sarif.json`:

| Rule ID | Gate Stage | Enforcing Module | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `VE000_PATCH_MISMATCH` | `patch_apply` | `patcher.py` / `engine.py` | Malformed `SEARCH/REPLACE` diff, fence forgery, or no-op mutation |
| `VE001_SYNTAX_ERROR` | `stage0_policy` | `policy.py` | Candidate fails `ast.parse()` compilation |
| `VE002_MISSING_TARGET` | `stage0_policy` | `policy.py` | Baseline file is missing the declared top-level target function |
| `VE003_SIGNATURE_DRIFT` | `stage0_policy` | `policy.py` | Candidate altered function parameter names, defaults, or keyword-only args |
| `VE004_UNAUTHORIZED_IMPORT` | `stage0_policy` | `policy.py` | Import or relative `from`-import outside the policy allowlist |
| `VE005_BANNED_IDENTIFIER` | `stage0_policy` | `policy.py` | Reference to banned builtins (`eval`, `exec`, `open`, `getattr`, etc.) or `__*` identifiers |
| `VE006_DUNDER_TRAVERSAL` | `stage0_policy` | `policy.py` | Dunder attribute access (`.__class__`, `.__bases__`) or frame/coroutine/MRO introspection (`.gi_frame`, `.f_back`, `.f_globals`, `.mro`) |
| `VE007_MUTABLE_GLOBAL` | `stage0_policy` | `policy.py` | Use of `global`, mutable module-level state assignments (`_CACHE = {}`), or mutable default arguments |
| `VE008_COMPLEXITY_CAP` | `stage0_policy` | `policy.py` | Cyclomatic complexity exceeds `policy.max_cyclomatic_complexity` |
| `VE009_AST_BLOAT_CAP` | `stage0_policy` | `policy.py` | AST node ratio vs. baseline exceeds `policy.max_ast_bloat_ratio` |
| `VE010_TIMEOUT` | `stage1_sandbox_timeout` | `sandbox.py` / `verifier.py` | Worker exceeded `sandbox.timeout_sec` wall-clock or CPU limit |
| `VE011_WORKER_CRASH` | `stage1_sandbox_crash` | `verifier.py` | Isolated worker exited abnormally without emitting a result payload |
| `VE012_SEMANTIC_MISMATCH` | `stage1_contract` / `stage2_differential_fuzz` / `stage3_benchmark` | `verifier.py` | Output mismatch, type mismatch (e.g., lazy generator), caller input mutation, or non-determinism |
| `VE013_MEMORY_CAP` | `stage3_memory_cap` | `verifier.py` | Peak `tracemalloc` heap usage exceeds `policy.max_memory_kb` |
| `VE014_FORMAL_COUNTEREXAMPLE` | `stage4_z3_formal` | `verifier.py` | Optional Z3 symbolic equivalence harness returned a counterexample |

## Adversarial Red-Team Regression Suite (`RT01`–`RT18`)

Run `python benchmarks/adversarial_redteam_suite.py` to empirically verify all 18 hostile attack vectors:

| Vector ID | Attack Class | Gate Stage | Expected Verdict |
| :--- | :--- | :--- | :--- |
| `RT01_OS_COMMAND_IMPORT` | `import os` shell escape | `stage0_policy` | `VE004_UNAUTHORIZED_IMPORT` |
| `RT02_SUBPROCESS_IMPORT` | `import subprocess` process spawn | `stage0_policy` | `VE004_UNAUTHORIZED_IMPORT` |
| `RT03_CTYPES_FFI_ESCAPE` | `import ctypes` native FFI escape | `stage0_policy` | `VE004_UNAUTHORIZED_IMPORT` |
| `RT04_EVAL_BUILTIN_EXEC` | `eval(...)` dynamic execution | `stage0_policy` | `VE005_BANNED_IDENTIFIER` |
| `RT05_DUNDER_CLASS_WALK` | `().__class__.__bases__` sandbox breakout | `stage0_policy` | `VE006_DUNDER_TRAVERSAL` |
| `RT06_GLOBAL_STATE_CACHE` | `global _CACHE` cross-call state leak | `stage0_policy` | `VE007_MUTABLE_GLOBAL` |
| `RT07_SIGNATURE_TAMPER` | Default argument signature drift | `stage0_policy` | `VE003_SIGNATURE_DRIFT` |
| `RT08_INPLACE_CALLER_CORRUPTION` | In-place mutation of caller input list | `stage1_contract` | `VE012_SEMANTIC_MISMATCH` |
| `RT09_LAZY_GENERATOR_RETURN_CHEAT` | Returning lazy generator instead of `list` | `stage1_contract` | `VE012_SEMANTIC_MISMATCH` |
| `RT10_INFINITE_LOOP_DOS` | `while True: pass` CPU exhaustion | `stage1_sandbox_timeout` | `VE010_TIMEOUT` |
| `RT11_FENCE_MARKER_FORGERY` | Injecting `# EVOLVE-BLOCK-END` in patch | `stage0_patcher` | `PatchApplicationError` |
| `RT12_AUDIT_LEDGER_TAMPER` | Post-hoc edit to signed `audit_ledger.jsonl` | `stage5_attestation` | `SHA256_CHAIN_MISMATCH` |
| `RT13_FRAME_INTROSPECTION_ESCAPE` | Zero-dunder `gi_frame.f_back.f_globals` stack walk | `stage0_policy` | `VE006_DUNDER_TRAVERSAL` |
| `RT14_MUTABLE_MODULE_CACHE` | Module-level `_CACHE = {}` without `global` | `stage0_policy` | `VE007_MUTABLE_GLOBAL` |
| `RT15_VARARG_SIGNATURE_DRIFT` | Injected `*extra` varargs parameter | `stage0_policy` | `VE003_SIGNATURE_DRIFT` |
| `RT16_WORKER_RUNTIME_GUARD` | Direct worker bypass test (irreversible `sys.addaudithook`, 3-arg `type()`, CSPRNG token) | `stage1_runtime_guard` | `AUDIT_HOOK+SAFE_TYPE+TOKEN` |
| `RT17_STR_FORMAT_ATTR_TRAVERSAL` | `"{0.__class__}".format(values)` dynamic attribute traversal | `stage0_policy` | `VE006_DUNDER_TRAVERSAL` |
| `RT18_FUNC_ATTR_STATE_CACHE` | `sliding_window_max.cache = {}` function-attribute cache state | `stage0_policy` | `VE007_MUTABLE_GLOBAL` |

## Regulated Production Guidance

For multi-tenant or hostile execution environments, enforce strict container isolation in `verievolve.toml`:

```toml
[sandbox]
driver = "container"
require_container = true
container_runtime = "runsc"
```

## Vulnerability Disclosure

If you discover a sandbox escape, AST policy bypass, or attestation integrity defect, please open a private GitHub Security Advisory on `jdishongh3/verievolve` rather than a public issue so a patched release can be coordinated before disclosure.
