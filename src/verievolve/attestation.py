from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from verievolve.archive import CandidateRecord, sha256_text
from verievolve.version import __version__

GENESIS_HASH = "0" * 64

SARIF_RULE_DESCRIPTIONS: dict[str, str] = {
    "VE000_PATCH_MISMATCH": "Malformed or out-of-bounds SEARCH/REPLACE diff or EVOLVE-BLOCK fence forgery.",
    "VE001_SYNTAX_ERROR": "Mutated candidate failed Python AST parsing.",
    "VE002_MISSING_TARGET": "Baseline source is missing the declared top-level target function.",
    "VE003_SIGNATURE_DRIFT": "Candidate altered target function signature, defaults, or decorators.",
    "VE004_UNAUTHORIZED_IMPORT": "Candidate imported a module outside the allowlisted enterprise policy.",
    "VE005_BANNED_IDENTIFIER": "Candidate referenced a prohibited builtin or dunder identifier.",
    "VE006_DUNDER_TRAVERSAL": "Candidate attempted dunder or frame/coroutine/MRO attribute introspection.",
    "VE007_MUTABLE_GLOBAL": "Candidate introduced global state, mutable module state, or mutable default arguments.",
    "VE008_COMPLEXITY_CAP": "Candidate exceeded cyclomatic complexity ceiling.",
    "VE009_AST_BLOAT_CAP": "Candidate exceeded AST size bloat ratio ceiling.",
    "VE010_TIMEOUT": "Candidate exceeded isolated sandbox CPU or wall-clock timeout.",
    "VE011_WORKER_CRASH": "Isolated sandbox worker exited abnormally without emitting a verified payload.",
    "VE012_SEMANTIC_MISMATCH": "Candidate failed differential equivalence, immutability, or stateless determinism checks.",
    "VE013_MEMORY_CAP": "Candidate exceeded traced peak heap memory ceiling.",
    "VE014_FORMAL_COUNTEREXAMPLE": "Z3 symbolic equivalence solver produced a counterexample.",
    "VE_CHAMPION_CERTIFIED": "Candidate passed all deterministic, differential, and statistical verification gates.",
}


def _canonical_json(data: dict[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _read_last_nonempty_line(path: Path) -> str | None:
    """Reads the final non-empty line without buffering huge audit ledgers into memory."""
    size = path.stat().st_size
    if size == 0:
        return None
    chunk_size = min(8192, size)
    with path.open("rb") as fh:
        pos = size
        buf = b""
        while pos > 0:
            read_len = min(chunk_size, pos)
            pos -= read_len
            fh.seek(pos)
            buf = fh.read(read_len) + buf
            lines = [ln for ln in buf.splitlines() if ln.strip()]
            if len(lines) >= 2 or pos == 0:
                if lines:
                    return lines[-1].decode("utf-8")
                return None
    return None


class AuditLedger:
    """
    Append-only SHA-256 hash-chained (and optional HMAC-SHA256 signed) enterprise audit ledger.
    Provides tamper-evident lineage for SOC 2, ISO 27001, and SLSA v1.0 compliance.
    """

    def __init__(self, ledger_path: str | Path, signing_key: str | None = None) -> None:
        self.ledger_path = Path(ledger_path)
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        self._signing_key = (
            signing_key
            if signing_key is not None
            else os.environ.get("VERIEVOLVE_SIGNING_KEY", "")
        ).encode("utf-8")
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS_HASH

        if self.ledger_path.exists():
            tail_line = _read_last_nonempty_line(self.ledger_path)
            if tail_line is not None:
                tail = json.loads(tail_line)
                self._seq = int(tail["seq"])
                self._last_hash = str(tail["entry_hash"])

    def record_event(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            body = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "prev_hash": self._last_hash,
                "payload": payload,
            }
            canonical = _canonical_json(body)
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            record = dict(body)
            record["entry_hash"] = entry_hash
            if self._signing_key:
                record["hmac_sha256"] = hmac.new(
                    self._signing_key, entry_hash.encode("utf-8"), hashlib.sha256
                ).hexdigest()

            with self.ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical_json(record) + "\n")
                fh.flush()

            self._last_hash = entry_hash
            return record


def verify_ledger_file(ledger_path: str | Path, signing_key: str | None = None) -> tuple[bool, str, int]:
    """Cryptographically verifies every hash link and optional HMAC signature in O(1) memory."""
    path = Path(ledger_path)
    if not path.exists():
        return False, f"Ledger file not found: {path}", 0

    key_bytes = (
        signing_key
        if signing_key is not None
        else os.environ.get("VERIEVOLVE_SIGNING_KEY", "")
    ).encode("utf-8")

    expected_prev = GENESIS_HASH
    count = 0

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            if not raw_line.strip():
                continue
            count += 1
            try:
                entry = json.loads(raw_line)
                if not isinstance(entry, dict):
                    return False, f"Corrupt ledger entry at line {line_no}: expected JSON object.", count
            except json.JSONDecodeError as exc:
                return False, f"Corrupt ledger JSON at line {line_no}: {exc.msg}", count

            if entry.get("seq") != count:
                return False, f"Sequence gap at line {line_no}: expected seq={count}, got {entry.get('seq')}", count
            if entry.get("prev_hash") != expected_prev:
                return False, f"Broken hash chain at line {line_no}: prev_hash mismatch.", count

            try:
                body = {
                    "seq": entry["seq"],
                    "timestamp_utc": entry["timestamp_utc"],
                    "event_type": entry["event_type"],
                    "prev_hash": entry["prev_hash"],
                    "payload": entry["payload"],
                }
            except KeyError as exc:
                return False, f"Missing required ledger field {exc} at line {line_no}.", count

            recomputed = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            if recomputed != entry.get("entry_hash"):
                return False, f"Payload tamper detected at line {line_no}: entry_hash mismatch.", count

            if key_bytes:
                if "hmac_sha256" not in entry:
                    return False, f"Missing HMAC signature at line {line_no} (signing key configured).", count
                expected_mac = hmac.new(key_bytes, recomputed.encode("utf-8"), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected_mac, str(entry["hmac_sha256"])):
                    return False, f"Invalid HMAC signature at line {line_no}.", count

            expected_prev = recomputed

    return True, f"Verified {count} tamper-evident ledger entries (head={expected_prev[:16]}...).", count


def export_slsa_provenance(
    output_path: str | Path,
    target_filename: str,
    seed_source: str,
    champion: CandidateRecord,
    sandbox_driver: str,
    ledger_head_hash: str,
) -> Path:
    """Exports an in-toto Statement v1 / SLSA v1.0 Provenance attestation JSON."""
    now_iso = datetime.now(timezone.utc).isoformat()
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": target_filename,
                "digest": {"sha256": champion.source_sha256},
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/jdishongh3/verievolve/attestation/v1",
                "externalParameters": {
                    "target": target_filename,
                    "baseline_sha256": sha256_text(seed_source),
                    "sandbox_driver": sandbox_driver,
                },
                "internalParameters": {
                    "champion_id": champion.candidate_id,
                    "generation": champion.generation,
                    "model_id": champion.model_id,
                    "speedup_x": champion.speedup_x,
                    "instruction_reduction_x": champion.instruction_reduction_x,
                    "paired_ttest_p_value": champion.p_value,
                    "statistically_significant": champion.statistically_significant,
                    "niche": list(champion.niche),
                },
            },
            "runDetails": {
                "builder": {
                    "id": "https://github.com/jdishongh3/verievolve",
                    "version": {"verievolve": __version__},
                },
                "metadata": {
                    "invocationId": ledger_head_hash,
                    "finishedOn": now_iso,
                },
            },
        },
    }
    out = Path(output_path)
    out.write_text(json.dumps(statement, indent=2) + "\n", encoding="utf-8")
    return out


def export_sarif_report(
    output_path: str | Path,
    target_filename: str,
    rejected_events: list[dict[str, Any]],
    champion: CandidateRecord,
) -> Path:
    """Exports OASIS SARIF v2.1.0 report with explicit rule descriptors for GitHub Code Scanning."""
    results: list[dict[str, Any]] = []
    seen_rules: dict[str, None] = {}

    for rej in rejected_events:
        rule_id = str(rej.get("rule_id", "VE_REJECTED"))
        seen_rules[rule_id] = None
        results.append({
            "ruleId": rule_id,
            "level": "warning" if rule_id.startswith("VE00") else "note",
            "message": {
                "text": (
                    f"[Rejected Candidate Gen {rej.get('generation')}] "
                    f"Stage={rej.get('stage')} | {rej.get('reason')}"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": target_filename},
                        "region": {"startLine": 1},
                    }
                }
            ],
        })

    seen_rules["VE_CHAMPION_CERTIFIED"] = None
    results.append({
        "ruleId": "VE_CHAMPION_CERTIFIED",
        "level": "note",
        "message": {
            "text": (
                f"Certified evolutionary optimization: {champion.speedup_x:.2f}x speedup, "
                f"{champion.instruction_reduction_x:.2f}x fewer bytecode instructions "
                f"(p={champion.p_value:.4g}, sha256={champion.source_sha256[:12]})."
            )
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": target_filename},
                    "region": {"startLine": 1},
                }
            }
        ],
    })

    rules = [
        {
            "id": rid,
            "shortDescription": {
                "text": SARIF_RULE_DESCRIPTIONS.get(
                    rid, f"VeriEvolve verification gate rule `{rid}`."
                )
            },
            "helpUri": "https://github.com/jdishongh3/verievolve/blob/main/SECURITY.md",
        }
        for rid in seen_rules
    ]

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VeriEvolve",
                        "version": __version__,
                        "informationUri": "https://github.com/jdishongh3/verievolve",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    out = Path(output_path)
    out.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return out
