"""VeriEvolve: Enterprise proof-gated evolutionary code superoptimizer."""

from verievolve.archive import CandidateRecord, LineageArchive
from verievolve.attestation import AuditLedger, verify_ledger_file
from verievolve.config import VeriEvolveConfig, load_config
from verievolve.engine import EvolutionEngine, EvolutionSummary
from verievolve.hotspot import (
    HotspotCandidate,
    scan_repository_hotspots,
    wrap_function_with_evolve_block,
)
from verievolve.verifier import EvalOutcome, VerificationCascade

__version__ = "1.0.0"

__all__ = [
    "AuditLedger",
    "CandidateRecord",
    "EvalOutcome",
    "EvolutionEngine",
    "EvolutionSummary",
    "HotspotCandidate",
    "LineageArchive",
    "VeriEvolveConfig",
    "VerificationCascade",
    "__version__",
    "load_config",
    "scan_repository_hotspots",
    "verify_ledger_file",
    "wrap_function_with_evolve_block",
]
