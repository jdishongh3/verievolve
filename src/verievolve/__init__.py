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
from verievolve.policy import BaselineProfile, StaticPolicyReport, analyze_static_policy
from verievolve.providers import ProviderError
from verievolve.verifier import EvalOutcome, VerificationCascade
from verievolve.version import __version__

__all__ = [
    "AuditLedger",
    "BaselineProfile",
    "CandidateRecord",
    "EvalOutcome",
    "EvolutionEngine",
    "EvolutionSummary",
    "HotspotCandidate",
    "LineageArchive",
    "ProviderError",
    "StaticPolicyReport",
    "VeriEvolveConfig",
    "VerificationCascade",
    "__version__",
    "analyze_static_policy",
    "load_config",
    "scan_repository_hotspots",
    "verify_ledger_file",
    "wrap_function_with_evolve_block",
]
