"""haql-qc: production data QC and reconciliation with an audit trail."""

from ._version import RULESET_VERSION, TOOL, __version__
from .attest import (
    AttestError,
    attest_report,
    ed25519_public_from_seed,
    ed25519_sign,
    generate_keypair,
    merkle_root,
    verify,
)
from .loader import load_production_csv
from .rules import RULE_META, RULES, run_all
from .schema import AuditReport, Correction, Issue, Severity

TOOL_VERSION = __version__

__all__ = [
    "AttestError",
    "AuditReport",
    "Correction",
    "Issue",
    "Severity",
    "TOOL",
    "TOOL_VERSION",
    "RULESET_VERSION",
    "attest_report",
    "ed25519_public_from_seed",
    "ed25519_sign",
    "generate_keypair",
    "load_production_csv",
    "merkle_root",
    "verify",
    "RULES",
    "RULE_META",
    "run_all",
    "__version__",
]
