"""CodeDEE Module 6 — Dual-Mode Auto-Fix Synthesizer & 3-Gate Verifier."""
from .controller import (
    AttemptRecord,
    PatchResult,
    generate_verified_refactor_patch,
    generate_verified_security_patch,
)
from .synthesizer import (
    build_refactor_patch_prompt,
    build_security_patch_prompt,
    extract_patched_code,
    synthesize_refactor_patch,
    synthesize_security_patch,
)
from .verifier import (
    GateOutcome,
    MaintainabilityViolation,
    VerificationReport,
    verify_patch,
)

__all__ = [
    "AttemptRecord",
    "GateOutcome",
    "MaintainabilityViolation",
    "PatchResult",
    "VerificationReport",
    "build_refactor_patch_prompt",
    "build_security_patch_prompt",
    "extract_patched_code",
    "generate_verified_refactor_patch",
    "generate_verified_security_patch",
    "synthesize_refactor_patch",
    "synthesize_security_patch",
    "verify_patch",
]
