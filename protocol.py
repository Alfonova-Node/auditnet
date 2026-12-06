"""AuditNet protocol: message schemas for audit tasks and reports.

2026 stack: plain pydantic models transported over signed HTTP
(transport.py) instead of legacy Synapse base classes.
"""

from typing import List, Optional

from pydantic import BaseModel, Field


class Finding(BaseModel):
    """A single anomaly claim in an audit report."""

    kind: str = Field(..., description="weight_copy | sybil | emission_anomaly")
    accused_hotkey: str = Field(..., description="ss58 hotkey of accused party")
    evidence_ref: str = Field(..., description="block/epoch reference for the evidence")
    confidence: float = Field(..., ge=0.0, le=1.0)
    detail: str = Field("", description="short human-readable justification")


class AuditTask(BaseModel):
    """Validator → Miner: an audit job for a target subnet/window."""

    target_netuid: int = Field(..., description="NetUID of the subnet under audit")
    window_start_block: int = Field(..., description="First block of audit window")
    window_end_block: int = Field(..., description="Last block of audit window (inclusive)")

    # Versioned detector algorithm — pinned so miner and validator run
    # identical logic on identical data (anti drift / scoring manipulation).
    detector_version: str = Field(..., description="Hash-pinned detector version")

    # Commit-reveal: task hash committed before window data revealed
    task_commit_hash: Optional[str] = Field(None, description="H(task_seed)")

    detect_weight_copy: bool = Field(True)
    detect_sybil: bool = Field(True)
    detect_emission_anomaly: bool = Field(True)


class AuditReport(BaseModel):
    """Miner → Validator: findings for an audit task."""

    task_commit_hash: Optional[str] = Field(None)
    findings: List[Finding] = Field(default_factory=list)
    # Miner's own claim about the data window it inspected (anti-shortcut)
    scanned_blocks: int = Field(0, description="blocks actually scanned")
