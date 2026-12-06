"""AuditNet scoring: ground-truth scoring + report-similarity Sybil penalty.

Used identically by the validator neuron and the simulation so that the
incentive rules are one pinned implementation, not two.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from protocol import AuditReport

# scoring weights — F1 base (harmonic mean punishes noise-flooding)
SPEED_BONUS_MAX = 0.1
SPEED_BONUS_WINDOW_S = 60.0

# report-similarity (Sybil / copying) penalty
# first arrival keeps FULL score (copying must never tax the victim);
# every near-identical LATER report keeps only PENALTY_LATER.
SIM_JACCARD_THRESHOLD = 0.9
PENALTY_FIRST = 1.0
PENALTY_LATER = 0.1


@dataclass
class ScoredReport:
    hotkey: str
    report: AuditReport
    elapsed_s: float
    received_at: float = field(default_factory=time.time)


def score_report(report: AuditReport, gt: Set[Tuple[str, str]], elapsed_s: float) -> float:
    """Raw score for one report vs validator ground truth (before penalties).

    F1 base: harmonic mean of precision/recall — a spammer that finds the
    truth but floods 30 false positives collapses to ~its precision, while
    a linear blend would still pay it the full recall term.
    """
    claimed = {(f.kind, f.accused_hotkey) for f in report.findings}
    tp = len(claimed & gt)
    fp = len(claimed - gt)
    fn = len(gt - claimed)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    if tp > 0:
        f1 *= 1.0 + SPEED_BONUS_MAX * (1.0 - min(elapsed_s / SPEED_BONUS_WINDOW_S, 1.0))
    return max(0.0, f1)


def _report_similarity(a: AuditReport, b: AuditReport) -> float:
    """Jaccard over (kind, accused, evidence_ref) — evidence_ref makes naive
    copying distinguishable from honest convergence on true findings."""
    sa = {(f.kind, f.accused_hotkey, f.evidence_ref) for f in a.findings}
    sb = {(f.kind, f.accused_hotkey, f.evidence_ref) for f in b.findings}
    if not sa and not sb:
        return 0.0
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / union if union else 0.0


def final_scores(
    scored: List[ScoredReport],
    gt: Set[Tuple[str, str]],
) -> Dict[str, float]:
    """Raw precision/recall/speed scores + similarity penalties -> final map."""
    raw: Dict[str, float] = {}
    for s in scored:
        raw[s.hotkey] = score_report(s.report, gt, s.elapsed_s)

    factor: Dict[str, float] = defaultdict(lambda: 1.0)
    ordered = sorted(scored, key=lambda s: (s.received_at, s.hotkey))
    for i, a in enumerate(ordered):
        for b in ordered[i + 1:]:
            sim = _report_similarity(a.report, b.report)
            if sim >= SIM_JACCARD_THRESHOLD and a.hotkey != b.hotkey:
                factor[b.hotkey] *= PENALTY_LATER
                factor[a.hotkey] *= PENALTY_FIRST

    return {hk: raw[hk] * factor[hk] for hk in raw}
