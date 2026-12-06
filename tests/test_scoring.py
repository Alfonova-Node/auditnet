"""Tests for pinned scoring: F1 base + report-similarity penalties."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from protocol import AuditReport, Finding
from scoring import (
    PENALTY_LATER,
    ScoredReport,
    final_scores,
    score_report,
)


def F(kind, hk, ref, conf=0.95):
    return Finding(kind=kind, accused_hotkey=hk, evidence_ref=ref,
                   confidence=conf)


GT = {("weight_copy", "abc")}


def rep(findings):
    return AuditReport(task_commit_hash="t", findings=findings, scanned_blocks=100)


def S(hk, report, elapsed=1.0, at=None):
    return ScoredReport(hotkey=hk, report=report, elapsed_s=elapsed,
                        received_at=at or (1.0 + elapsed))


def test_f1_crushes_spammer():
    # 1 true + 30 false positives: linear blend pays recall; F1 does not
    findings = [F("weight_copy", "abc", "e0")] + [
        F("weight_copy", f"fake{i}", f"n{i}") for i in range(30)]
    s = score_report(rep(findings), GT, elapsed_s=1.0)
    assert s < 0.1, s


def test_full_credit_honest():
    s = score_report(rep([F("weight_copy", "abc", "e1")]), GT, elapsed_s=1.0)
    assert s > 1.0  # F1=1.0 plus speed bonus


def test_victim_not_taxed_copier_discounted():
    victim = S("victim", rep([F("weight_copy", "abc", "victim-ref:e0")]), 1.0, at=10.0)
    copier = S("copier", rep([F("weight_copy", "abc", "victim-ref:e0", 1.0)]), 2.0, at=20.0)
    final = final_scores([victim, copier], GT)
    assert final["victim"] > 1.0          # keeps full raw score
    assert final["copier"] < final["victim"] * PENALTY_LATER + 0.01


def test_honest_convergence_not_penalised():
    # same truth, DIFFERENT evidence refs -> no penalty either way
    a = S("a", rep([F("weight_copy", "abc", "a-ref:e0")]), 1.0, at=10.0)
    b = S("b", rep([F("weight_copy", "abc", "b-ref:e0")]), 1.2, at=12.0)
    final = final_scores([a, b], GT)
    assert abs(final["a"] - final["b"]) < 0.02
    assert final["a"] > 1.0


def test_sybil_twin_discounted():
    r = lambda c: rep([F("weight_copy", "abc", "ring:e0", c)])
    one = S("s1", r(0.95), 1.0, at=10.0)
    two = S("s2", r(0.95), 1.4, at=14.0)
    final = final_scores([one, two], GT)
    assert final["s1"] > 1.0
    assert final["s2"] < final["s1"] * PENALTY_LATER + 0.01
