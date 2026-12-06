"""Deterministic ground-truth detectors.

Both the validator (ground truth) and the miner (detection) run THESE
functions on the same chain data for the same window. Versioned via
DETECTOR_VERSION so scores stay comparable across an epoch.

Chain data abstraction: a `ChainIndex` object exposes
  .weight_history(netuid, start, end)  -> {block: {hotkey: [weights]}}
  .registrations(netuid, start, end)   -> [(block, hotkey, ip_port)]
  .emissions(netuid, start, end)       -> {epoch: {hotkey: emission}}
  .response_times(netuid, start, end)  -> {hotkey: [response_ms]}
"""

import hashlib
import math
from dataclasses import dataclass
from typing import Dict, List, Tuple

DETECTOR_VERSION = "v1.0.0"


def version_hash() -> str:
    return hashlib.sha256(DETECTOR_VERSION.encode()).hexdigest()[:16]


# ---------------------------------------------------------------- weight copy

@dataclass
class CopyVerdict:
    copier: str
    source: str
    similarity: float
    precedence_blocks: int  # how many blocks AFTER source did copier submit


def weight_copy_scan(
    weight_history: Dict[int, Dict[str, List[float]]],
    sim_threshold: float = 0.97,
) -> List[CopyVerdict]:
    """Detect weight copying: validator B's weight vector is near-identical to
    validator A's EARLIER submission at similarity above threshold.

    Temporal precedence is the key test: random convergence produces similar
    vectors at the same time; copying produces similarity WITH a lag.
    Deterministic: same input -> same verdict list (sorted for stability).
    """
    verdicts: List[CopyVerdict] = []
    events = sorted(weight_history.items())  # [(block, {hotkey: weights})]
    by_hotkey: Dict[str, List[Tuple[int, List[float]]]] = {}
    for block, weights in events:
        for hk, w in weights.items():
            by_hotkey.setdefault(hk, []).append((block, w))

    hks = sorted(by_hotkey)
    for i, hk_a in enumerate(hks):
        for hk_b in hks[i + 1:]:
            # test BOTH directions: either side may be the copier
            for src, dst in ((hk_a, hk_b), (hk_b, hk_a)):
                for (block_s, w_s) in by_hotkey[src]:
                    best = None
                    for (block_d, w_d) in by_hotkey[dst]:
                        if block_d <= block_s:
                            continue  # dst must come after src to have copied
                        sim = _cosine(w_s, w_d)
                        if sim >= sim_threshold:
                            lag = block_d - block_s
                            if best is None or sim > best.similarity:
                                best = CopyVerdict(dst, src, sim, lag)
                    if best:
                        verdicts.append(best)
    verdicts.sort(key=lambda v: (v.copier, v.source))
    return verdicts


def _cosine(u: List[float], v: List[float]) -> float:
    if not u or not v or len(u) != len(v):
        return 0.0
    dot = sum(a * b for a, b in zip(u, v))
    nu = math.sqrt(sum(a * a for a in u))
    nv = math.sqrt(sum(b * b for b in v))
    if nu == 0.0 or nv == 0.0:
        return 0.0
    return dot / (nu * nv)


# --------------------------------------------------------------------- sybil

@dataclass
class SybilCluster:
    members: List[str]
    reasons: List[str]  # e.g. ["shared_ip", "timing_corr_0.98"]


def sybil_scan(
    registrations: List[Tuple[int, str, str]],
    response_times: Dict[str, List[int]],
    timing_corr_threshold: float = 0.95,
    shared_ip: bool = True,
) -> List[SybilCluster]:
    """Cluster miner keys that look like one operator.

    Signals: identical registration ip:port, near-identical response-time
    distributions (Pearson corr over quantized buckets).
    """
    clusters: List[SybilCluster] = []
    by_ip: Dict[str, List[str]] = {}
    for _block, hotkey, ip_port in registrations:
        by_ip.setdefault(ip_port.split(":")[0], []).append(hotkey)

    grouped = {frozenset(v) for v in by_ip.values() if len(v) > 1}
    # timing-correlation pairs
    hks = sorted(response_times)
    pairs = set()
    for i, a in enumerate(hks):
        for b in hks[i + 1:]:
            r = _pearson(response_times[a], response_times[b])
            if r >= timing_corr_threshold:
                pairs.add(frozenset((a, b)))

    # union-find over all signals
    parent: Dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for g in grouped:
        g = list(g)
        if shared_ip:
            for x in g[1:]:
                union(g[0], x)
    for p in pairs:
        a, b = tuple(p)
        union(a, b)

    comps: Dict[str, List[str]] = {}
    for hk in set(parent):
        comps.setdefault(find(hk), []).append(hk)
    for root, members in comps.items():
        if len(members) > 1:
            reasons = []
            if shared_ip and len(members) > 1:
                reasons.append("shared_ip_or_timing")
            clusters.append(SybilCluster(sorted(members), reasons))
    clusters.sort(key=lambda c: c.members)
    return clusters


def _pearson(u: List[int], v: List[int]) -> float:
    n = min(len(u), len(v))
    if n < 3:
        return 0.0
    u, v = u[:n], v[:n]
    mu, mv = sum(u) / n, sum(v) / n
    du = [x - mu for x in u]
    dv = [x - mv for x in v]
    den = math.sqrt(sum(x * x for x in du) * sum(x * x for x in dv))
    if den == 0.0:
        return 0.0
    return sum(a * b for a, b in zip(du, dv)) / den


# ------------------------------------------------------------------ emission

@dataclass
class EmissionAnomaly:
    hotkey: str
    epoch: int
    zscore: float
    direction: str  # "spike" | "drop"


def emission_scan(
    emissions: Dict[int, Dict[str, float]],
    z_threshold: float = 4.0,
) -> List[EmissionAnomaly]:
    """Flag per-hotkey emission spikes/drops vs the subnet's rolling median."""
    anomalies: List[EmissionAnomaly] = []
    epochs = sorted(emissions)
    for epoch in epochs:
        vals = emissions[epoch]
        if len(vals) < 5:
            continue
        med = _median(list(vals.values()))
        mad = _median([abs(v - med) for v in vals.values()]) or 1e-9
        for hk, v in sorted(vals.items()):
            z = 0.6745 * (v - med) / mad
            if abs(z) >= z_threshold:
                anomalies.append(
                    EmissionAnomaly(hk, epoch, round(z, 3), "spike" if z > 0 else "drop")
                )
    return anomalies


def _median(xs: List[float]) -> float:
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return 0.0
    m = n // 2
    return s[m] if n % 2 else (s[m - 1] + s[m]) / 2
