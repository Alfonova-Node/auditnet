"""Self-test for deterministic detectors: synthetic gaming scenarios.

Builds fake chain data containing KNOWN weight-copiers, a Sybil cluster,
and an emission spike — then verifies detectors recover the planted truth.
This doubles as the adversarial demo backbone (M4): we run a gaming
validator/miner and show AuditNet catches it.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detectors import weight_copy_scan, sybil_scan, emission_scan

PASS = "✅"
FAIL = "❌"


def test_weight_copy():
    # epoch -> {hotkey: weights}
    honest_a = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERErEn5vBXTdKvtdFaX"  # source
    honest_b = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
    copier = "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeweumXRpLe"
    hist = {}
    for ep in range(1, 4):
        hist[ep] = {
            honest_a: [0.1 * ep, 0.2, 0.3, 0.4],
            honest_b: [0.4, 0.3, 0.2, 0.1],
        }
    hist[2][copier] = [0.0999, 0.2001, 0.3, 0.4]  # copies A's ep1 AFTER it
    v = weight_copy_scan(hist)
    found = {x.copier for x in v}
    assert copier in found, f"copier not detected: {v}"
    assert honest_a not in found and honest_b not in found
    print(f"{PASS} weight-copy: copier flagged, honest keys clean")


def test_weight_copy_negative():
    # identical vectors submitted at the SAME epoch = convergence, not copying
    a = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERErEn5vBXTdKvtdFaX"
    b = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
    hist = {1: {a: [0.5, 0.5, 0.0, 0.0], b: [0.5, 0.5, 0.0, 0.0]}}
    v = weight_copy_scan(hist)
    assert not v, f"false positive on simultaneous convergence: {v}"
    print(f"{PASS} weight-copy negative: no FP on same-epoch similarity")


def test_sybil():
    k1 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERErEn5vBXTdKvtdFaX"
    k2 = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
    k3 = "5DAAnrj7VHTznn2AWBemMuyBwZWs6FNFjdyVXUeweumXRpLe"
    regs = [
        (100, k1, "1.2.3.4:9001"),
        (105, k2, "1.2.3.4:9001"),  # same ip:port
        (110, k3, "9.9.9.9:7000"),  # independent
    ]
    clusters = sybil_scan(regs, {})
    members = set()
    for c in clusters:
        members.update(c.members)
    assert k1 in members and k2 in members, f"sybil pair missed: {clusters}"
    assert k3 not in members, "innocent key flagged"
    print(f"{PASS} sybil: shared-infra pair clustered, independent key clean")


def test_emission():
    ems = {ep: {f"hk{i}": 1.0 for i in range(10)} for ep in range(1, 6)}
    ems[5]["hk9"] = 50.0  # spike
    ems[5]["hk0"] = 0.01  # drop
    a = emission_scan(ems)
    flagged = {(x.hotkey, x.direction) for x in a}
    assert ("hk9", "spike") in flagged, f"spike missed: {a}"
    assert ("hk0", "drop") in flagged, f"drop missed: {a}"
    print(f"{PASS} emission: spike and drop both flagged")


if __name__ == "__main__":
    test_weight_copy()
    test_weight_copy_negative()
    test_sybil()
    test_emission()
    print("\nALL DETECTOR TESTS PASSED")
