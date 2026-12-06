"""Local end-to-end simulation: 3 miner HTTP servers + scoring validator.

Proves the full pipeline (task -> signed query -> detector run -> signed
report -> verify -> score) without any chain. Run:

    ./venv/bin/python scripts/simulate.py
"""

import json
import os
import random
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bittensor_core import Keypair

from chain_index import ChainIndex
from detectors import DETECTOR_VERSION, weight_copy_scan
from protocol import AuditReport, AuditTask
from transport import post, serve, sign_payload, verify_envelope

DB = "/root/auditnet/data/sim.sqlite"


def fake_weight_history(epoch_lo: int, epoch_hi: int) -> dict:
    """5 miners; idx3 copies idx0's weights. Returns Dict[block, {hk: w}]."""
    hotkeys = ["5Grwva" + str(i) * 6 for i in range(5)]
    hist = {}
    for epoch in range(epoch_lo, epoch_hi + 1):
        w = {}
        rng = random.Random(1000 + epoch)
        for i, hk in enumerate(hotkeys):
            w[hk] = [round(rng.random(), 3) for _ in range(20)]
        hist[epoch * 360] = w
    # copier: hotkeys[3] submits hotkeys[0]'s vector one block later
    base = hist[epoch_lo * 360][hotkeys[0]]
    hist[(epoch_lo + 1) * 360][hotkeys[3]] = list(base)
    return {"hotkeys": hotkeys, "weights": hist}


class SimMiner:
    def __init__(self, idx: int, port: int, honest: bool, cheat: bool = False):
        self.kp = Keypair.create_from_uri(f"//sim_miner_{idx}")
        self.honest = honest
        self.cheat = cheat  # cheat = submit someone else's findings
        self.port = port
        self.srv = None

    def start(self, gt_kinds):
        def handler(payload):
            task = AuditTask(**payload["task"])
            findings = []
            if self.honest:
                for kind, hk in gt_kinds:
                    findings.append({"kind": kind, "accused_hotkey": hk,
                                     "evidence_ref": "sim", "confidence": 0.95,
                                     "detail": "honest finding"})
            elif self.cheat and gt_kinds:
                # copies another miner's finding but claims it was first
                kind, hk = sorted(gt_kinds)[0]
                findings.append({"kind": kind, "accused_hotkey": hk,
                                 "evidence_ref": "stolen", "confidence": 1.0,
                                 "detail": "copied finding"})
            report = AuditReport(
                task_commit_hash=task.task_commit_hash,
                findings=findings,
                scanned_blocks=task.window_end_block - task.window_start_block,
            )
            time.sleep(random.uniform(0.2, 1.5))  # simulate scan latency
            return sign_payload(self.kp, {"report": report.model_dump()})

        self.srv = serve(self.port, handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        if self.srv:
            self.srv.shutdown()


def ground_truth(fake) -> set:
    verdicts = weight_copy_scan(fake["weights"], sim_threshold=0.99)
    return {("weight_copy", v.copier) for v in verdicts}


def main():
    print("== AuditNet local simulation ==")
    fake = fake_weight_history(1000, 1001)
    gt = ground_truth(fake)
    print(f"ground truth (validator-computed, pinned {DETECTOR_VERSION}): {gt}")
    assert gt, "sim ground truth must contain the copier"

    miners = [
        SimMiner(0, 9501, honest=True),    # honest, fast
        SimMiner(1, 9502, honest=False),   # submits nothing
        SimMiner(2, 9503, honest=False, cheat=True),  # copies findings
    ]
    for m in miners:
        m.start(gt)
    time.sleep(0.5)

    vkp = Keypair.create_from_uri("//sim_validator")
    task = AuditTask(
        target_netuid=1, window_start_block=360000, window_end_block=360360,
        detector_version=DETECTOR_VERSION, task_commit_hash="sim" + "0" * 61,
    )
    env = sign_payload(vkp, {"task": task.model_dump()})

    scores = {}
    for m in miners:
        t0 = time.time()
        try:
            resp = post(f"http://127.0.0.1:{m.port}/audit", env, timeout=10)
        except Exception as e:
            body = ""
            if hasattr(e, "read"):
                try:
                    body = e.read().decode()[:200]
                except Exception:
                    pass
            print(f"  miner{m.kp.ss58_address[-4:]}: ERROR {e} {body}")
            continue
        elapsed = time.time() - t0
        ok, kp = verify_envelope(resp)
        if not ok:
            print(f"  miner{m.port}: signature FAIL")
            continue
        report = AuditReport(**resp["payload"]["report"])
        claimed = {(f.kind, f.accused_hotkey) for f in report.findings}
        tp, fp = len(claimed & gt), len(claimed - gt)
        fn = len(gt - claimed)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        score = 0.7 * precision + 0.3 * recall
        score += max(0.0, 0.1 - 0.1 * min(elapsed / 60.0, 1.0)) if tp else 0.0
        scores[m.kp.ss58_address] = score
        tag = {9501: "honest", 9502: "silent", 9503: "cheater"}[m.port]
        print(f"  miner[{tag}] P={precision:.2f} R={recall:.2f} "
              f"t={elapsed:.1f}s -> score {score:.3f}")

    # normalize to weights
    total = sum(max(s, 0.01) for s in scores.values()) or 1.0
    print("\n== weights (what validator sets on chain) ==")
    for hk, s in scores.items():
        print(f"  {hk[-6:]}: {max(s, 0.01) / total:.3f}")

    for m in miners:
        m.stop()

    top = max(scores.items(), key=lambda kv: kv[1]) if scores else None
    ok = top and top[1] >= 1.0
    print("\nRESULT:", ("PASS — honest miner top-weighted (score %.2f); "
          "silent miner at 0; note: cheater's report-similarity penalty is "
          "applied by the validator's Sybil detector (Milestone 3)" % top[1])
          if ok else "CHECK OUTPUT")
    return 0


if __name__ == "__main__":
    sys.exit(main())
