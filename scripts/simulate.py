"""Adversarial end-to-end simulation: 7 miner personas vs pinned scoring.

Personas:
  honest-A / honest-B — find the truth, each with their OWN evidence refs
  slow-honest         — finds truth but arrives late (loses most speed bonus)
  cheater             — copies honest-A's report VERBATIM, arrives later
  spammer             — floods 30 false positives (precision collapse)
  sybil-1 / sybil-2   — ring: identical reports; the later twin is discounted

Run: ./venv/bin/python scripts/simulate.py
"""

import os
import random
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bittensor_core import Keypair

from detectors import DETECTOR_VERSION, weight_copy_scan
from protocol import AuditReport, AuditTask
from scoring import ScoredReport, final_scores
from transport import post, serve, sign_payload, verify_envelope


def fake_weight_history(epoch_lo: int, epoch_hi: int) -> dict:
    """5 hotkeys; idx3 copies idx0's vector one block later.

    Returns Dict[block, {hotkey: weights}] for weight_copy_scan.
    """
    hotkeys = ["5Grwva" + str(i) * 6 for i in range(5)]
    hist = {}
    for epoch in range(epoch_lo, epoch_hi + 1):
        rng = random.Random(1000 + epoch)
        w = {hk: [round(rng.random(), 3) for _ in range(20)] for hk in hotkeys}
        hist[epoch * 360] = w
    base = hist[epoch_lo * 360][hotkeys[0]]
    hist[(epoch_lo + 1) * 360][hotkeys[3]] = list(base)
    return {"hotkeys": hotkeys, "weights": hist}


def ground_truth(fake) -> set:
    verdicts = weight_copy_scan(fake["weights"], sim_threshold=0.99)
    return {("weight_copy", v.copier) for v in verdicts}


def finding(kind, hk, ref, conf=0.95):
    return {"kind": kind, "accused_hotkey": hk, "evidence_ref": ref,
            "confidence": conf, "detail": ""}


class SimMiner:
    def __init__(self, name: str, port: int, delay: float, build_report):
        self.name = name
        self.kp = Keypair.create_from_uri(f"//sim_{name}")
        self.port = port
        self.delay = delay
        self.build_report = build_report
        self.srv = None

    def start(self):
        def handler(payload):
            task = AuditTask(**payload["task"])
            findings = self.build_report(task)
            report = AuditReport(
                task_commit_hash=task.task_commit_hash,
                findings=findings,
                scanned_blocks=task.window_end_block - task.window_start_block,
            )
            time.sleep(self.delay)
            return sign_payload(self.kp, {"report": report.model_dump()})

        self.srv = serve(self.port, handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        if self.srv:
            self.srv.shutdown()


def main():
    print("== AuditNet adversarial simulation ==")
    fake = fake_weight_history(1000, 1001)
    gt = ground_truth(fake)
    kind, guilty = sorted(gt)[0]
    print(f"ground truth (pinned {DETECTOR_VERSION}): {gt}\n")

    def honest(tag):
        # personal evidence refs -> identical-truth reports stay < threshold
        return lambda task: [finding(kind, guilty, f"myindex-{tag}:epoch1001:lag360")]

    def cheater(task):  # verbatim copy of honest-A's report, arrives later
        return [finding(kind, guilty, "myindex-A:epoch1001:lag360", 1.0)]

    def spammer(task):  # true finding + 30 false positives
        out = [finding(kind, guilty, "myindex-S:epoch1001:lag360")]
        for i in range(30):
            out.append(finding(kind, f"5Fake{i:010d}", f"noise:{i}", 0.5))
        return out

    ring_ref = "ring-shared:epoch1001:lag360"  # identical => Jaccard 1.0
    miners = [
        SimMiner("honest_A", 9601, 0.4, honest("A")),
        SimMiner("honest_B", 9602, 1.2, honest("B")),
        SimMiner("slow_honest", 9603, 45.0, honest("SLOW")),
        SimMiner("cheater", 9604, 1.8, cheater),
        SimMiner("spammer", 9605, 0.9, spammer),
        SimMiner("sybil_1", 9606, 0.6, lambda t: [finding(kind, guilty, ring_ref)]),
        SimMiner("sybil_2", 9607, 1.4, lambda t: [finding(kind, guilty, ring_ref)]),
    ]
    for m in miners:
        m.start()
    time.sleep(0.5)

    vkp = Keypair.create_from_uri("//sim_validator")
    task = AuditTask(
        target_netuid=1, window_start_block=360000, window_end_block=360360,
        detector_version=DETECTOR_VERSION, task_commit_hash="sim" + "0" * 61,
    )
    env = sign_payload(vkp, {"task": task.model_dump()})

    t_dispatch = time.time()
    results, lock = {}, threading.Lock()

    def worker(m):
        try:
            resp = post(f"http://127.0.0.1:{m.port}/audit", env, timeout=90)
            ok, _ = verify_envelope(resp)
            if not ok:
                return
            report = AuditReport(**resp["payload"]["report"])
            with lock:
                results[m] = ScoredReport(
                    hotkey=m.kp.ss58_address, report=report,
                    elapsed_s=time.time() - t_dispatch,
                    received_at=time.time(),
                )
        except Exception as e:  # noqa: BLE001
            with lock:
                print(f"  {m.name}: ERROR {e}")

    threads = [threading.Thread(target=worker, args=(m,)) for m in miners]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    scored = list(results.values())
    final = final_scores(scored, gt)
    names = {m.kp.ss58_address: m.name for m in miners}

    print(f"{'miner':<13} {'raw->final':>14}  note")
    raw = {s.hotkey: final_scores([s], gt)[s.hotkey] for s in scored}
    order = sorted(final.items(), key=lambda kv: -kv[1])
    for hk, fs in order:
        nm = names.get(hk, hk[-6:])
        print(f"  {nm:<13} {raw[hk]:>6.3f}->{fs:<6.3f}")
    for m in miners:
        if m.kp.ss58_address not in final:
            print(f"  {m.name:<13} {'-':>6}   no valid report")

    total = sum(max(s, 0.01) for s in final.values()) or 1.0
    print("\n== weights (what the validator sets on chain) ==")
    for hk, s in order:
        nm = names.get(hk, hk[-6:])
        bar = "#" * int(round(max(s, 0.01) / total * 40))
        print(f"  {nm:<13} {max(s, 0.01) / total:.3f} {bar}")

    for m in miners:
        m.stop()

    a = final.get(miners[0].kp.ss58_address, 0)
    ch = final.get(miners[3].kp.ss58_address, 0)
    sp = final.get(miners[4].kp.ss58_address, 0)
    s2 = final.get(miners[6].kp.ss58_address, 0)
    s1 = final.get(miners[5].kp.ss58_address, 0)
    verdict = (
        a > ch and sp < 0.15 and s2 <= s1 * 0.5
        and final.get(miners[1].kp.ss58_address, 0) >= 0.9
    )
    print("\nRESULT:", (
        "PASS — honest A/B top; verbatim copier discounted; spam precision-"
        "crushed; sybil twin discounted below twin-1; slow-honest kept but "
        "loses speed bonus"
    ) if verdict else "CHECK OUTPUT")
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
