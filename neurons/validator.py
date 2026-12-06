"""AuditNet validator neuron (2026 stack).

Loop: snapshot chain → commit task → query miner axons (signed HTTP) →
recompute ground truth with pinned detectors → score reports → set weights.
"""

import argparse
import asyncio
import hashlib
import os
import random
import sys
import time
from collections import defaultdict
from typing import Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bittensor as bt

from chain_client import Chain
from detectors import (
    DETECTOR_VERSION,
    emission_scan,
    sybil_scan,
    weight_copy_scan,
)
from chain_index import ChainIndex
from protocol import AuditReport, AuditTask
from transport import post, sign_payload, verify_envelope

DB_PATH = os.environ.get("AUDITNET_DB", "/root/auditnet/data/index.sqlite")


class Validator:
    def __init__(self, wallet_name: str, hotkey: str, netuid: int):
        self.wallet = bt.wallet(name=wallet_name, hotkey=hotkey)
        self.chain = Chain("test")
        self.netuid = netuid
        self.index = ChainIndex(DB_PATH)
        self.scores: Dict[str, float] = defaultdict(float)

    def keypair(self):
        return self.wallet.hotkey.get_keypair()

    async def make_task(self) -> Tuple[AuditTask, int]:
        block = await self.chain.current_block()
        end_block = block - 360
        start_block = end_block - 360
        seed = f"{self.wallet.hotkey.ss58_address}:{block}:{random.randrange(2**32)}"
        commit = hashlib.sha256(seed.encode()).hexdigest()
        target = random.randrange(1, 64)
        task = AuditTask(
            target_netuid=target,
            window_start_block=start_block,
            window_end_block=end_block,
            detector_version=DETECTOR_VERSION,
            task_commit_hash=commit,
        )
        return task, target

    def ground_truth(self, task: AuditTask) -> set:
        epoch_lo, epoch_hi = task.window_start_block // 360, task.window_end_block // 360
        gt = set()
        if task.detect_weight_copy:
            wh = self.index.weight_history(task.target_netuid, epoch_lo, epoch_hi)
            for v in weight_copy_scan(wh):
                gt.add(("weight_copy", v.copier))
        if task.detect_sybil:
            regs = self.index.registrations(
                task.target_netuid, task.window_start_block, task.window_end_block
            )
            for c in sybil_scan(regs, {}):
                for m in c.members:
                    gt.add(("sybil", m))
        if task.detect_emission_anomaly:
            ems = self.index.emissions(task.target_netuid, epoch_lo, epoch_hi)
            for a in emission_scan(ems):
                gt.add(("emission_anomaly", a.hotkey))
        return gt

    def score_report(self, report: AuditReport, gt: set, elapsed: float) -> float:
        claimed = {(f.kind, f.accused_hotkey) for f in report.findings}
        tp = len(claimed & gt)
        fp = len(claimed - gt)
        fn = len(gt - claimed)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        base = 0.7 * precision + 0.3 * recall
        if tp > 0:
            base += max(0.0, 0.1 - 0.1 * min(elapsed / 60.0, 1.0))
        return max(0.0, base)

    async def set_weights(self):
        if not self.scores:
            return
        uids_hks = [(u, s) for u, s in self.scores.items()]
        # map hotkeys to uids via metagraph
        mg = await self.chain.metagraph(self.netuid)
        hk2uid = {n.hotkey: n.uid for n in mg.neurons}
        uids, vals = [], []
        for hk, s in uids_hks:
            if hk in hk2uid:
                uids.append(hk2uid[hk])
                vals.append(max(s, 0.0))
        if not uids:
            return
        total = sum(vals) or 1.0
        weights = [v / total for v in vals]
        import bittensor.intents as intents

        await self.chain.execute(
            intents.SetWeights(netuid=self.netuid, uids=uids, weights=weights),
            self.wallet,
        )


async def run(v: Validator):
    import functools

    while True:
        try:
            await asyncio.get_event_loop().run_in_executor(
                None, functools.partial(v.index.pull_snapshot, None, v.netuid)
            )
        except Exception:
            pass
        task, target = await v.make_task()
        mg = await v.chain.metagraph(v.netuid)
        axons = v.chain.axons(mg)
        env = sign_payload(v.keypair(), {"task": task.model_dump()})
        gt = v.ground_truth(task)
        results = await asyncio.gather(*[
            _query(axon, env) for axon in axons
        ], return_exceptions=True)
        for axon, res in zip(axons, results):
            if not isinstance(res, dict):
                continue
            ok, kp = verify_envelope(res)
            if not ok or kp.ss58_address != axon["hotkey"]:
                continue
            report = AuditReport(**res["payload"]["report"])
            s = v.score_report(report, gt, elapsed=1.0)
            v.scores[axon["hotkey"]] = 0.9 * v.scores[axon["hotkey"]] + 0.1 * s
        await v.set_weights()
        await asyncio.sleep(300)


async def _query(axon: dict, env: dict):
    url = f"http://{axon['ip']}:{axon['port']}/audit"
    return await asyncio.get_event_loop().run_in_executor(None, post, url, env, 30)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--wallet.name", dest="wallet_name", default="auditnet_v")
    p.add_argument("--wallet.hotkey", dest="hotkey", default="default")
    p.add_argument("--netuid", type=int, default=0)
    ns = p.parse_args()
    v = Validator(ns.wallet_name, ns.hotkey, ns.netuid)
    asyncio.run(_main(v))


async def _main(v: Validator):
    await v.chain.connect()
    await run(v)


if __name__ == "__main__":
    main()
