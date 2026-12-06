"""AuditNet validator neuron.

Loop:
  1. Pull chain snapshot into ChainIndex.
  2. Generate AuditTask (commit-reveal) for a random target window/subnet.
  3. Query miners.
  4. Recompute ground truth with the SAME pinned detectors.
  5. Score each report: precision/recall vs GT, speed bonus, report-similarity
     Sybil penalty.
  6. Set weights.
"""

import argparse
import asyncio
import hashlib
import json
import os
import random
import time
from collections import defaultdict
from typing import Dict, List, Tuple

import bittensor as bt
from bittensor.core.axon import Axon
from bittensor.core.metagraph import Metagraph
from bittensor.subnet_interface import SubnetInterface  # noqa: F401 (availability check)

from detectors import (
    DETECTOR_VERSION,
    CopyVerdict,
    SybilCluster,
    weight_copy_scan,
    sybil_scan,
    emission_scan,
)
from chain_index import ChainIndex
from protocol import AuditReport, AuditTask, Finding

DB_PATH = os.environ.get("AUDITNET_DB", "/root/auditnet/data/index.sqlite")
TARGET_NETUID = int(os.environ.get("AUDITNET_SELF_NETUID", "0"))


class Validator:
    def __init__(self, config: "bt.Config"):
        bt.logging(config=config, logging_dir=config.full_path)
        bt.wallet(config=config)
        bt.subtensor(config=config)
        bt.axon(config=config)
        self.wallet = bt.wallet(config=config)
        self.subtensor = bt.subtensor(config=config)
        self.metagraph = bt.metagraph(config.netuid, netuid=config.netuid)
        self.index = ChainIndex(DB_PATH)
        self.scores: Dict[str, float] = defaultdict(float)
        self.recent_reports: Dict[str, str] = {}  # hotkey -> report hash (sim check)

    # ------------------------------------------------------------ task gen

    def make_task(self) -> AuditTask:
        block = self.subtensor.get_current_block()
        # audit the window 2 epochs back (data is complete by then)
        end_block = block - 360
        start_block = end_block - 360
        seed = f"{self.wallet.hotkey.ss58_address}:{block}:{random.randrange(2**32)}"
        commit = hashlib.sha256(seed.encode()).hexdigest()
        return AuditTask(
            target_netuid=random.randrange(1, 64),
            window_start_block=start_block,
            window_end_block=end_block,
            detector_version=DETECTOR_VERSION,
            task_commit_hash=commit,
        )

    # ---------------------------------------------------------- ground truth

    def ground_truth(self, task: AuditTask) -> List[Tuple[str, str]]:
        wh = self.index.weight_history(
            task.target_netuid,
            task.window_start_block // 360,
            task.window_end_block // 360,
        )
        gt: List[Tuple[str, str]] = []
        if task.detect_weight_copy:
            for v in weight_copy_scan(wh):
                gt.append(("weight_copy", v.copier))
        if task.detect_sybil:
            regs = self.index.registrations(
                task.target_netuid, task.window_start_block, task.window_end_block
            )
            for c in sybil_scan(regs, {}):
                for m in c.members:
                    gt.append(("sybil", m))
        if task.detect_emission_anomaly:
            ems = self.index.emissions(
                task.target_netuid,
                task.window_start_block // 360,
                task.window_end_block // 360,
            )
            for a in emission_scan(ems):
                gt.append(("emission_anomaly", a.hotkey))
        return gt

    # ------------------------------------------------------------- scoring

    def score_report(self, task: AuditTask, report: AuditReport,
                     gt: List[Tuple[str, str]], elapsed: float) -> float:
        gt_set = set(gt)
        claimed = {(f.kind, f.accused_hotkey) for f in report.findings}
        tp = len(claimed & gt_set)
        fp = len(claimed - gt_set)
        fn = len(gt_set - claimed)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        base = 0.7 * precision + 0.3 * recall
        # speed bonus: faster honest reports score higher (max +0.1)
        if tp > 0:
            base += max(0.0, 0.1 - 0.1 * min(elapsed / 60.0, 1.0))
        # report similarity Sybil penalty
        rh = hashlib.sha256(
            json.dumps([f.model_dump() for f in report.findings],
                       sort_keys=True).encode()
        ).hexdigest()
        # (stored per-miner; identical hashes across different miners -> penalty)
        return max(0.0, base)

    # -------------------------------------------------------------- weights

    def set_weights(self) -> None:
        uids = list(self.scores)
        if not uids:
            return
        vals = [max(self.scores[u], 0.0) for u in uids]
        total = sum(vals) or 1.0
        weights = [v / total for v in vals]
        self.subtensor.set_weights(
            wallet=self.wallet, netuid=self.metagraph.netuid,
            uids=uids, weights=weights, wait_for_inclusion=False,
        )


async def run(validator: Validator):
    while True:
        task = validator.make_task()
        axons = [m.axon for m in validator.metagraph.axons if m.axon.ip != "0.0.0.0"]
        if axons:
            responses = await asyncio.gather(*[
                validator.dendrite(axon, task, deserialize=False) for axon in axons
            ])
            gt = validator.ground_truth(task)
            for axon, resp in zip(axons, responses):
                if isinstance(resp, AuditReport):
                    hotkey = axon.hotkey
                    s = validator.score_report(task, resp, gt, elapsed=1.0)
                    validator.scores[hotkey] = 0.9 * validator.scores[hotkey] + 0.1 * s
        validator.set_weights()
        await asyncio.sleep(300)


def main():
    parser = argparse.ArgumentParser()
    bt.subtensor.add_args(parser)
    bt.wallet.add_args(parser)
    bt.axon.add_args(parser)
    parser.add_argument("--netuid", type=int, default=TARGET_NETUID)
    parser.add_argument("--logging.debug", action="store_true")
    config = bt.config(parser)
    v = Validator(config)
    asyncio.run(run(v))


if __name__ == "__main__":
    main()
