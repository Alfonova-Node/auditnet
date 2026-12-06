"""AuditNet miner neuron: audit agent responding to AuditTask synapses.

Receives an AuditTask, pulls the same on-chain window from the ChainIndex,
runs the pinned detectors, and returns an AuditReport with findings.
"""

import argparse
import asyncio
import json
import os
from typing import List

import bittensor as bt

from detectors import (
    DETECTOR_VERSION,
    weight_copy_scan,
    sybil_scan,
    emission_scan,
)
from chain_index import ChainIndex
from protocol import AuditReport, AuditTask, Finding

DB_PATH = os.environ.get("AUDITNET_DB", "/root/auditnet/data/index.sqlite")


class Miner:
    def __init__(self, config: "bt.Config"):
        bt.logging(config=config)
        self.wallet = bt.wallet(config=config)
        self.subtensor = bt.subtensor(config=config)
        bt.axon(config=config)
        self.index = ChainIndex(DB_PATH)

    def handle_task(self, synapse: AuditTask) -> AuditReport:
        findings: List[Finding] = []
        if synapse.detector_version != DETECTOR_VERSION:
            synapse.dendrite.status_code = 412
            synapse.dendrite.status_message = "unsupported detector version"
            return AuditReport(task_commit_hash=synapse.task_commit_hash)

        epoch_lo = synapse.window_start_block // 360
        epoch_hi = synapse.window_end_block // 360

        if synapse.detect_weight_copy:
            wh = self.index.weight_history(synapse.target_netuid, epoch_lo, epoch_hi)
            for v in weight_copy_scan(wh):
                findings.append(Finding(
                    kind="weight_copy", accused_hotkey=v.copier,
                    evidence_ref=f"epoch:{v.precedence_blocks}lag",
                    confidence=v.similarity,
                    detail=f"copies {v.source} (cos={v.similarity:.4f})",
                ))

        if synapse.detect_sybil:
            regs = self.index.registrations(
                synapse.target_netuid,
                synapse.window_start_block,
                synapse.window_end_block,
            )
            for c in sybil_scan(regs, {}):
                for m in c.members:
                    findings.append(Finding(
                        kind="sybil", accused_hotkey=m,
                        evidence_ref=",".join(c.reasons),
                        confidence=0.9, detail="cluster:" + ",".join(c.members[:4]),
                    ))

        if synapse.detect_emission_anomaly:
            ems = self.index.emissions(synapse.target_netuid, epoch_lo, epoch_hi)
            for a in emission_scan(ems):
                findings.append(Finding(
                    kind="emission_anomaly", accused_hotkey=a.hotkey,
                    evidence_ref=f"epoch:{a.epoch}",
                    confidence=min(1.0, abs(a.zscore) / 10),
                    detail=f"{a.direction} z={a.zscore}",
                ))

        report = AuditReport(
            task_commit_hash=synapse.task_commit_hash,
            findings=findings,
            scanned_blocks=synapse.window_end_block - synapse.window_start_block,
        )
        return report


async def run(miner: Miner):
    axon = bt.axon(wallet=miner.wallet, config=bt.config)
    axon.attach(miner.handle_task)

    async def serve():
        bt.logging.info("serving AuditNet miner")
        axon.serve(netuid=int(os.environ.get("AUDITNET_NETUID", "0")),
                   subtensor=miner.subtensor)
        axon.start()

    await serve()
    while True:
        await asyncio.sleep(60)
        # keep local index warm
        try:
            miner.index.pull_snapshot(miner.subtensor, 1)
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser()
    bt.subtensor.add_args(parser)
    bt.wallet.add_args(parser)
    bt.axon.add_args(parser)
    parser.add_argument("--logging.debug", action="store_true")
    config = bt.config(parser)
    m = Miner(config)
    asyncio.run(run(m))


if __name__ == "__main__":
    main()
