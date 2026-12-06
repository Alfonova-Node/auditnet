"""AuditNet miner neuron (2026 stack).

Serves a signed-HTTP endpoint, publishes it on chain via the ServeAxon
intent, and answers AuditTask synapses with signed AuditReports.
"""

import argparse
import asyncio
import os
import sys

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
from protocol import AuditReport, AuditTask, Finding
from transport import serve, sign_payload

DB_PATH = os.environ.get("AUDITNET_DB", "/root/auditnet/data/index.sqlite")
PORT = int(os.environ.get("AUDITNET_MINER_PORT", "8091"))


class Miner:
    def __init__(self, wallet_name: str, hotkey: str, netuid: int):
        self.wallet = bt.wallet(name=wallet_name, hotkey=hotkey)
        self.chain = Chain("test")
        self.netuid = netuid
        self.index = ChainIndex(DB_PATH)

    def keypair(self):
        return self.wallet.hotkey.get_keypair()

    def handle_task(self, payload: dict) -> dict:
        task = AuditTask(**payload)
        if task.detector_version != DETECTOR_VERSION:
            return {"error": "unsupported detector version"}
        findings = []
        epoch_lo = task.window_start_block // 360
        epoch_hi = task.window_end_block // 360

        if task.detect_weight_copy:
            wh = self.index.weight_history(task.target_netuid, epoch_lo, epoch_hi)
            for v in weight_copy_scan(wh):
                findings.append(Finding(
                    kind="weight_copy", accused_hotkey=v.copier,
                    evidence_ref=f"epoch:{v.precedence_blocks}lag",
                    confidence=v.similarity,
                    detail=f"copies {v.source} (cos={v.similarity:.4f})",
                ).model_dump())

        if task.detect_sybil:
            regs = self.index.registrations(
                task.target_netuid, task.window_start_block, task.window_end_block
            )
            for c in sybil_scan(regs, {}):
                for m in c.members:
                    findings.append(Finding(
                        kind="sybil", accused_hotkey=m,
                        evidence_ref=",".join(c.reasons),
                        confidence=0.9, detail="cluster:" + ",".join(c.members[:4]),
                    ).model_dump())

        if task.detect_emission_anomaly:
            ems = self.index.emissions(task.target_netuid, epoch_lo, epoch_hi)
            for a in emission_scan(ems):
                findings.append(Finding(
                    kind="emission_anomaly", accused_hotkey=a.hotkey,
                    evidence_ref=f"epoch:{a.epoch}",
                    confidence=min(1.0, abs(a.zscore) / 10),
                    detail=f"{a.direction} z={a.zscore}",
                ).model_dump())

        report = AuditReport(
            task_commit_hash=task.task_commit_hash,
            findings=findings,
            scanned_blocks=task.window_end_block - task.window_start_block,
        )
        return sign_payload(self.keypair(), {"report": report.model_dump()})


async def main():
    import bittensor.intents as intents
    import socket

    m = Miner(*_args())
    await m.chain.connect()

    # publish endpoint on chain
    ip = _public_ip()
    result = await m.chain.execute(
        intents.ServeAxon(netuid=m.netuid, ip=ip, port=PORT), m.wallet
    )
    print(f"axon published: {ip}:{PORT} netuid={m.netuid} -> {result}")

    srv = serve(PORT, m.handle_task)
    print(f"miner serving on :{PORT}")
    async with asyncio.TaskGroup() as tg:
        tg.create_task(_keep_warm(m))
        await srv.serve_forever()


async def _keep_warm(m: Miner):
    while True:
        try:
            m.index.pull_snapshot(None, m.netuid)
        except Exception:
            pass
        await asyncio.sleep(60)


def _public_ip() -> str:
    import urllib.request

    try:
        return urllib.request.urlopen("https://api.ipify.org", timeout=5).read().decode()
    except Exception:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip


def _args():
    p = argparse.ArgumentParser()
    p.add_argument("--wallet.name", dest="wallet_name", default="auditnet_m")
    p.add_argument("--wallet.hotkey", dest="hotkey", default="default")
    p.add_argument("--netuid", type=int, default=0)
    ns = p.parse_args()
    return ns.wallet_name, ns.hotkey, ns.netuid


if __name__ == "__main__":
    asyncio.run(main())
