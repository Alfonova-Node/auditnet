"""One live validator round against the chain-published miner axon.

Flow: miner serves /audit on 0.0.0.0:8091 (handlers run the pinned detectors
over its ChainIndex snapshot of the target subnet); the validator builds an
AuditTask, queries the axon published on chain for netuid 678, verifies the
signed envelope, scores against recomputed ground truth, and sets weights.

Usage: ./venv/bin/python scripts/live_round.py [target_netuid]
"""

import asyncio
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bittensor as bt
import bittensor.intents as intents

from chain_index import ChainIndex
from detectors import DETECTOR_VERSION, weight_copy_scan
from protocol import AuditReport, AuditTask
from scoring import ScoredReport, final_scores
from transport import post, serve, sign_payload, verify_envelope


def _public_ip() -> str:
    """Same logic as neurons.miner: best-effort public IP via UDP trick."""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()

NETUID = 678
MINER_PORT = 8091


def build_findings(idx: ChainIndex, task: AuditTask) -> list:
    """Run the pinned detectors over the miner's index for the task window."""
    wh = idx.weight_history(task.target_netuid,
                            task.window_start_block // 360,
                            task.window_end_block // 360)
    findings = []
    for v in weight_copy_scan(wh, sim_threshold=0.99):
        findings.append({
            "kind": "weight_copy",
            "accused_hotkey": v.copier,
            "evidence_ref": f"blocks:{v.source}:{v.copier}",
            "confidence": 0.9,
            "detail": f"cosine={v.similarity:.4f} lag={v.precedence_blocks}",
        })
    return findings


def gt_from_index(idx: ChainIndex, task: AuditTask) -> set:
    wh = idx.weight_history(task.target_netuid,
                            task.window_start_block // 360,
                            task.window_end_block // 360)
    return {("weight_copy", v.copier)
            for v in weight_copy_scan(wh, sim_threshold=0.99)}


async def main():
    target = int(sys.argv[1]) if len(sys.argv) > 1 else 3

    v = bt.wallet(name="auditnet_validator")
    m = bt.wallet(name="auditnet_miner")
    c = bt.Client(network="test")
    await c.connect()

    # --- miner side: pull snapshot, serve /audit ---
    idx = ChainIndex("/root/auditnet/miner_index.sqlite")
    print(f"[miner] pulling snapshot of netuid {target} ...")
    await idx.pull_snapshot(c, target)

    m_kp = m.hotkey  # unlock in main thread; handler runs in server thread

    def handler(payload):
        task = AuditTask(**payload["task"])
        findings = build_findings(idx, task)
        report = AuditReport(
            task_commit_hash=task.task_commit_hash,
            findings=findings,
            scanned_blocks=task.window_end_block - task.window_start_block,
        )
        return sign_payload(m_kp, {"report": report.model_dump()})

    srv = serve(MINER_PORT, handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[miner] serving /audit on :{MINER_PORT}")

    # --- validator side: build task, find axon on chain, query, score ---
    block = await c._substrate.block_number() if hasattr(c, "_substrate") else None
    lo = ((block or 0) // 360 - 2) * 360
    task = AuditTask(
        target_netuid=target,
        window_start_block=lo,
        window_end_block=lo + 360,
        detector_version=DETECTOR_VERSION,
        task_commit_hash=f"live-{int(time.time())}",
    )
    print(f"[validator] task: netuid={target} blocks {lo}..{lo + 360}")

    mg = await c.subnets.metagraph(netuid=NETUID)
    axons = []
    for n in (mg.neurons or []):
        d = n.__dict__ if not isinstance(n, dict) else n
        ax = d.get("axon")
        if not ax:
            continue
        if isinstance(ax, str):
            ip, _, port_s = ax.partition(":")
            port = int(port_s or 0)
        elif isinstance(ax, dict):
            ip, port = ax.get("ip"), ax.get("port")
        else:
            ip, port = getattr(ax, "ip", None), getattr(ax, "port", None)
        if ip and port and d.get("hotkey") != v.hotkeypub.ss58_address:
            axons.append({"hotkey": d["hotkey"], "ip": ip, "port": port})
    print(f"[validator] axons on {NETUID}: {axons}")
    if not axons:
        print("no axons published; aborting round")
        return 1

    env = sign_payload(v.hotkey, {"task": task.model_dump()})
    gt = gt_from_index(idx, task)
    print(f"[validator] ground truth: {gt or '(empty)'}")

    scored = []
    t0 = time.time()
    for ax in axons:
        # hairpin NAT: connecting to our own public IP often fails from the VPS
        local_ip = ax["ip"] == _public_ip()
        host = "127.0.0.1" if local_ip else ax["ip"]
        url = f"http://{host}:{ax['port']}/audit"
        try:
            resp = post(url, env, timeout=20)
        except Exception as e:  # noqa: BLE001
            if host != "127.0.0.1":
                try:  # hairpin NAT fallback
                    resp = post(f"http://127.0.0.1:{ax['port']}/audit", env, timeout=20)
                except Exception as e2:  # noqa: BLE001
                    print(f"  query {url} failed: {e} / loopback: {e2}")
                    continue
            else:
                print(f"  query {url} failed: {e}")
                continue
        ok, kp = verify_envelope(resp)
        if not ok or kp.ss58_address != ax["hotkey"]:
            print(f"  envelope invalid from {ax['hotkey'][:10]}")
            continue
        report = AuditReport(**resp["payload"]["report"])
        scored.append(ScoredReport(
            hotkey=ax["hotkey"], report=report,
            elapsed_s=time.time() - t0, received_at=time.time(),
        ))
        print(f"  report from {ax['hotkey'][:10]}: {len(report.findings)} findings")

    final = final_scores(scored, gt)
    print(f"[validator] scores: { {k[:10]: round(s, 3) for k, s in final.items()} }")

    # --- set weights on chain ---
    uids, weights = [], []
    mg_hotkeys = {}
    for i, n in enumerate(mg.neurons or []):
        d = n.__dict__ if not isinstance(n, dict) else n
        mg_hotkeys[d["hotkey"]] = i
    for hk, s in final.items():
        if hk in mg_hotkeys:
            uids.append(mg_hotkeys[hk])
            weights.append(max(s, 0.001))
    if not uids:
        print("nothing to weight")
        return 1
    res = await c.execute(intents.SetWeights(netuid=NETUID, uids=uids, weights=weights), v)
    print(f"[validator] SetWeights success={getattr(res, 'success', None)} "
          f"{str(getattr(res, 'message', ''))[:80]}")
    srv.shutdown()
    return 0 if getattr(res, "success", False) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
