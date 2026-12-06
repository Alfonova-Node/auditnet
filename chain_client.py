"""Chain client wrapper for the 2026 bittensor SDK (11.x intent architecture)."""

import asyncio
from typing import Any, Dict, List, Optional

import bittensor as bt


class Chain:
    """Thin wrapper over bittensor.Client — connect, read metagraph, execute intents."""

    def __init__(self, network: str = "test"):
        self.network = network
        self.client = bt.Client(network)

    async def connect(self):
        await self.client.connect()

    async def close(self):
        await self.client.close()

    # -------------------------------------------------------------- reads

    async def current_block(self) -> int:
        return await self.client._substrate.block_number()

    async def metagraph(self, netuid: int) -> Any:
        return await self.client.subnets.metagraph(netuid=netuid)

    def axons(self, mg: Any) -> List[Dict[str, Any]]:
        """Flatten metagraph neurons to [{hotkey, ip, port, is_validator}]."""
        out = []
        for n in mg.neurons:
            ax = getattr(n, "axon", None)
            if ax is None:
                continue
            ip = getattr(ax, "ip", None)
            port = getattr(ax, "port", None)
            if not ip or ip in ("0.0.0.0", "::") or not port:
                continue
            out.append({
                "uid": getattr(n, "uid", None),
                "hotkey": getattr(n, "hotkey", None),
                "ip": str(ip),
                "port": int(port),
                "is_validator": bool(getattr(n, "validator_permit", False)),
                "stake": float(getattr(n, "stake", 0) or 0),
            })
        return out

    # ------------------------------------------------------------ writes

    async def execute(self, intent: Any, wallet: Any, **kwargs) -> Any:
        return await self.client.execute(intent, wallet, **kwargs)


def run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)
