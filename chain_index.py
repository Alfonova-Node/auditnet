"""ChainIndex: local cache of on-chain data used by detectors.

Snapshots weight matrices / registrations / emissions per epoch from a
subtensor endpoint into SQLite. Bounded storage: old epochs pruned.
"""

import json
import os
import sqlite3
import time
from typing import Dict, List, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS weights (
  netuid INTEGER, epoch INTEGER, hotkey TEXT, weights TEXT,
  PRIMARY KEY (netuid, epoch, hotkey)
);
CREATE TABLE IF NOT EXISTS registrations (
  netuid INTEGER, block INTEGER, hotkey TEXT, ip_port TEXT
);
CREATE INDEX IF NOT EXISTS idx_reg ON registrations(netuid, block);
CREATE TABLE IF NOT EXISTS emissions (
  netuid INTEGER, epoch INTEGER, hotkey TEXT, value REAL,
  PRIMARY KEY (netuid, epoch, hotkey)
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""


class ChainIndex:
    def __init__(self, db_path: str, keep_epochs: int = 720):
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.keep_epochs = keep_epochs

    # ------------------------------------------------------------ writers

    def snapshot_weights(self, netuid: int, epoch: int, hotkeys: List[str],
                         weight_rows: List[List[float]]) -> None:
        for hk, w in zip(hotkeys, weight_rows):
            self.db.execute(
                "INSERT OR REPLACE INTO weights VALUES (?,?,?,?)",
                (netuid, epoch, hk, json.dumps(w)),
            )
        self.db.commit()

    def add_registration(self, netuid: int, block: int, hotkey: str, ip_port: str) -> None:
        self.db.execute(
            "INSERT INTO registrations VALUES (?,?,?,?)", (netuid, block, hotkey, ip_port)
        )
        self.db.commit()

    def snapshot_emissions(self, netuid: int, epoch: int,
                           ems: Dict[str, float]) -> None:
        for hk, v in ems.items():
            self.db.execute(
                "INSERT OR REPLACE INTO emissions VALUES (?,?,?,?)",
                (netuid, epoch, hk, v),
            )
        self.db.commit()

    # ------------------------------------------------------------ readers

    def weight_history(self, netuid: int, start_epoch: int,
                       end_epoch: int) -> Dict[int, Dict[str, List[float]]]:
        out: Dict[int, Dict[str, List[float]]] = {}
        for epoch, hk, w in self.db.execute(
            "SELECT epoch, hotkey, weights FROM weights "
            "WHERE netuid=? AND epoch BETWEEN ? AND ?",
            (netuid, start_epoch, end_epoch),
        ):
            out.setdefault(epoch, {})[hk] = json.loads(w)
        return out

    def registrations(self, netuid: int, start_block: int,
                      end_block: int) -> List[Tuple[int, str, str]]:
        return list(self.db.execute(
            "SELECT block, hotkey, ip_port FROM registrations "
            "WHERE netuid=? AND block BETWEEN ? AND ? ORDER BY block",
            (netuid, start_block, end_block),
        ))

    def emissions(self, netuid: int, start_epoch: int,
                  end_epoch: int) -> Dict[int, Dict[str, float]]:
        out: Dict[int, Dict[str, float]] = {}
        for epoch, hk, v in self.db.execute(
            "SELECT epoch, hotkey, value FROM emissions "
            "WHERE netuid=? AND epoch BETWEEN ? AND ?",
            (netuid, start_epoch, end_epoch),
        ):
            out.setdefault(epoch, {})[hk] = v
        return out

    def prune(self, before_epoch: int) -> None:
        for table in ("weights", "emissions"):
            self.db.execute(f"DELETE FROM {table} WHERE epoch < ?", (before_epoch,))
        self.db.commit()

    # ------------------------------------------------------------ live pull

    async def pull_snapshot(self, client, netuid: int) -> None:
        """Snapshot current state from a live bittensor Client connection.

        epoch = current block // tempo — stable, monotonic, deterministic.
        (v11.3.8: chain-intents Client; reads via client._substrate/metag raph)
        """
        block = await client._substrate.block_number()
        epoch = block // 360  # standard tempo
        try:
            mg = await client.subnets.metagraph(netuid=netuid)
            weights = []
            wm = getattr(mg, "weights", None)
            hot = []
            for i, n in enumerate(mg.neurons or []):
                d = n.__dict__ if not isinstance(n, dict) else n
                hot.append(d.get("hotkey"))
            if wm is not None and hot:
                wv = wm.tolist() if hasattr(wm, "tolist") else wm
                for hk, row in zip(hot, wv):
                    if hk:
                        weights.append((hk, list(row)))
        except Exception:
            weights = []
        rows = [(hk, [float(x) for x in w]) for hk, w in weights]
        if rows:
            hks = [r[0] for r in rows]
            maxlen = max(len(r[1]) for r in rows) or 1
            mat = [r[1] + [0.0] * (maxlen - len(r[1])) for r in rows]
            self.snapshot_weights(netuid, epoch, hks, mat)
        try:
            ems = subtensor.emissions(netuid=netuid) or []
            if ems:
                self.snapshot_emissions(netuid, epoch,
                                        {hk: float(v) for hk, v in ems})
        except Exception:
            pass
        self.db.execute(
            "INSERT OR REPLACE INTO meta VALUES ('last_block',?)", (str(block),)
        )
        self.db.execute(
            "INSERT OR REPLACE INTO meta VALUES ('last_pull',?)",
            (str(int(time.time())),),
        )
        self.db.commit()
        self.prune(epoch - self.keep_epochs)
