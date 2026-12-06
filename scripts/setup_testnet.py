"""Bootstrap AuditNet on Bittensor testnet.

Steps:
  1. Create validator + miner wallets (coldkey/hotkey).
  2. Check TAO balances (testnet faucet needed if empty).
  3. Register the subnet (RegisterSubnet intent) -> prints NetUID.
  4. Register both hotkeys to the new subnet.
"""

import argparse
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bittensor as bt
from chain_client import Chain


async def wallet_balance(chain: Chain, wallet) -> float:
    addr = wallet.coldkeypub.ss58_address
    try:
        bal = await chain.client.balances.balance(addr)
        return float(bal.tao) if bal else 0.0
    except Exception as e:
        print(f"  balance read failed: {e}")
        return 0.0


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--wallet.name", dest="wallet_name", default="auditnet")
    args = p.parse_args()
    name = args.wallet_name

    print("== 1. wallets ==")
    wallets = {}
    for role in ("validator", "miner"):
        w = bt.wallet(name=f"{name}_{role}", hotkey="default")
        if not w.coldkeypub_file.exists_on_device():
            print(f"  creating coldkey {w.name}...")
            w.create_new_coldkey(n_words=24, use_password=False)
        if not w.hotkey_file.exists_on_device():
            print(f"  creating hotkey {w.name}/default...")
            w.create_new_hotkey(use_password=False)
        wallets[role] = w
        print(f"  {role}: cold={w.coldkeypub.ss58_address[:12]}... "
              f"hot={w.hotkeypub.ss58_address[:12]}...")

    print("== 2. chain connect (test) ==")
    chain = Chain("test")
    await chain.connect()
    v = wallets["validator"]
    bal = await wallet_balance(chain, v)
    print(f"  validator coldkey balance: {bal} TAO")
    if bal < 1.0:
        print("  !! wallet needs testnet TAO. Options:")
        print("     - btcli faucet / https://faucet.bittensor.com (testnet)")
        print("     - run: btcli wallet faucet --subtensor.network test")
        await chain.close()
        return 1

    print("== 3. register subnet ==")
    import bittensor.intents as intents

    res = await chain.execute(intents.RegisterSubnet(), v)
    netuid = getattr(res, "netuid", None)
    print(f"  result: {res}")
    if netuid is None:
        print("  could not read netuid from result; inspect manually.")
        netuid = int(sys.argv[1]) if len(sys.argv) > 1 else 0

    print(f"== 4. register hotkeys to netuid {netuid} ==")
    for role, w in wallets.items():
        try:
            res = await chain.execute(
                intents.BurnedRegister(netuid=netuid, hotkey_ss58=w.hotkeypub.ss58_address),
                w,
            )
            print(f"  {role} registered: {res}")
        except Exception as e:
            print(f"  {role} register failed: {e}")

    with open(os.path.expanduser("~/.auditnet_netuid"), "w") as f:
        f.write(str(netuid))
    print(f"\nDONE. netuid={netuid} (saved to ~/.auditnet_netuid)")
    await chain.close()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
