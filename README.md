# AuditNet

**The subnet that audits subnets.** Decentralized detection of weight-copying,
Sybil farming, and emission anomalies across Bittensor — with deterministic,
on-chain-verifiable ground truth.

Track 1 submission — 2026 Bittensor Global Hackathon.

## How it works

- **Miners** are audit agents: they pull weight/registration/emission history
  from the chain (via a local SQLite index) and report anomalies.
- **Validators** recompute ground truth from the *same* chain data using the
  same pinned detector version, then score reports by precision/recall with a
  speed bonus. No subjective scoring anywhere.
- **Anti-gaming built in**: report-similarity Sybil detection among miners,
  commit-reveal tasking, and versioned detectors prevent drift and collusion.

See `docs/DESIGN.md` for the full incentive design.

## Layout

```
protocol.py            AuditTask / AuditReport synapses, Finding model
detectors.py           deterministic detectors (weight-copy, Sybil, emission)
chain_index.py         SQLite chain snapshot cache + live subtensor pull
neurons/miner.py       miner neuron (audit agent)
neurons/validator.py   validator neuron (task gen, GT, scoring, weights)
tests/test_detectors.py  self-test on synthetic gaming scenarios
```

## Run

```bash
python3.10 -m venv venv && venv/bin/pip install -r requirements.txt
venv/bin/python tests/test_detectors.py            # self-test
venv/bin/python neurons/miner.py --netuid <UID> \
  --subtensor.network test --wallet.name m --wallet.hotkey default
venv/bin/python neurons/validator.py --netuid <UID> \
  --subtensor.network test --wallet.name v --wallet.hotkey default
```

## Register on testnet

```bash
venv/bin/btcli s create --subtensor.network test --wallet.name v --wallet.hotkey default
```

## License

MIT
