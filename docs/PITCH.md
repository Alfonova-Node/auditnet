# AuditNet — Pitch

**Track 1: Build a Subnet — Bittensor Global Hackathon**

## The problem

On Bittensor, subnets pay miners based on weights set by validators. Two failure
modes silently bleed incentive budgets and go undetected:

1. **Weight copying** — a lazy validator copies another validator's weight vector
   after a lag, contributing no independent evaluation while collecting emissions.
2. **Sybil rings** — colluding validators/miners submit near-identical outputs to
   amplify each other's scores.
3. **Emission anomalies** — emissions diverted away from expected distribution.

Existing subnets have no adversarial-hardened, on-chain-verifiable way to audit
*their own participants*.

## The subnet

**AuditNet (testnet NetUID 678)** is an audit subnet that watches other subnets.
Miners run deterministic, version-pinned detectors over chain data (weight
history, registrations, emissions) and return signed findings. The validator:

- builds audit tasks over deterministic block windows,
- accepts the **first arrival only** (arrival order is real — no waiting for slow
  sybils to align),
- verifies every report's **ed25519 signature against the miner's registered
  hotkey**,
- scores with a pinned **F1 harmonic-mean** base + speed bonus,
- applies a **report-similarity penalty**: when two miners submit near-identical
  findings (Jaccard ≥ 0.9 over kind + accused + evidence), the **later** report
  is discounted ×0.1 while the earlier keeps full credit.

## Why the incentive design resists gaming

- **F1, not a precision/recall blend**: a spammer who hides one true finding
  among 30 false positives still collapses to ~0.07 (linear blends pay 0.42).
- **Copying never taxes the victim**: the *earlier* identical report keeps full
  score; only the copier is punished. An attacker cannot grief an honest miner
  by copying them.
- **Deterministic + pinned detector version**: all miners run the same algorithm
  on the same data — verdicts are reproducible and disputes are decidable.
- Proven in adversarial simulation across 7 personas (honest, slow-honest,
  cheater, spammer, sybil ring): honest miners ≈ 1.1 (with speed bonus), every
  attack persona ≤ 0.11.

## Why it matters to Bittensor

Yuma consensus assumes validators act independently. AuditNet gives every subnet
a market-priced, cryptographically verifiable audit feed — a security primitive
the ecosystem currently lacks, and one that gets stronger the more subnets it
watches.

## Live on testnet

- Subnet registered: **NetUID 678** (1.0 TAO burn)
- Validator + miner neurons registered (hotkeys signed, on-chain)
- Miner axon published: signed HTTP transport on `43.156.8.94:8091`
- End-to-end live round: task → signed report → verification → scoring →
  `SetWeights` success on-chain
- Pinned scoring + detectors: `scoring.py`, `detectors.py` (version-hashed)

## Roadmap

1. **v2 evidence namespace** — per-miner evidence references + commit-reveal on
   findings to remove the residual identical-evidence edge case.
2. Multi-subnet coverage with per-target detector profiles.
3. On-chain dispute resolution: pinned detector versions make every finding
   replayable by anyone.
