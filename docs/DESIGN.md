# AuditNet — Anti-Gaming Audit Subnet for Bittensor

Track 1 submission: 2026 Bittensor Global Hackathon (HackQuest).
Deadline: 12 Jan 2027, 23:59 UTC+8. NetUID target: testnet.

## 1. Problem

Bittensor's incentive layer is only as strong as the honesty of its validators.
Three systemic gaming patterns bleed value from every subnet:

1. **Weight copying** — validators copy weight matrices from other validators
   instead of evaluating miners independently. The chain stores every
   weight-setting extrinsic in plain view (`utility.bonds` history, weight
   commits), yet nobody systematically audits them.
2. **Sybil / key farming** — operators run many miner keys in one subnet to
   capture emission share without doing distinct work. Detectable via
   correlated response timing, shared infra signatures, and registration
   graph patterns.
3. **Emission anomalies** — abnormal reward flows: sudden bond shifts,
   validator-miner collusion loops (A validates B, B validates A across
   subnets), and dormancy exploits.

Today, detecting these depends on a handful of manual observers (e.g. the
RAO/crypto researchers who publish posts after the damage). There is no
*continuous, decentralized, economically incentivized* audit layer.

## 2. Solution: a subnet that audits the network

AuditNet is a Bittensor subnet whose miners are autonomous audit agents and
whose validators deterministically verify audit claims **from on-chain data**.

```
                    ┌────────────────────────────┐
   chain data ─────►│  Validator: task gen +     │
   (subtensor)      │  deterministic ground truth│
                    └──────────┬─────────────────┘
                               │ Synapse { AuditTask }
                               ▼
                    ┌────────────────────────────┐
                    │  Miner: audit agent        │
                    │  - weight-copy detector    │
                    │  - Sybil cluster analyzer  │
                    │  - emission anomaly hunter │
                    └──────────┬─────────────────┘
                               │ Synapse { AuditReport }
                               ▼
                    ┌────────────────────────────┐
                    │  Validator: score vs GT    │
                    │  commit-reveal consensus   │
                    └────────────────────────────┘
```

### Why this is verifiable (the core insight)

Every weight-setting extrinsic is public on the Bittensor chain. Ground truth
for "did validator X copy weights from Y" is *computable*, not subjective:

- Pull weight history for hotkey H over window W.
- Compute pairwise similarity of weight vectors across validators
  (cosine + temporal precedence test: copier has HIGHER similarity with a
  validator's *earlier* submission than with any other concurrent vector).
- Sybil: registration graph + response-time correlation + shared netuid
  activity fingerprints.
- Emission: per-epoch emission deltas vs expected incentive distribution.

A validator recomputes the same numbers from the same chain → agreement is
objective. Miners compete on *detection quality and speed*, not on vibes.

## 3. Incentive design (judging weight: 30%)

### Miner rewards
- **Detection score** (0-1): fraction of true positives in ground truth found
  (precision-weighted). False positives decay score — spamming accusations
  is punished.
- **Speed bonus**: first miner to report a *newly verifiable* anomaly gets a
  multiplier (0.9 base → up to 1.0) — rewards early detection.
- **Coverage diversity**: rotating task assignment across target subnets;
  specialists don't monopolize.

### Anti-gaming within AuditNet itself (meta-honesty — the pitch hook)
- **Commit-reveal tasking**: validator commits task hash; miners can't know
  the target window until reveal → can't precompute/share answers cheaply.
- **Random validator spot-checks**: 10% of epochs, validators swap task sets
  and cross-verify each other's scores. A validator that scores its own
  Sybil miner leniently gets caught by the cross-check, slashing its own
  weight share.
- **Copy-detection applies to AuditNet miners too**: report-similarity matrix
  across miners each epoch; highly-correlated reports from "independent"
  miners → both penalized (Sybil within the auditor).
- **No subjective scoring anywhere**: every score = deterministic function of
  on-chain data + report content. A third party can re-run and get the same
  numbers.

### Emission flow
Normal Yuma consensus. Ground-truth gap = zero because truth is chain-data.
No off-chain trust, no oracle committee.

## 4. Technical execution (judging weight: 25%)

- Standard Bittensor subnet (template-based, SDK v9+): `protocol.py`
  (AuditTask/AuditReport synapses), `neurons/miner.py` (audit agent: chain
  indexer + detectors), `neurons/validator.py` (task gen, GT recompute,
  scoring).
- Chain access: public subtensor endpoint (finney/test). Indexer caches
  weight-extrinsic history locally (SQLite) — bounded storage, prunes old
  epochs.
- Deterministic GT: versioned detector algorithms pinned per epoch window
  (hash in task) so miner and validator run identical logic on identical
  data.
- Deploy: testnet first, NetUID registered, miners/validators live,
  demonstrated in demo video.

## 5. Market (judging weight: 15%)

- Every subnet owner wants their validators watched and their miners
  Sybil-free — 100+ live subnets, dTAO makes emission quality directly
  monetizable; a trust signal for subnets = demand.
- Productized as: audit feeds (detection alerts), subnet health scores for
  stakers choosing where to delegate, and an "audited" badge for subnets.
- Expansion: root-network validator hygiene, cross-subnet Sybil graphs.

## 6. Deliverables map (hackathon requirements)

| Requirement | Artifact |
|---|---|
| Open-source repo | this repo (MIT) |
| Working prototype | miner+validator live on testnet |
| Deployed subnet + NetUID | registered on testnet, shown in demo |
| Demo video | screen capture: register → task → report → score |
| Pitch | 10-10-10 deck from this doc |

## 7. Milestones

- [x] M1: HackQuest registration
- [ ] M2: design doc (this) + scaffold + testnet NetUID
- [ ] M3: detectors v1 (weight-copy, Sybil, emission) + GT scoring loop live
- [ ] M4: adversarial self-test (we run a gaming validator/miner, show
      AuditNet catches it) — strongest demo beat
- [ ] M5: video + pitch + submit

## 8. Risks

- **Chain data access on testnet**: testnet has limited real gaming data →
  we seed synthetic gaming scenarios (our own copied-weight validators) so
  GT is rich and the demo is compelling.
- **Recompute cost**: weight history for big subnets is heavy; mitigate via
  windowed queries + local index.
- **Rule rigidity**: pinned algorithm versions prevent "scoring drift"
  attacks but need governance path for upgrades (version bump = new epoch
  rules, announced on-chain via task hash).


## Incentive design — scoring (pinned, v1.0.0)

```
base    = F1(precision, recall)                 # harmonic mean
score   = base * (1 + 0.1 * (1 - min(t/60s, 1)))  # speed bonus, only if tp>0
```

Why F1: a spammer that includes the true finding among 30 false positives
keeps recall 1.0 — a linear 0.7P+0.3R blend still pays it ~0.42. The
harmonic mean collapses its score to ~its precision (~0.07).

Report-similarity penalty (Sybil / copying):
- similarity = Jaccard over (kind, accused_hotkey, evidence_ref)
- pairs with similarity >= 0.9: the LATER report is multiplied by 0.1,
  the EARLIER report keeps its FULL score (copying must never tax the
  victim — otherwise griefing an honest miner by copying them is an attack).
- honest convergence is untouched: independent miners cite their own
  evidence refs, so their Jaccard stays below threshold.

Net incentive property (demonstrated in scripts/simulate.py): every attack
path earns at most what honest work earns — copying, Sybil ringing, and
noise-flooding cannot amplify emission.

Known limitation (planned for detector v2): two honest miners may cite the
identical public evidence (e.g. the same weight extrinsic hash) and get
falsely paired. Mitigation roadmap: per-miner evidence namespace enforced
at protocol level + commit-reveal on evidence, so similarity is computed
on pre-committed, miner-attributed references.
