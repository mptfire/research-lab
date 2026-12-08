# Security & Privacy Review — "Share or Perish" (Monero research-lab issue #146)

Reviewer: independent review prepared for PR against `monero-project/research-lab`.
Reviewed text: issue #146 body as of 2026-11 (current revision, post-Oct-2026 edits),
all 20 comments through 2026-10-20, appendix simulator, and
`tevador/scratchpad` `share-or-perish/blockhain-sim.py` (commit `a111845`).

Method: manual spec analysis against the stated threat model (minority hashrate,
stubborn mining, eclipse), plus independent re-running and ablation of the
appendix Monte-Carlo simulation. All reproduction code is in this directory
(`sim_repro.py`); seeds and configs are printed with every result.

---

## 1. Summary

SoP is a well-motivated soft-fork fork-choice rule. We could not break its core
lateness argument for short forks, and our independent runs reproduce the
published short-fork attack rates. We found however:

- ~~1 **high-severity scoring-integrity gap**: pool-share scoring can be
  inflated by same-slot share variants (§3.2/F2)~~ **[WITHDRAWN 2026-12-05 — see §9: pool enforces unique `(prev_id, minor_version)` slots; kept only as an implementation-hardening note]**;
- 1 **spec/comment drift hazard** **[RESOLVED — body is normative; see §9]**: the Oct-2026 revisions described in
  comments (`main_seen`, `n_f`, "48 objects") are not in the issue body
  (E1) — 12.7× measurement retained as historical documentation;
- 3 **privacy items** (P1–P3, §5) **[UPDATED 2026-12-06 — see §9: P1 randomization fix and P3 batching fix RETRACTED; P1 replaced by extranonce-rotation SHOULD, P2 downgraded, P3 downgraded to Low network-layer opsec note]**;
- 1 **quantitative framing note** **[RE-SCOPED — see §9]**: §6.3 compares partition recovery against Publish or Perish, while SoP is *slower* than Nakamoto on
  benign partitions (~3.4 vs ~1.1 blocks, measured by albinjm) — S4;
- ~10 simulator defects/gaps **(B9 time-scaling claim CONCEDED 2026-12-06 — see §2.1 & §9: sim-time ≈ 1.0× real-time for the persistent-attack regime)**.

We did **not** find an attack that defeats the subjective lateness design on
non-eclipsed nodes within the 10·w objective window, and the 170 MB/yr
storage figure checks out (§6, "negative results").

---

## 2. Verification of published claims (our runs)

Harness: `sim_repro.py` = appendix sim + RNG seed + env config + depth
statistics. Model logic is unchanged.

| Config (20k rounds, α=1/3, T10) | attacks | days/attack | avg reorg depth |
|---|---|---|---|
| DEPTH=1, seed 1 | 36 | 1.62 | 3.78 |
| DEPTH=1, seed 7 | 38 | 1.53 | 2.84 |
| DEPTH=1, seed 7, UNIQUE_SHARES=0 | 644 | 0.111 | 3.82 |
| DEPTH=1, seed 7, COUNT_TIP_SHARES=0 | 101 | 0.576 | 3.13 |
| DEPTH=10, seed 42, 3M rounds | 23 | 381 (CI 263–602) | 10.04 |
| DEPTH=10, 3 seeds pooled, UNIQUE_SHARES=0 | 690 | 7.96 (CI 7.39–8.58) | ~10.0 |
| DEPTH=1, seed 7, K=4 (48-object trigger, comments' reading) | 3 | 19.4 | 2.00 |

- **§6.2 "once per 1.5 days, ~3-block reorg" — reproduced** (1.53–1.62 days,
  avg depth 2.8–3.8). ✔
- **Uniqueness-rule benefit — fully confirmed**: removing the rule raises
  attack frequency **13.7×** at depth ≥ 1 (0.111 vs 1.53 days/attack, seed 7)
  and **61× ≈ 1.79 orders of magnitude** at depth ≥ 10 (7.96 vs 487
  days/attack, 690 vs 54 pooled events). §2.2's "up to 2 orders of
  magnitude" for *long* reorgs is accurate as written.
- **Oct-2026 tip-share fix — confirmed**: reverting `COUNT_TIP_SHARES`
  (pre-2026-10-20 protocol) raises attack frequency 2.7× at depth 1. The
  fix materially closed the dry-spell weakness tevador described. ✔
- **E1's 32-vs-48 discrepancy is load-bearing**: modeling the comments'
  48-object objective trigger (K=4) instead of the body's 32 (K=3) changes
  depth-≥1 attack frequency by **12.7×** (19.4 vs 1.53 days/attack, seed 7).
  Which reading is normative materially changes the security conclusions.
- **§6.2's "1 per 2 years" for 10+ reorgs — unit ambiguity, not an error**:
  three seeds at the published config give 381 / 796 / 438 days/attack
  (seeds 42/7/99, n=23/11/20, ~24 sim-years exposure each); pooled:
  **487 days/attack (95% CI 381–652, i.e., 1.04–1.79 years)** in sim-time.
  *Post-rebuttal update (2026-12-06):* B9 was conceded (§2.1, §9), so
  sim-time ≈ 1.0× real-time for the persistent-attack regime and the ×1.5
  DA-scaled column recommendation is **withdrawn**. In 1.0× time the pre-v9
  `STUBBORNNESS=10` pooled rate sits slightly faster than "1 per 2 years"
  (1.33 yr, CI 1.04–1.79 yr); reporting CIs (B4) and the depth threshold
  remains recommended. Raw logs in `results/depth10_*.log`.

### 2.1 Time-scaling subtlety (B9) — [CONCEDED 2026-12-06; DA-column recommendation withdrawn]

> **Post-rebuttal status:** Conceded in #146 (2026-12-06). Monero's DAA tracks canonical-chain blocks only, not global `H + A`. For the modeled persistent-attack regime, orphaned private branches do not raise difficulty and main-chain growth stays ~1 block/120 s (~1.0×). The ×1.5 factor would appear only transiently for a short opportunistic attack before DAA retargeting. The paragraph below is retained for audit history only; the DA-scaled column recommendation is **withdrawn**.

`BLOCK_DIFF = HONEST_HR * 120` fixes difficulty at honest-only hashrate. Monero's
live difficulty retargets to *total* hashrate: D_real = (1+α/(1−α))·720 = 1080 at
α=1/3. Every rate in the model (block arrivals, share arrivals, stubbornness
accumulation) scales linearly in 1/D, so **all simulated intervals are
compressed by exactly 1.5×**: sim "1 per 2 years" ≈ 1 per 3 real years.
Direction: conservative for security claims (attacks look *more* frequent than
reality), but the code comment gives the wrong reason and §6.2 does not state
the unit. Fix: print a DA-scaled column (`f = (H + A)/H`).

---

## 3. Spec errata (evidence-linked)

| ID | Sev | Location | Issue | Fix |
|----|-----|----------|-------|-----|
| E1 | ~~High~~ **Resolved** | body vs comments | 2026-10-15/17 comments describe renamed `main_seen`, `n_f`, and "objective if either chain has ≥48 work objects"; body still says `ref_seen`, `n_max < (k−1)·w` (=32), no `n_f`. **Resolved (#166):** proposal body is normative; older comments are obsolete. **Historical measurement (§2):** the two readings differ by 12.7× in depth-≥1 attack frequency (1.53 vs 19.4 days/attack). | Resolved (body normative). |
| E2 | Med | §2.1 option 2 | "commitment to the **set** of workshares" is under-specified: shares are slot-ordered (§2.2), so the commitment must be over an ordered list, otherwise two builders committing the same shares in different orders produce different commitments and the uniqueness rule is unverifiable from the commitment alone. | Specify ordered commitment (e.g., Merkle over slot-major order) + leaf encoding. |
| E3 | ~~High~~ **Withdrawn** | §2.3, §4, Table 3 | **WITHDRAWN (2026-12-05):** The share pool does not accept duplicate `(prev_id, minor_version)` slots and is structurally capped at 200 slots. The phantom-weight spray was a defect in our test harness, not the spec. Retained only as an implementation-hardening note (nodes must strictly enforce slot dedup on all paths). | Withdrawn (implementation-hardening note only). |
| E4 | Low-Med | §4, Table 3 | `y.height` is never defined (shares carry no height). Validation difficulty likewise: "1/w of the current block difficulty" — *current at which tip?* | Define `y.height := height(y.prev_id) + 1`; share PoW threshold := diff(y.height)/w, i.e., difficulty of extending `y.prev_id`. |
| E5 | Low | Table 1 | `k` is called "partition recovery, same as PoP" but in SoP `k` is a **work-object** threshold `(k−1)·w`, not blocks. | Rename or redefine in Table 1. |
| E6 | Low | §5 note | Hardcodes "160 below the highest known chain tip"; everywhere else the constant is `10·w`. | Use `10·w` (parameter-independence). |
| E7 | Low | Tables 4–5 | Boundary asymmetry: block late iff `> d`; share late iff `≤ d`. With integer-second timestamps this hands a 1-second boundary game to the fastest propagator. | Half-open intervals consistently; consider millisecond timestamps. |
| E8 | Low | §2.2 | 200-cap is justified via `uint8_t`, but the real bound is `255 − major_version` (200-slot cap plus major up to 55 coincide today; not forever). Also "the **first** 200" is unspecified (builder's choice — fine, but say so). | State cap as `min(200, 255 − major_version)`; note builder's choice. |
| E9 | ~~Low~~ **Closed** | §2.3 | **CONCEDED / CLOSED (2026-12-06, paired with S6):** `minor_version == major_version` for the first pool share and `+1` per subsequent share on the same `prev_id` defines sequentiality without a block. | Closed; residual editorial ask: one clarifying phrase in §2.3 (`DRAFT-SPEC-AMENDMENTS.md`). |
| E10 | Med | §2.2 | Share's own `minor_version` is not in the 4-field serialization; slot is implied by tx_extra position (option 1), but option 2's P2P message must then carry slot explicitly or fixed order — unstated. | State where slot lives in the P2P serialization for option 2. |

---

## 4. Security analysis (gaps, not breaks)

### S1. Exact-score ties are common; §5.1 random tie-break → split-brain (Med)

Scores are small-integer multiples of `diff(h)/w`. Exact ties are not rare:
**measured 3.3%** of decisive comparisons in the appendix model
(24/736, seed 1, 20k rounds, depth ≥ 1; the analytic share-count estimate
for symmetric forks is ≈7%, μ=15). Ties across *different heights* are also
possible (a shorter chain heavy with shares can tie a longer chain). §5.1
then picks **randomly**, including between chains of different heights.
Consequences: (a) nodes disagree (split-brain) until the objective window;
(b) a 50% chance of preferring the *shorter* chain. albinjm's honest-only
10+ reorgs (0.13–3.94/yr at 3–10 s mean delay) are plausibly this mechanism
(amplified at propagation delays the appendix model does not simulate).

**Proposed:** tie-break order = (1) greater height, (2) random among
equal-height. Grindability note: equalizing a shorter chain to a taller one
costs real withheld work, so the height preference also weakens the incentive
to engineer ties.

### S2. Iterative removal removes all lowest-scoring chains at once (~~Low-Med~~ → Low / theoretical, 2026-12-06)

§5 step 4 removes *all* lowest-scoring chains simultaneously. A chain tied for
lowest at fork height h_f might beat the winner after h_f moves up (its
sub-fork is what carries the weight). Batch removal can therefore discard a
would-be winner that single removal (random among ties, recalc, repeat) would
keep. Needs either a proof that batch removal is order-independent for this
scoring family, or switch to one-at-a-time.

### S3. Eclipse attacks: bounded, but unquantified (Med)

All §3 inputs (`block_seen`, `share_seen`, reference times) are attacker-
visible and attacker-orderable on an eclipsed node; the §2.2 uniqueness-rule
benefit ("2 orders of magnitude") presumes honest share flow the attacker
cannot see — under eclipse that presumption fails. Damage is bounded by the
objective windows (subjective ≤ 1 block + 32 objects; everything beyond
160 blocks is nakamoto), but the spec never states this bound nor quantifies
eclipse+stubborn mining (the cited [4] is exactly the setting). **Proposed:**
add the explicit damage-bound statement and an eclipse-mode run of the
simulator.

### S4. Partition recovery is a trade-off, currently framed as a win (Re-scoped / Open, 2026-12-05/08)

§6.3: "network partitions will on average resolve after 3 blocks". albinjm
measured (honest-only): SoP 3.44 / 3.43 / 2.04 blocks after reunion for 1-1 /
2-2 / 3-3 splits vs ~1.1 under Nakamoto. SoP trades slightly slower benign
partition recovery for much slower adversarial reorgs. That trade is good —
but §6.3 must present both numbers, and "3 blocks" should be defined relative
to the fork point (tevador's answer 4) not reunion.

### S5. Incentive analysis absent (Med)

Shares never pay; the only return is fork-race weight. The spec should argue
why relaying is equilibrium behavior: (a) a block's weight advantage (1+w−1
objects) only materializes in races; (b) shares you withhold extend only your
own tip and die with it (perish); (c) first-seen builders enrich competitors.
Pool-level free-riding (two colliding pools α=0.4 publishing shares but
opportunistically withholding blocks) is unanalyzed; the single-attacker sim
doesn't cover it.

### S6. Builder slot-selection policy unspecified (Closed, 2026-12-06 — paired with E9)

When several valid candidates exist for a slot, which one a builder includes
is unspecified. Recommend a SHOULD: first-seen per slot (deterministic-ish,
ungrindable beyond relay races), plus the E3 relay rate-limit.

### S7. First-seen advantage is inherited from PoP and amplified (Note)

`ref_seen` stickiness means the first block appended at a height is never
late and all competitors arriving >d later are zeroed on that node — this
rewards propagation advantage (well-connected pools) in every race. Symmetric
between honest parties, but it concentrates race wins in low-latency miners.
Worth one paragraph + a decentralization note in §6.

### S8. d-sensitivity is asserted, not shown (Med)

tevador's 0.5 s share-propagation estimate applies to well-connected pools;
solo miners over Tor/high-latency links see more. albinjm measured 15–16%
honest-share loss to slot collisions at 3 s mean delay (0% at 0 s). §6 should
include a delay-sensitivity row (0.5/1/3/5 s) or state the assumption
explicitly, since `d=5` and the collision loss both scale with it.

---

## 5. Privacy analysis

SoP doesn't touch tx privacy, but it adds ~15 relayed objects per block and a
permanent on-chain record. Five findings; P1–P3 are fixable at **zero
consensus cost**.

### P1. `tx_tree_hash` + `num_transactions` in relayed shares leak pre-publication mempool state (Med)

A share is a real 76-byte hashing blob, so it commits to the miner's tx set
*at mining time*, before any block exists. Passive observers collecting
relayed shares can: link shares ↔ miner/pool via repeated tx-tree prefixes;
fingerprint solo miners whose mempool view contains distinctive pending
transactions (e.g., their own spends); and, once the block is published,
reconstruct per-miner mempool composition timelines.

**Fix (spec amendment, no consensus change):** share validity needs only
{prev_id, slot, difficulty} — *not* the tx contents. Allow/RECOMMEND miners to
substitute a random `tx_tree_hash` and `num_transactions` in **relayed
shares** (blocks keep the real values). PoW verification is unchanged; the
containing block embeds the randomized bytes. One-line change in share
construction.

### P2. Option 1 (tx_extra) creates a permanent, unprunable miner-behavior dataset (Med)

170 MB/yr (verified, §6) of per-share `{timestamp, nonce, tree, count}` never
prunes. That is a forever-growing forensic corpus (P1 analysis persists for
all future analysts, forever). **Recommendation:** make option 2 (commitment +
prunable P2P-side data) the *required* long-term design; option 1 acceptable
only as an interim deployment with a migration plan.

### P3. Share-relay cadence is a new timing-analysis surface (Low-Med)

Blocks give 1 timing event/120 s; shares add ~15 → 15× finer localization
resolution for passive Sybil observers (miner-location/pool-graph inference).
Volume is negligible (~0.5 KB/block); the metadata is the issue. **Fix:**
batch/jitter share relay (e.g., flush accumulated shares on a fixed schedule
or piggybacked on other messages); note the trade-off in the spec.

### P4. Share `timestamp` is unvalidated — say so, and consider randomizing (Low)

Block timestamps have consensus rules; share timestamps only feed the hash.
Spec is silent. State that share timestamps carry no consensus meaning; miners
MAY randomize them (also degrades P3 and reduces on-chain junk under option 1).

### P5. Subjective state is local-only (positive note)

`h_0` and arrival tables are never persisted or gossiped — no new privacy
leak from node state itself. Worth stating explicitly in §3 as a design
property.

---

## 6. Simulator defects & gaps (for the scratchpad PR)

| ID | Sev | Issue | Fix |
|----|-----|-------|-----|
| B1 | Low | `random.random()` can return 0.0 → `ZeroDivisionError` in `1.0/u` (p≈2⁻⁵³/call; real). | Guard u≤0. |
| B2 | Med | No RNG seed → published numbers irreproducible exactly. | `--seed`, multi-seed runs. |
| B3 | Med | §6.2 claims "on average a 3-block reorg" but the sim computes no depth statistic. | Track avg/median/max depth of successes. |
| B4 | Low | No CI on days/attack; "1 per 2 years" needs ~60+ 1M-round runs for a stable rate; single-run variance unreported. | Poisson/exposure CI, batch runner. |
| B5 | Low | `UNCLE_BLOCKS` comment ("attacker can use honest blocks as uncles") mismatches code: the phantom `-1` share is added to the *other* chain, and the branch is unreachable for the attacker (`mine(output, None)`). Dead in all reported configs. | Fix comment or implement the intended model. |
| B6 | Low | `UNIQUE_SHARES=False` list-mode double-counts adopted+mined duplicates (ablation-only; note in docstring). | Document; or model collisions explicitly in list mode. |
| B7 | Low | `SIM_ROUNDS` bounds *contests*, not time; `total_seconds` is the exposure. Fine, but undocumented (days/attack depends on it). | Docstring. |
| B8 | Info | Post-success `honest_bc.adopt_shares(attack_bc.shares)` is correct under the spec (private-tip shares survive the reorg) — worth a comment, reviewers will flag it. | Comment. |
| B9 | ~~Med~~ **Conceded** | ~~Time compression: fixed honest-only difficulty compresses all intervals by `(H+A)/H` = 1.5× at α=1/3 (§2.1).~~ **Conceded (2026-12-06):** DAA tracks canonical chain only (~1.0× for persistent attacks). | **Withdrawn** (DA-scaled column recommendation removed). |
| B10 | Med | No propagation-delay model: `d` never appears; lateness is abstracted to the "1 block + 32 objects" rule. Defensible abstraction, but albinjm's independent sim shows results are delay-sensitive — the spec should say the appendix sim ignores `d`. | Note in header; optionally add a delay layer. |

## 7. Negative results (things we checked that are *not* bugs)

- 170 MB/yr tx_extra figure: correct (262,800 blocks/yr × 15 × 43 B ≈ 170 MB).
- Slot-flooding attack (attacker races honest miners for slots): **neutral** —
  one share per slot either way, block weight unchanged; flooding *future*
  slots is self-defeating (sequentiality forbids gaps).
- Adopted honest shares in the attacker's first private block are legitimately
  scoreable when the attacker's block lands first (ref_seen = block_seen), and
  unusable afterwards (prev_id changes) — the sim models this correctly via
  index dedupe; we verified the `shr = len(self.shares)` numbering reproduces
  the §2.2 collision semantics.
- Table 5's "at least 6 seconds" phrasing is consistent with strict `> d` on
  integer-second timestamps.

## 8. Proposed changes (PR payload)

- **F1** ~~Reconcile body vs comments (E1)~~ **[Resolved — body is normative]**.
- **F2** ~~Pool = ≤1 counted share per slot, first-seen; cap 200; relay
  rate-limit per slot (E3)~~ **[Withdrawn — pool rejects duplicates; implementation-hardening note only]**.
- **F3** Ordered commitment for option 2 (E2, E10).
- **F4** Define `y.height` + share difficulty (E4).
- **F5** Tie-break: height first, then deterministic fallback (S1 — verified adopted in v9 §5.1).
- **F6** ~~One-at-a-time removal or order-independence proof (S2)~~ **[Downgraded to Low/theoretical]**.
- **F7** Eclipse damage-bound statement + eclipse sim mode (S3).
- **F8** §6.3 baseline clarification (S4 — PoP baseline accepted; Nakamoto trade-off note remains open).
- **F9** ~~Privacy amendments P1–P4 (randomized share fields; option 2 as
  target; relay batching; unvalidated timestamps)~~ **[Superseded — P1/P3 fixes retracted, P4 conceded, P2 downgraded; only residual ask is P1 extranonce-rotation SHOULD]**.
- **F10** Sim fixes B1–B8, B10 (`blockchain_sim.py`; **B9 conceded and DA-column recommendation withdrawn**).

*Estimated tie probability and ablation CIs are labeled as such; everything
else in §2 is reproducible from the seeds given.*

---

## 9. Post-rebuttal status (2026-12-06/08)

Following tevador's rebuttals on PR #166 and issue #146, mptfire delivered point-by-point responses on 2026-12-05 (#146 comment [23]: E1, E3, S4) and 2026-12-06 (#146 comment [29]: P1–P4, B9, S2, S6, E9). Every retracted, conceded, or downgraded finding is explicitly recorded below and marked inline above.

### 9.1 Rebuttal verdict table (the 8 points from #146 comment [29])

| Finding | tevador's rebuttal | Verdict (2026-12-06) | Residual ask |
|---|---|---|---|
| **P1** (`tx_tree_hash`/`num_transactions` leak pre-publication mempool state) | Randomizing breaks the core invariant: a workshare must be a valid block-header candidate; invalid PoW prevents publishing | **Fix retracted.** Replacement mechanism: rotating a 128-bit random extranonce in coinbase `tx_extra` blinds `tx_tree_hash` via leaf 0 | Make per-workshare extranonce rotation an explicit **SHOULD** in the proposal |
| **P2** (`tx_extra` = permanent 170 MB/yr forensic corpus) | With extranonce rotation, forensic surface drops; Option 2 remains preferable | **Downgraded / agree** | None |
| **P3** (share-relay cadence = 15× timing surface) | Delay/batching undermines the scheme via lateness penalties | **Batching fix retracted.** Kept as Low/informational network-layer opsec note (relay events still identify mining nodes at P2P layer) | None |
| **P4** (share timestamps unvalidated) | Same root as P1: shares are valid block header candidates → standard block timestamp rules apply | **Conceded** (no randomization) | None |
| **B9** (fixed honest-only difficulty compresses sim time 1.5×) | DAA tracks canonical-chain blocks only, not global `H + A`; v9 height tracking shows ~1.0× | **Conceded** (1.5× is transient only, not the modeled persistent-attack regime); **DA-scaled column recommendation withdrawn** | None |
| **S2** (batch removal of lowest-scoring chains) | 3-fork tie at α=1/3 under `sop_objective` is negligible | **Downgraded to Low** (probabilistic argument, theoretical edge case) | None |
| **S6** (builder slot-selection unspecified) | `minor_version == major_version` first + `+1` per share gives first-seen admission | **Conceded / closed** | One clarifying phrase in §2.3 (sequentiality checked vs local pool's current highest `minor_version` for `prev_id`) |
| **E9** (pool-share sequentiality undefined without a block) | Same mechanism as S6 | **Conceded / closed** (paired with S6) | Same §2.3 clarifying phrase |

*8-point breakdown: 2 fixes retracted (P1, P3), 2 conceded (P4, B9), 2 downgraded (P2, S2), 2 conceded/closed (S6, E9).*

### 9.2 Earlier #166 dispositions & live-body checks

- **E3 — Withdrawn:** The share pool does not accept duplicate `(prev_id, minor_version)` slots and is structurally capped at 200 entries. The reported phantom-weight spray was a defect in our test harness, not the protocol. Retained only as an implementation-hardening note (implementations must enforce slot dedup strictly on all paths, including alternate workshares).
- **E1 — Resolved (body is normative; comments obsolete):** The `(k−1)·w = 32` condition in the proposal body governs; the October comment citing 48 objects predated the fork-choice update. The 12.7× measurement (1.53 vs 19.4 days/attack at depth ≥ 1) is preserved as historical documentation.
- **S1 — Resolved (verified in live #146 body):** v9 §5.1 adopts deterministic height-first tie-breaking with lexicographic hash fallback (crediting #166) — verified in the live proposal text on 2026-12-08.
- **S4 — Re-scoped / Open:** Accepted that §6.3 compares partition recovery against Publish or Perish rather than Nakamoto. Making the PoP baseline explicit (and noting the Nakamoto ~1.1-block trade-off) remains an editorial suggestion pending a live-body edit — §6.3 verified unchanged on 2026-12-08.

### 9.3 Unrebutted results that still stand

- Short-fork rates reproduce (1.53–1.62 days/attack, avg depth 2.8–3.8).
- Uniqueness rule delivers 13.7× (depth 1) / 61× (depth 10) attack-frequency reduction.
- Oct-2026 tip-share fix delivers 2.7× reduction at depth 1.
- Pre-v9 depth-10 pooled rate: **487 days/attack (95% CI 381–652)** in 1.0× sim-time (with B9 conceded, the ×1.5 DA-scaled defense of "1 per 2 years" is withdrawn; reporting explicit CIs and depth thresholds remains recommended).
- Measured exact-score tie rate of 3.3% (24/736, seed 1) motivated v9's height-first tie-breaker.
- Verified 170 MB/yr `tx_extra` storage calculation and negative results (§7).
