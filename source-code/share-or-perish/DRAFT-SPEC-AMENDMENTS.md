# Share or Perish — Draft Spec Amendments (Residual Asks)

Prepared for tevador's consideration following the post-rebuttal closeout on
`monero-project/research-lab#146` (2026-12-06/08). These are ready-to-paste
proposal drafts, not standing spec claims.

---

## 1. Extranonce rotation for relayed workshares (P1 residual — §2 / §5)

> **Suggested text:**
> Miners SHOULD rotate a random 128-bit extranonce in the coinbase `tx_extra`
> for every workshare, so that relayed shares do not commit to the miner's
> mempool view.

**Rationale:** Because a workshare must remain a valid block-header candidate,
`tx_tree_hash` and `num_transactions` cannot be randomized directly. Rotating a
random 128-bit extranonce in coinbase `tx_extra` per workshare blinds
`tx_tree_hash` via leaf 0 without breaking PoW validity, preventing passive
observers from linking shares or fingerprinting mempool snapshots when miners
otherwise only roll the header nonce.

---

## 2. Pool-share sequentiality validation (S6 / E9 residual — §2.3)

> **Suggested text:**
> Pool-share sequentiality is validated against the local pool's current highest
> `minor_version` for the same `prev_id` (starting at `major_version` when the
> pool holds no shares for `prev_id`, and incrementing by `+1` for each
> subsequent share).

**Rationale:** Makes explicit in §2.3 that sequentiality applies to standalone
pool shares (not only inside a containing block) and automatically yields
first-seen-per-slot admission without separate builder policy text.
