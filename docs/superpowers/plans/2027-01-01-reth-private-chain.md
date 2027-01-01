# Reth private chain implementation plan

**Goal:** check all five signature schemes inside Reth's transaction pool, and measure it.

**Architecture:** `reth-fork/` is its own Cargo workspace, so the main one stays small. `txs`
builds the genesis and every transaction without depending on Reth. `node` runs patched Reth in
its own process, for tests and measurements. `setup.sh` fetches pinned sources into
`vendor/` (not committed) and applies `patches/`.

**Tech stack:** Rust 1.101.0, Reth's own lock file as the starting point, Docker for step 1.

**Spec:** `docs/superpowers/specs/2027-01-01-reth-private-chain-design.md`

**Execution:** inline, test first, one commit per task.

## Global constraints

- Listen on 127.0.0.1 only, discovery off, no peers.
- Build through `guard.sh`: start at 15 GB free or more, stop below 4 GB, at most 6 jobs.
- Edit nothing in `vendor/reth`.

## Review focus

1. A claim whose key hash does not match the key sent: refused (task 4).
2. A proof too short to hold the key: refused, no panic (task 4).
3. An account of one scheme, with a valid proof from another: refused (task 5).
4. A valid transaction sent twice, or with an old nonce: the second is refused (task 5).
5. Junk that fails for another reason than its signature would measure the wrong thing: each
   test checks the reason (task 5).

## Interfaces

```rust
// txs
pub struct Account { pub scheme: &'static dyn Scheme, pub keys: KeyPair, pub address: Address }
pub fn accounts() -> Vec<Account>;            // one per scheme, funded in genesis
pub fn genesis(accounts: &[Account]) -> Genesis;
pub fn transaction(account: &Account, nonce: u64, case: Case) -> TxEip8141;
// node
pub async fn start() -> Node;                 // patched Reth, mining, on a fresh chain
```

## Tasks

- [ ] **1. Sources and transactions.** `setup.sh`, `txs/`. Unit tests: genesis storage matches the
  draft's layout; a transaction's signing hash does not change when its proof does.
- [ ] **2. Stock image.** `stock.sh` runs the pinned image on the generated genesis and sends one
  ECDSA and one leanSPHINCS transaction. Both are mined with status 1; a tampered one is refused.
- [ ] **3. Build.** `guard.sh`, `node/` with default features off. Record disk, memory and time.
- [ ] **4. Verifiers.** `patches/eip8141.patch`, `patches/evm2.patch`, with unit tests in `evm2`.
- [ ] **5. Chain tests.** For each scheme: valid is mined; each junk case is refused for its
  signature; a proof from another scheme is refused; a replay is refused.
- [ ] **6. Measure.** Cycles to validate each case in Reth's pool, funded and empty, beside milestone 1.
- [ ] **7. Write up.** `FINDINGS.md`, `README.md`, results, and a clean rebuild from pinned sources.
