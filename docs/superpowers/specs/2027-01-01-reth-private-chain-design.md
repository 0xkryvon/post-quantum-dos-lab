# pq-stress milestone 2: signatures inside Reth

Status: approved in chat on 2027-01-01 ("Patched Reth").

## Intent

Milestone 1 measured signatures on their own. This one puts them where a node meets them:
Reth's transaction pool. It answers what Reth adds around a signature check, and what a
bad transaction costs when everything else is counted.

## Goals

- A private chain accepts and mines a transaction from an account of every scheme.
- Every kind of junk is refused by the pool, for every scheme.
- The full cost of accepting or refusing each, in cycles, next to milestone 1's numbers,
  from funded and from empty accounts.
- Anyone can rebuild it from pinned sources.

## Non-goals

Floods, peers and networking (milestone 3). Defences (milestone 4). Proposing a standard:
the added verifiers are experimental. No consensus client.

## Constraints

- Reth is not edited. Changes live as patch files against `evm2` and `alloy-eip8141`.
- The chain listens on 127.0.0.1 only, with discovery off and no peers.
- A build starts only with 15 GB free, and is stopped below 4 GB.
- Nothing is pushed.

## Approaches

1. **Patch the two libraries, run Reth in our own process (chosen).** Every signature check
   goes through one function, so the patches stay small, and the pool can be measured
   directly. Needs a Reth build.
2. **Stock image.** No build, but only ECDSA and leanSPHINCS. Used here as a first step, to
   prove the transactions are right.
3. **A full devnet with a consensus client.** More realistic, and far heavier, without
   changing what the pool does.

## Pinned sources

| What | Commit |
|---|---|
| Reth, `hegota-devnet-1` | `84dbb92c831f7709e2f4e48ac2704f9f6735fe57` |
| evm2 | `e1ddff55cb7644aea248eb1a88603436da52000d` |
| alloy-eip8141 | `f95280dda9c7cebea02fc6fe9c783a2780443e13` |
| EIP-8141 text | `19ca3abf6cd6c1ded15cc53ac2dfc9f414987ab0` |

## The added verifiers

A claim's key may be 32 to 64 bytes, which ML-DSA (1,312) and Falcon (897) exceed. Their
claim holds the Keccak-256 hash of the key, and the proof is the full key, then the signature.

| Scheme | Address | Claim key | Proof bytes | Gas |
|---|---|---|---:|---:|
| ML-DSA-44 | `0x…81f1` | hash of the key | 3,732 | 1,800 |
| Falcon-512 | `0x…81f2` | hash of the key | 1,563 | 1,200 |
| SLH-DSA-128s | `0x…81f3` | the key | 7,856 | 12,300 |

Gas is milestone 1's worst case relative to ECDSA, times ECDSA's 3,000, rounded up. The
addresses are made up for this lab.

## Accounts

An account names its scheme through the draft's own rules: its code is
`0xef0101 || 0x…8141`, and its storage holds the verifier address, the key length and the key.
Genesis sets both, so no setup transaction is needed.
