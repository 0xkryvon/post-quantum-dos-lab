# pq-stress milestone 1: signature benchmarks

Status: approved in chat on 2027-01-01.

## Intent

Ethereum's draft frame transaction (EIP-8141) replaces a 65-byte ECDSA signature
with a 6,772-byte leanSPHINCS one. Before changing a client, measure what larger,
costlier signatures do to a node that has to check them, and above all what it
costs to reject junk, because that is the work an attacker gets for free.

## Goals

- Verify time for valid, corrupted and malformed signatures, per scheme.
- Bytes each transaction must carry to be authenticated, per scheme.
- One command that tests, measures and writes raw data, a table and a chart.
- Adding a scheme means adding one file and one registry line.

## Non-goals

No Reth changes, transaction floods, or network traffic (milestones 2 to 4).
No claim that any library here is safe for production.

## Constraints

- Every dependency is pinned. Local commits only; nothing is pushed.
- No completed independent audit could be confirmed for any post-quantum library
  used, so each is checked against official vectors or a second implementation.
- FN-DSA has no published standard, so it has no official vectors. Say so.
- Laptop timings drift. Report the spread, and lead with ratios to ECDSA.

## Approaches

1. **Standalone workspace, joined to Reth later (chosen).** Fast builds, and the
   verifiers can be reused in milestone 2.
2. **Start inside Reth's draft branch.** Closest to the real thing, but large
   builds on a disk with 20 GB free, against code that changes daily.
3. **liboqs for everything.** One uniform C library, but not leanSPHINCS.

## Schemes

| id | Scheme | Library | Cross-check |
|---|---|---|---|
| `ecdsa` | ECDSA secp256k1, recover and compare address | `secp256k1` | EIP-155 example |
| `leansphincs` | leanSPHINCS, portable | `leansphincs` | spec vectors, `lean_sphincs` |
| `leansphincs-reth` | leanSPHINCS, the code Reth's draft uses | `lean_sphincs` | spec vectors, `leansphincs` |
| `mldsa44` | ML-DSA-44 | `aws-lc-rs` | Wycheproof, `ml-dsa` |
| `fndsa512` | FN-DSA-512 (Falcon) | `fn-dsa` | none official |
| `slhdsa128s` | SLH-DSA-SHA2-128s | `slh-dsa` | NIST ACVP, `fips205` |

`leansphincs-reth` was added while planning, because Reth's users run that code. The
plan assumed its AVX2 hashing would make it faster. It does not: verification hashes one
block at a time in both libraries, and only signing is batched. It stays as the version
that matters in practice and as an independent check on the other.

Builds target `x86-64-v3`, as Reth's official x86-64 releases do.

## Cases

| Case | What it models |
|---|---|
| `valid` | an honest transaction |
| `tampered` | one real signature with one bit flipped where rejection is slowest |
| `wrong_message` | a real signature copied onto another transaction |
| `random` | random bytes of the right length |
| `truncated` | one byte short |
