# pq-stress

Ethereum plans to let accounts use post-quantum signatures. They are up to 120 times
bigger than today's, and some are slower to check. This lab measures what that does to a
node under attack.

**Status: milestone 1 of 4.** It measures signatures on their own. No Ethereum client is
involved yet.

![Time to reject junk, and bytes per transaction](results/verify.svg)

- leanSPHINCS, the scheme in Ethereum's current draft ([EIP-8141]), takes about **6.5 to 7
  times** as long as ECDSA to reject at worst.
- ML-DSA and Falcon are **faster** to check than ECDSA. Their cost is size.

See [FINDINGS.md](FINDINGS.md) for what this means, [results/verify.md](results/verify.md)
for every number, and [THREAT_MODEL.md](THREAT_MODEL.md) for what is being defended.

## Run it

You need an x86-64 Linux machine with AVX2, [rustup](https://rustup.rs), a C compiler, `make`
and Python 3.

```sh
make reproduce
```

This runs the tests, checks the attack cases, measures, and rewrites `results/`. Measuring
takes about 20 seconds; the first build takes a few minutes. Close other programs first.

## What is compared

| Scheme | Library | Checked against |
|---|---|---|
| ECDSA secp256k1 | `secp256k1` | the EIP-155 example |
| leanSPHINCS | `leansphincs` | 36 official vectors, and the one below |
| leanSPHINCS | `lean_sphincs`, which Reth's draft branch uses | 36 official vectors, and the one above |
| ML-DSA-44 | `aws-lc-rs` | Wycheproof, and `ml-dsa` |
| Falcon-512 | `fn-dsa` | nothing official: the standard is unpublished |
| SLH-DSA-SHA2-128s | `slh-dsa` | NIST ACVP, and `fips205` |

**None of this is for production.** No completed independent audit could be confirmed for any
of the post-quantum libraries, and leanSPHINCS itself is still being audited.

## Layout

```
schemes/    signature schemes behind one trait, and the attack cases
benches/    the measuring harness and the report
results/    raw samples, table and chart
docs/       design and plan
```

To add a scheme, implement `Scheme` in a new file and list it in `all()` in
`schemes/src/lib.rs`. The tests and measurements pick it up from there.

[EIP-8141]: https://eips.ethereum.org/EIPS/eip-8141
