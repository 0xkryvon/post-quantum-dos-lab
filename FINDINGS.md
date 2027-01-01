# Findings

Milestone 1, 2027-01-01. One laptop, one core. Numbers come from
[results/verify.md](results/verify.md); times are measured cycles at 3 GHz.

## 1. The worst junk costs as much as a real transaction

For every scheme, one flipped bit in the right place makes a node do all the work of a valid
signature before it can say no. An attacker signs once and gets endless such signatures.

Carelessly made junk is cheaper. leanSPHINCS rejects random bytes after about a fifth of the
work, and ML-DSA after a fortieth. Measuring only random junk would have hidden the risk.

## 2. leanSPHINCS costs 6.5 to 7 times as much as ECDSA to reject

One core rejects about 3,000 a second, against 20,000 for ECDSA.

The draft prices a leanSPHINCS check at 23,500 gas and an ECDSA one at 3,000, which is 7.8
times as much. So on this machine the price covers the relative cost, with a little to spare.
The draft says its figure is "not a native client benchmark"; this is a first one.

Gas is only paid by transactions that reach a block. Rejected junk pays nothing.

## 3. Bigger signatures make bandwidth matter more

Filling one core with junk takes about 160 Mbit/s of leanSPHINCS signatures, but only 10
Mbit/s of ECDSA ones, or roughly 28 Mbit/s with 110 bytes added for the rest of a simple
transaction. Byte for byte, ECDSA junk is the more effective way to waste a node's CPU.

This suggests that limits counted in transactions need rethinking once sizes differ by 100
times. Milestone 3 has to test that in a real client.

## 4. ML-DSA and Falcon are cheaper to check than ECDSA

They take about 0.6 and 0.4 times as long. The price is size: 3,732 and 1,563 bytes per
transaction, because the sender's key has to be sent too.

## 5. A laptop's clock can ruin a benchmark

The first version timed everything with Criterion and reported leanSPHINCS at 4 times ECDSA.
That was wrong. On battery this laptop moves between 1.38 and 2.25 GHz, and ECDSA happened to
be timed at the slow speed. The harness now measures the clock around each sample and reports
cycles. When the clock changed, times moved by 63% and cycle counts by 0.5% or less, except
for one very short case at 1.6%.

Running `make reproduce` from a fresh clone, after a reboot, gave worst-case cycle counts within
2% of the published ones, and leanSPHINCS at 6.6 to 6.7 times ECDSA.

## Limits

- One CPU model, on battery. Ratios may differ on server hardware.
- The libraries are not equally tuned. AWS-LC and `fn-dsa` use vector instructions, while both
  leanSPHINCS libraries check one hash at a time. Much of that hashing is independent, so a
  batched version may be faster. That is untested.
- Every check decodes the sender's key again. A client could cache keys it has seen.
- Falcon follows a draft of an unpublished standard and may change.
