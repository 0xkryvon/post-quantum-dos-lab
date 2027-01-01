# Threat model

## What is protected

A node's ability to keep up with the chain while strangers send it transactions. It must
check a signature before it knows whether anyone will pay for that work.

## The attacker

- Can connect to the node as an ordinary peer and send any bytes.
- Can make valid keys and signatures, and can sign once and alter the result for free.
- Cannot forge signatures. Breaking the cryptography is out of scope.

## The attack cases

| Case | What the attacker does | Cost to the attacker |
|---|---|---|
| tampered | flips one bit of a real signature, where rejection is slowest | one signature, then nothing |
| wrong message | copies a real signature onto another transaction | nothing |
| random | sends random bytes of the right length | nothing |
| truncated | sends a signature one byte short | nothing |

`make scan` flips bits all along each signature to check that **tampered** really is close to
the worst case. It samples about 96 positions, so a slower spot could exist between them.

## Not covered yet

- Anything a client does around the signature: decoding the transaction, looking up the
  account, gossip, caching, and banning peers.
- Floods of *valid* transactions, and the cost of signing them.
- Several cores, or checking signatures in batches.
- Bugs in the libraries beyond what the test vectors catch.

## Rules for later milestones

- Attack tools run only against a private local network, and refuse any other target.
- Bugs found in real clients are reported privately to that client or to the Ethereum
  Foundation before anything is published.
