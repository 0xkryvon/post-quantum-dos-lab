# Signature benchmarks implementation plan

**Goal:** measure the cost of verifying and rejecting post-quantum signatures against ECDSA.

**Architecture:** `schemes/` is a library with one trait, one file per scheme and the
shared attack cases. `benches/` measures `Scheme::verify` in CPU cycles and turns the
samples into a table and a chart. Nothing else knows about a concrete library.

**Tech stack:** Rust 1.101.0 (edition 2024), Python 3 standard library.

**Spec:** `docs/superpowers/specs/2027-01-01-signature-benchmarks-design.md`

**Execution:** inline, test first, one commit per task.

## Global constraints

- Exact versions (`=x.y.z`) for cryptographic crates; git dependencies pinned by full revision.
- `#![forbid(unsafe_code)]` in both crates.
- `verify` takes raw bytes as they arrive off the wire, and returns `false`, never panics, on any input.

## Review focus

1. Empty or wrong-length key, message or signature: `false`, no panic (task 2, `never_panics_on_odd_lengths`).
2. ECDSA high-s or `v > 1`: rejected, as EIP-2 and EIP-8141 require (task 1, `ecdsa_rejects_malleable_signatures`).
3. Non-canonical ML-DSA hints, as in CVE-2026-24850: rejected (task 3, Wycheproof).
4. `tampered` must reach the end of verification, or the attack cost is understated (task 4, `tamper_scan`).
5. Report run with missing or partial samples: clear error, no half-written table (task 5).

## Interfaces

```rust
pub struct SchemeInfo {
    pub id: &'static str, pub name: &'static str, pub library: &'static str,
    pub public_key_len: usize, pub signature_len: usize, pub message_len: usize,
    pub key_recovered: bool,   // true when the key need not be sent (ECDSA)
    pub tamper_offset: usize,  // byte whose corruption is slowest to reject
}
impl SchemeInfo { pub fn auth_bytes(&self) -> usize }  // signature, plus key unless recovered
pub struct KeyPair { pub public: Vec<u8>, pub secret: Vec<u8> }
pub trait Scheme: Sync {
    fn info(&self) -> &'static SchemeInfo;
    fn keygen(&self, seed: &[u8; 32]) -> KeyPair;
    fn sign(&self, keys: &KeyPair, message: &[u8]) -> Vec<u8>;
    fn verify(&self, public: &[u8], message: &[u8], signature: &[u8]) -> bool;
}
pub fn all() -> [&'static dyn Scheme; 6];
pub enum Case { Valid, Tampered, WrongMessage, Random, Truncated }
pub struct Fixture { pub public: Vec<u8>, pub message: Vec<u8>, pub signature: Vec<u8> }
pub fn fixture(scheme: &dyn Scheme, case: Case) -> Fixture;
```

## Changed while building

- Criterion was replaced. It reports time, and the laptop's clock moved by 63% between
  schemes, so the ratios came out wrong. See finding 5 in `FINDINGS.md`.
- `leansphincs-reth` was added, and the chart uses no plotting library.

## Tasks

- [x] **1. Trait and ECDSA.** `schemes/src/{lib,ecdsa}.rs`, `schemes/tests/ecdsa.rs`. The EIP-155
  example recovers `0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F`; high-s and `v = 2` are rejected.
- [x] **2. Post-quantum schemes and cases.** One file each, `cases.rs`, `schemes/tests/contract.rs`. For
  every scheme: declared lengths are real, `Valid` verifies, all other cases do not, odd lengths do not panic.
- [x] **3. Official vectors and cross-checks.** `schemes/tests/{vectors,cross_check}.rs`, trimmed vector
  files with source and revision recorded, and the script that made them.
- [x] **4. Benchmarks.** `benches/clock.rs` (cycles per call), `benches/measure.rs` (every scheme by every case), `benches/tamper_scan.rs`
  (times a flip at many offsets and compares the slowest with `tamper_offset`), `benches/sizes.rs`.
- [x] **5. Report.** `benches/report.py` turns `results/samples.csv` into `results/verify.md` and `results/verify.svg`.
- [x] **6. Docs and CI.** `README.md`, `THREAT_MODEL.md`, `FINDINGS.md`, `Makefile`, `.github/workflows/ci.yml`.
- [x] **7. Clean-copy check.** Clone to a temporary folder and run `make reproduce`.
