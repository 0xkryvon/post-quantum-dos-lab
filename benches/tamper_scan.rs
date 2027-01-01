//! Checks that `tamper_offset` really is the slowest place to corrupt.
//!
//! Flips one bit at many offsets, times each rejection, and compares the
//! slowest with the declared offset. If the declared one were much faster, the
//! `tampered` benchmark would understate what an attacker can cost a node.

use std::{hint::black_box, process::ExitCode};

use pq_bench::cycles_per_call;
use pq_schemes::{Case, all, fixture};

const OFFSETS: usize = 96;
const ROUNDS: usize = 15;
/// Allowance for noise.
const CLOSE_ENOUGH: f64 = 0.9;

fn main() -> ExitCode {
    let mut all_close = true;
    println!(
        "{:<18}{:>10}{:>14}{:>18}{:>8}",
        "scheme", "declared", "kilocycles", "slowest offset", "ratio"
    );
    for scheme in all() {
        let info = scheme.info();
        let valid = fixture(scheme, Case::Valid);
        let step = info.signature_len.div_ceil(OFFSETS);
        let mut offsets: Vec<usize> = (0..info.signature_len).step_by(step).collect();
        offsets.extend([info.signature_len - 1, info.tamper_offset]);

        // Whole rounds over all offsets, keeping the lowest count of each, so
        // that an interruption cannot single out one offset.
        let mut lowest = vec![f64::INFINITY; offsets.len()];
        for _ in 0..ROUNDS {
            for (offset, best) in offsets.iter().zip(&mut lowest) {
                let mut signature = valid.signature.clone();
                signature[*offset] ^= 1;
                let sample = cycles_per_call(1, || {
                    let accepted =
                        scheme.verify(&valid.public, &valid.message, black_box(&signature));
                    assert!(!accepted, "{} accepts a flip at byte {offset}", info.id);
                });
                if let Some(sample) = sample {
                    *best = sample.cycles.min(*best);
                }
            }
        }

        let declared = lowest[offsets.len() - 1];
        let (slowest, offset) = lowest
            .into_iter()
            .zip(offsets)
            .filter(|(cycles, _)| cycles.is_finite())
            .max_by(|a, b| a.0.total_cmp(&b.0))
            .expect("some samples are steady");
        let ratio = declared / slowest;
        all_close &= ratio.is_finite() && ratio >= CLOSE_ENOUGH;
        println!(
            "{:<18}{:>10}{:>14.1}{offset:>18}{ratio:>8.2}",
            info.id,
            info.tamper_offset,
            declared / 1000.0
        );
    }
    if all_close {
        ExitCode::SUCCESS
    } else {
        eprintln!("a declared tamper_offset is not close to the slowest one");
        ExitCode::FAILURE
    }
}
