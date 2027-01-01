//! Measures work in CPU cycles instead of time.
//!
//! A laptop changes its clock speed at will: the one this was written on moves
//! between 1.38 and 2.25 GHz on battery, which shifted some timings by 63% and
//! not others. The cycles a computation takes stay the same. So each sample is
//! timed between two runs of a loop whose cycle count is known, which gives the
//! clock speed at that moment, and is dropped if the two disagree.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("the calibration loop is written for x86-64");

use std::{arch::asm, time::Instant};

/// Cycles per 64-bit multiplication, on every x86-64 core from Intel since 2008
/// and from AMD since Zen.
const CYCLES_PER_MULTIPLY: f64 = 3.0;
/// About 0.1 ms: long enough to time well, short enough to catch a change.
const CALIBRATION: u64 = 80_000;
/// How far the clock may move during a sample.
const TOLERANCE: f64 = 0.01;

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub cycles: f64,
    pub ghz: f64,
}

/// Runs `count` multiplications, each waiting for the one before.
#[allow(unsafe_code)]
fn multiply(count: u64) {
    // SAFETY: the loop only changes the two registers it declares.
    unsafe {
        asm!(
            "2:",
            "imul {x}, {x}",
            "dec {left}",
            "jnz 2b",
            x = inout(reg) 3u64 => _,
            left = inout(reg) count => _,
            options(nomem, nostack),
        );
    }
}

fn clock_ghz() -> f64 {
    let start = Instant::now();
    multiply(CALIBRATION);
    CALIBRATION as f64 * CYCLES_PER_MULTIPLY / start.elapsed().as_nanos() as f64
}

/// The mean of two clock readings, if they agree.
fn steady(before: f64, after: f64) -> Option<f64> {
    let mean = (before + after) / 2.0;
    ((before - after).abs() <= TOLERANCE * mean).then_some(mean)
}

/// Cycles for one call of `work`, averaged over `calls`. `None` if the clock
/// changed meanwhile, or something else interrupted a calibration.
pub fn cycles_per_call(calls: u32, mut work: impl FnMut()) -> Option<Sample> {
    let before = clock_ghz();
    let start = Instant::now();
    for _ in 0..calls {
        work();
    }
    let nanoseconds = start.elapsed().as_nanos() as f64;
    let ghz = steady(before, clock_ghz())?;
    Some(Sample { cycles: nanoseconds * ghz / f64::from(calls), ghz })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_the_cycles_of_known_work() {
        // Whatever the clock is doing, a multiplication takes three cycles.
        let mut samples: Vec<f64> = (0..200)
            .filter_map(|_| cycles_per_call(4, || multiply(50_000)))
            .map(|s| s.cycles)
            .collect();
        assert!(samples.len() > 20, "only {} steady samples", samples.len());
        samples.sort_by(f64::total_cmp);
        let median = samples[samples.len() / 2];
        assert!((median / 150_000.0 - 1.0).abs() < 0.05, "{median} cycles");
    }

    #[test]
    fn rejects_a_clock_that_moved() {
        assert_eq!(steady(2.0, 2.0), Some(2.0));
        assert!(steady(2.0, 2.01).is_some());
        assert_eq!(steady(1.38, 2.25), None);
        assert_eq!(steady(2.25, 1.38), None);
    }
}
