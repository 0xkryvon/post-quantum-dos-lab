//! Measures `verify` for every scheme and case, and prints the samples as CSV.
//!
//! Each round takes one sample of everything, so a slow moment on the machine
//! is shared out instead of landing on one scheme.

use std::{
    hint::black_box,
    process::ExitCode,
    time::{Duration, Instant},
};

use pq_bench::{Sample, cycles_per_call};
use pq_schemes::{Case, Fixture, Scheme, all, fixture};

const SAMPLES: usize = 101;
const MAX_ROUNDS: usize = 5 * SAMPLES;
/// How long one sample runs.
const SAMPLE_TIME: Duration = Duration::from_millis(2);

struct Target {
    scheme: &'static dyn Scheme,
    case: Case,
    input: Fixture,
    calls: u32,
    samples: Vec<Sample>,
}

impl Target {
    fn new(scheme: &'static dyn Scheme, case: Case) -> Self {
        let mut target =
            Self { scheme, case, input: fixture(scheme, case), calls: 1, samples: Vec::new() };
        // Double the calls until they fill a sample, which also warms the caches.
        loop {
            let start = Instant::now();
            (0..target.calls).for_each(|_| target.verify());
            if start.elapsed() >= SAMPLE_TIME {
                return target;
            }
            target.calls *= 2;
        }
    }

    fn verify(&self) {
        let Fixture { public, message, signature } = &self.input;
        black_box(self.scheme.verify(black_box(public), black_box(message), black_box(signature)));
    }
}

fn main() -> ExitCode {
    let mut targets: Vec<Target> = all()
        .into_iter()
        .flat_map(|scheme| Case::ALL.map(|case| Target::new(scheme, case)))
        .collect();

    let mut rounds = 0;
    while targets.iter().any(|target| target.samples.len() < SAMPLES) {
        if rounds == MAX_ROUNDS {
            eprintln!("the clock is too unsteady to measure: close other programs and try again");
            return ExitCode::FAILURE;
        }
        rounds += 1;
        for target in &mut targets {
            if target.samples.len() < SAMPLES {
                target.samples.extend(cycles_per_call(target.calls, || target.verify()));
            }
        }
    }

    println!("scheme,case,cycles,ghz");
    for target in &targets {
        for sample in &target.samples {
            let (scheme, case) = (target.scheme.info().id, target.case.id());
            println!("{scheme},{case},{:.1},{:.3}", sample.cycles, sample.ghz);
        }
    }
    eprintln!("{SAMPLES} samples of {} cases in {rounds} rounds", targets.len());
    ExitCode::SUCCESS
}
