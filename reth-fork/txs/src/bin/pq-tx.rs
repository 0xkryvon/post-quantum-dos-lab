//! Prints the genesis, or one raw transaction, for use with a Reth outside this repository.
//!
//! `pq-tx genesis` or `pq-tx raw <scheme id> <nonce> <case>`

use std::process::ExitCode;

use alloy_eips::Encodable2718;
use alloy_primitives::hex;
use pq_schemes::Case;
use pq_txs::{Funds, accounts, genesis, transaction};

fn raw(scheme: &str, nonce: &str, case: &str) -> Option<String> {
    let account = accounts(Funds::Full).into_iter().find(|it| it.scheme.info().id == scheme)?;
    let case = Case::ALL.into_iter().find(|it| it.id() == case)?;
    let tx = transaction(&account, nonce.parse().ok()?, case);
    Some(hex::encode_prefixed(tx.encoded_2718()))
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let output = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["genesis"] => serde_json::to_string_pretty(&genesis(&accounts(Funds::Full))).ok(),
        ["raw", scheme, nonce, case] => raw(scheme, nonce, case),
        _ => None,
    };
    match output {
        Some(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        None => {
            eprintln!("usage: pq-tx genesis | pq-tx raw <scheme id> <nonce> <case>");
            ExitCode::FAILURE
        }
    }
}
