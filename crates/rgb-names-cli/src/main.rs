//! The program `rgb-names`: one module for each group of commands.
use std::error::Error;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod pay;
mod publisher;
mod resolve;
mod root;
mod token;
mod wallet;

type Outcome = Result<(), Box<dyn Error>>;

/// RGB Name Service on Bitcoin.
#[derive(Parser)]
#[command(name = "rgb-names", version)]
struct Program {
    #[command(subcommand)]
    group: Group,
}

#[derive(Subcommand)]
enum Group {
    /// The contract that fixes the rules of readable names
    #[command(subcommand)]
    Root(root::Command),
    /// The token of a readable name
    #[command(subcommand)]
    Token(token::Command),
    /// A wallet that registers, renews, buys and sells readable names and publishes their records
    #[command(subcommand)]
    Wallet(wallet::Command),
    /// Check the proofs of names and serve them, with their records in a DNS zone or as a mirror without one
    #[command(subcommand)]
    Publisher(publisher::Command),
    /// Find the payment instruction of a name in the DNS and check its DNSSEC proof
    Resolve(resolve::Resolve),
    /// Find the payment instruction of a name, check it as `resolve` does, and pay it from a wallet
    Pay(pay::Pay),
}

fn main() -> ExitCode {
    let outcome = match Program::parse().group {
        Group::Root(command) => command.run(),
        Group::Token(command) => command.run(),
        Group::Wallet(command) => command.run(),
        Group::Publisher(command) => command.run(),
        Group::Resolve(command) => command.run(),
        Group::Pay(command) => command.run(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
