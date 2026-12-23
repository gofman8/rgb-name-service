//! The program `rgb-names`: one module for each group of commands.
use std::error::Error;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod resolve;
mod root;
mod token;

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
    /// Find the payment instruction of a name in the DNS and check its DNSSEC proof
    Resolve(resolve::Resolve),
}

fn main() -> ExitCode {
    let outcome = match Program::parse().group {
        Group::Root(command) => command.run(),
        Group::Token(command) => command.run(),
        Group::Resolve(command) => command.run(),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
