//! `rgb-names token`: the contract of the token of a readable name.
use std::io::Write;

use bitcoin::OutPoint;
use bitcoin::hex::DisplayHex;
use clap::{Args, Subcommand};
use rgb_names::token::name_token_id;

use crate::Outcome;
use crate::root::RootFile;

#[derive(Subcommand)]
pub enum Command {
    /// Print the contract ID of the token of a name
    Id(Id),
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Id(id) => id.run(),
        }
    }
}

#[derive(Args)]
pub struct Id {
    #[command(flatten)]
    root: RootFile,
    /// The readable name without its domain
    #[arg(long, allow_hyphen_values = true)]
    label: String,
    /// Owner output of the claim as TRANSACTION:INDEX
    #[arg(long, value_name = "OUTPUT")]
    owner: OutPoint,
}

impl Id {
    fn run(self) -> Outcome {
        let id = name_token_id(&self.root.read()?, &self.label, self.owner)?;
        writeln!(std::io::stdout(), "{}", id.as_hex())?;
        Ok(())
    }
}
