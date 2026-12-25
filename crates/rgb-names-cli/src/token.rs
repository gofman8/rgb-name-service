//! `rgb-names token`: the contract of the token of a readable name.
use std::io::Write;

use bitcoin::OutPoint;
use bitcoin::hex::DisplayHex;
use clap::{Args, Subcommand};
use rgb_names::root::ChainNet;
use rgb_names::token::{Sale, sold_token_id};

use crate::Outcome;
use crate::root::{hex32, network};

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
    /// Contract ID of the root
    #[arg(long, value_name = "HEX", value_parser = hex32)]
    root_id: [u8; 32],
    /// Network of the root
    #[arg(long, value_name = "NAME", value_parser = network)]
    network: ChainNet,
    /// The readable name without its domain
    #[arg(long, allow_hyphen_values = true)]
    label: String,
    /// The output that holds the token first, as TRANSACTION:INDEX
    #[arg(long, value_name = "OUTPUT")]
    first_coin: OutPoint,
    /// Unix time of the token in seconds
    #[arg(long, value_name = "SECONDS")]
    time: i64,
    /// Random number of the token
    #[arg(long, value_name = "NUMBER")]
    random_number: u64,
}

impl Id {
    fn run(self) -> Outcome {
        let sale = Sale { first_coin: self.first_coin, time: self.time, random_number: self.random_number };
        let id = sold_token_id(&self.root_id, self.network, &self.label, &sale)?;
        writeln!(std::io::stdout(), "{}", id.as_hex())?;
        Ok(())
    }
}
