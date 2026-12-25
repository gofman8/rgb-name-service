//! `rgb-names wallet name`: the purchase of a name from another wallet, its sale and its proof.
use std::fs;
use std::io::{Write, stderr};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use rgb_names_wallet::{PurchaseRequest, store::Purchase};

use super::{Fee, Folder, advance, line, now, seconds, sent_asset, stage};
use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Print an invoice for the token of a name of another wallet, and for no other asset
    Invoice(Invoice),
    /// Take the token of a bought or received name and check the name again
    Accept(Accept),
    /// Send the token of an own name to the invoice of its buyer; the transaction follows with `advance` or `run`
    Sell(Sell),
    /// Write the proof that this wallet holds a name, with its signed texts, for a publisher or a verifier
    Proof(ProofFile),
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Invoice(invoice) => invoice.run(),
            Command::Accept(accept) => accept.run(),
            Command::Sell(sell) => sell.run(),
            Command::Proof(proof) => proof.run(),
        }
    }
}

#[derive(Args)]
pub struct Invoice {
    #[command(flatten)]
    folder: Folder,
    /// The name to buy, without a domain
    name: String,
    /// Hide the output: the token goes to a free coloured output that the wallet has
    #[arg(long)]
    blind: bool,
    /// Time until the invoice ends
    #[arg(long, value_name = "HOURS", default_value_t = 24)]
    hours: u64,
    #[command(flatten)]
    fee: Fee,
}

impl Invoice {
    fn run(self) -> Outcome {
        let mut wallet = self.folder.open()?;
        let request = PurchaseRequest { hidden: self.blind, valid: seconds(self.hours)?, fee_rate: self.fee.fee_rate };
        let Purchase { token, end, is_final, invoice, .. } = wallet.token_invoice(&self.name, &request, now()?)?;
        let left = u64::from(end).saturating_sub(wallet.tip(now()?)?.height);
        writeln!(
            stderr(),
            "{}: the token {token} has the name until height {end}, which is {left} blocks away, {}",
            self.name,
            stage(is_final)
        )?;
        line(invoice.text)
    }
}

#[derive(Args)]
pub struct Accept {
    #[command(flatten)]
    folder: Folder,
    /// The bought or received name, without a domain
    name: String,
}

impl Accept {
    fn run(self) -> Outcome {
        advance(self.folder.open()?)?.accept(&self.name, now()?)?;
        line(format_args!("{}: this wallet holds the name", self.name))
    }
}

#[derive(Args)]
pub struct Sell {
    #[command(flatten)]
    folder: Folder,
    /// The name to sell, without a domain
    name: String,
    /// Invoice of the buyer, which names the token of the name
    invoice: String,
    #[command(flatten)]
    fee: Fee,
}

impl Sell {
    fn run(self) -> Outcome {
        let mut wallet = self.folder.open()?;
        let transfer = wallet.sell(&self.name, &self.invoice, self.fee.fee_rate, now()?)?;
        sent_asset(&wallet, &transfer)
    }
}

#[derive(Args)]
pub struct ProofFile {
    #[command(flatten)]
    folder: Folder,
    /// The name without a domain, or a free name of this wallet
    name: String,
    /// JSON file for the proof
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

impl ProofFile {
    fn run(self) -> Outcome {
        let proof = self.folder.open()?.proof(&self.name, now()?)?;
        let json = proof.to_json()?;
        fs::write(&self.out, json)?;
        line(format_args!("wrote {} with {} signed texts", self.out.display(), proof.texts.len()))
    }
}
