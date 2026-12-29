//! `rgb-names wallet name`: the purchase of a name from another wallet, its sale and its proof.
use std::fs::{self, File};
use std::io::{Read, Write, stderr};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use rgb_names::offer::Currency;
use rgb_names_wallet::payment_proof::MAX_FILE;
use rgb_names_wallet::report::unit;
use rgb_names_wallet::{AskRequest, BuyRequest, NamePayment, PaymentFile, PurchaseRequest, SaleFile, TokenInvoice};

use super::{Fee, Folder, advance, currency, line, now, seconds, sent_asset, stage};
use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Ask a price for an own name: write a file for the buyer. The name moves only when you sign the payment
    Offer(Offer),
    /// Check the name in the file of its seller, and write the payment for the seller to sign. Until then nothing moves
    Buy(Buy),
    /// Check the payment for an own name, sign and send it: one transaction moves the name and its price
    Sign(Sign),
    /// Print an invoice for the token of a name of another wallet, and for no other asset. The holder answers with `sell`
    Invoice(Invoice),
    /// Take the token of a bought or received name and check the name again
    Accept(Accept),
    /// Send the token of an own name to an invoice, without a price; the transaction follows with `advance` or `run`
    Sell(Sell),
    /// Write the proof that this wallet holds a name, with its signed texts, for a nameserver or a verifier
    Proof(ProofFile),
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Offer(offer) => offer.run(),
            Command::Buy(buy) => buy.run(),
            Command::Sign(sign) => sign.run(),
            Command::Invoice(invoice) => invoice.run(),
            Command::Accept(accept) => accept.run(),
            Command::Sell(sell) => sell.run(),
            Command::Proof(proof) => proof.run(),
        }
    }
}

/// The content of a file from somebody else, up to a limit.
fn read(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut json = vec![];
    File::open(path)?.take(MAX_FILE).read_to_end(&mut json)?;
    Ok(json)
}

#[derive(Args)]
pub struct Offer {
    #[command(flatten)]
    folder: Folder,
    /// The name to sell, without a domain
    name: String,
    /// The price, in satoshis or in the smallest unit of the asset. The buyer pays the network fee
    #[arg(long, value_name = "AMOUNT")]
    price: u64,
    /// Currency of the price: bitcoin or the contract ID of an asset
    #[arg(long, value_name = "bitcoin|ID", value_parser = currency)]
    currency: Currency,
    /// Blocks in which the wallet signs a payment of this price
    #[arg(long, value_name = "NUMBER", default_value_t = 144)]
    blocks: u32,
    /// JSON file for the buyer
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

impl Offer {
    fn run(self) -> Outcome {
        let request = AskRequest { currency: self.currency, amount: self.price, blocks: self.blocks };
        let file = self.folder.open()?.offer_name(&self.name, &request, now()?)?;
        fs::write(&self.out, serde_json::to_vec(&file)?)?;
        let (price, unit) = (self.price, unit(&file.currency));
        line(format_args!("{}: wrote {} with the price {price} {unit}", self.name, self.out.display()))?;
        line(format_args!("{}: the wallet signs its payment before block {}", self.name, file.until))
    }
}

#[derive(Args)]
pub struct Buy {
    #[command(flatten)]
    folder: Folder,
    /// The JSON file of the seller
    file: PathBuf,
    /// Pay no more than this amount, in satoshis or in the smallest unit of the asset. The network fee comes on top
    #[arg(long, value_name = "AMOUNT")]
    at_most: u64,
    /// Pay only in this currency: bitcoin or the contract ID of an asset
    #[arg(long, value_name = "bitcoin|ID", value_parser = currency)]
    currency: Currency,
    #[command(flatten)]
    fee: Fee,
    /// JSON file for the seller
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

impl Buy {
    fn run(self) -> Outcome {
        let file: SaleFile = serde_json::from_slice(&read(&self.file)?)?;
        let mut wallet = self.folder.open()?;
        let request = BuyRequest { currency: self.currency, at_most: self.at_most, fee_rate: self.fee.fee_rate };
        let NamePayment { file: payment, end, until } = wallet.buy_name(&file, &request, now()?)?;
        fs::write(&self.out, serde_json::to_vec(&payment)?)?;
        let left = u64::from(end).saturating_sub(wallet.tip(now()?)?.height);
        let (name, price, unit) = (&file.name, &file.amount, unit(&file.currency));
        line(format_args!("{name}: the seller has the name until height {end}, which is {left} blocks away"))?;
        line(format_args!("{name}: wrote {} with the payment of {price} {unit}", self.out.display()))?;
        line(format_args!("{name}: nothing moves until the seller signs it, before block {until}"))
    }
}

#[derive(Args)]
pub struct Sign {
    #[command(flatten)]
    folder: Folder,
    /// The JSON file of the buyer
    file: PathBuf,
}

impl Sign {
    fn run(self) -> Outcome {
        let file: PaymentFile = serde_json::from_slice(&read(&self.file)?)?;
        let mut wallet = self.folder.open()?;
        let sold = wallet.sign_sale(&file, now()?)?;
        sent_asset(&wallet, &sold)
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
        let TokenInvoice { token, end, is_final, invoice } = wallet.token_invoice(&self.name, &request, now()?)?;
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
    /// The name to send, without a domain
    name: String,
    /// Invoice of the other wallet, which names the token of the name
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
