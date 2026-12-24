//! `rgb-names wallet record`: the signed record with the invoice that everybody finds under a name.
use clap::{Args, Subcommand};
use rgb_names::clock::UnixTime;
use rgb_names_wallet::{PublishRequest, RecordStatus, Wallet};

use super::{Folder, advance, line, now, seconds};
use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Publish an invoice under a name; `advance` or `run` replaces it before it ends
    Publish(Publish),
    /// End every published record of a name
    Withdraw(Withdraw),
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Publish(publish) => publish.run(),
            Command::Withdraw(withdraw) => withdraw.run(),
        }
    }
}

#[derive(Args)]
struct Of {
    #[command(flatten)]
    folder: Folder,
    /// The name without a domain, or a free name of this wallet
    name: String,
    /// Sign also if a publisher has a number far above the last one of this wallet
    #[arg(long)]
    accept_jump: bool,
}

#[derive(Args)]
pub struct Publish {
    #[command(flatten)]
    of: Of,
    /// An asset that the wallet knows; without it the invoice is for any asset
    #[arg(long, value_name = "ID")]
    asset: Option<String>,
    /// Time until one invoice ends, at most 719 hours
    #[arg(long, value_name = "HOURS", default_value_t = 14 * 24)]
    hours: u64,
}

impl Publish {
    fn run(self) -> Outcome {
        let Of { folder, name, accept_jump } = &self.of;
        let (mut wallet, valid) = (folder.open()?, seconds(self.hours)?);
        let asset_id = self.asset.as_deref();
        wallet.publish(&PublishRequest { name, asset_id, valid, accept_jump: *accept_jump }, now()?)?;
        advance(folder, wallet).map(|_| ())
    }
}

#[derive(Args)]
pub struct Withdraw {
    #[command(flatten)]
    of: Of,
}

impl Withdraw {
    fn run(self) -> Outcome {
        let Of { folder, name, accept_jump } = &self.of;
        let mut wallet = folder.open()?;
        wallet.withdraw(name, *accept_jump, now()?)?;
        advance(folder, wallet).map(|_| ())
    }
}

/// Prints the state of each record of the wallet.
pub fn status(wallet: &Wallet) -> Outcome {
    for RecordStatus { name, signed, live, kept_by, missing, end } in wallet.records() {
        let state = match signed {
            Some((seq, expires)) if live => {
                format!("record {seq}, valid before the Unix time {}", UnixTime(expires.into()))
            }
            Some((seq, _)) => format!("withdrawn with the record {seq}"),
            None if live => "the record is not signed yet".into(),
            None => "no record".into(),
        };
        line(format_args!("{name}: {state}"))?;
        for (what, publishers) in [("kept by", kept_by), ("not yet at", missing)] {
            if signed.is_some() && !publishers.is_empty() {
                line(format_args!("{name}: {what} {}", publishers.join(", ")))?;
            }
        }
        if let Some(end) = end {
            line(format_args!("{name}: {end}"))?;
        }
    }
    Ok(())
}
