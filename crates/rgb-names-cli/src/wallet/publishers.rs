//! `rgb-names wallet publishers`: the publishers of a wallet, which can change after its creation.
use std::error::Error;
use std::fs;

use clap::{Args, Subcommand};
use rgb_names_wallet::publisher::open;
use rgb_names_wallet::{PublisherStatus, Roots};

use super::{Folder, advance, line};
use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Print the publishers of the wallet and the roots that each one serves
    Show(Folder),
    /// Send the records of the wallet to one more publisher
    Add(Change),
    /// Do not use a publisher any more, also if it gives no answer
    Remove(Change),
}

#[derive(Args)]
pub struct Change {
    #[command(flatten)]
    folder: Folder,
    /// The address of the interface of the publisher, or a folder
    #[arg(value_name = "URL|FOLDER")]
    publisher: String,
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Show(folder) => folder.open()?.publishers().iter().try_for_each(status),
            Command::Add(Change { folder, publisher }) => {
                let mut wallet = folder.open()?;
                status(&wallet.add_publisher(&address(&publisher)?)?)?;
                advance(wallet).map(|_| ())
            }
            Command::Remove(Change { folder, publisher }) => {
                let mut wallet = folder.open()?;
                // a folder that is gone has only the text of the settings
                let publisher = address(&publisher).unwrap_or(publisher);
                wallet.remove_publisher(&publisher)?;
                line(format_args!(
                    "{publisher}: the wallet does not use this publisher any more, which can still show the last records \
                     that it has until they end"
                ))?;
                advance(wallet).map(|_| ())
            }
        }
    }
}

/// The text for the settings of a wallet, which does not depend on the present folder.
pub fn address(text: &str) -> Result<String, Box<dyn Error>> {
    if text.contains("://") {
        return Ok(open(text)?.address().to_owned());
    }
    let folder = fs::canonicalize(text).map_err(|e| format!("the publisher {text}: {e}"))?;
    Ok(folder.to_str().ok_or("the path of a publisher is no UTF-8")?.to_owned())
}

fn status(PublisherStatus { address, roots }: &PublisherStatus) -> Outcome {
    let what = match roots {
        Ok(Roots { paid: true, free: true }) => "it takes the readable names and the free names of this wallet".into(),
        Ok(Roots { paid: true, free: false }) => "it takes the readable names of this wallet, and no free name".into(),
        Ok(Roots { paid: false, free: true }) => {
            "it takes only free names, because it serves another root of readable names".into()
        }
        Ok(Roots { paid: false, free: false }) => "it serves another root, so it never keeps a record here".into(),
        Err(why) => why.to_string(),
    };
    line(format_args!("{address}: {what}"))
}
