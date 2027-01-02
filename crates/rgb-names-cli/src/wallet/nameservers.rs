//! `rgb-names wallet nameservers`: the nameservers of a wallet, which can change after its creation.
use std::error::Error;
use std::fs;

use clap::{Args, Subcommand};
use rgb_names_wallet::nameserver::open;
use rgb_names_wallet::{NameserverStatus, Roots};

use super::{Folder, advance, line};
use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Print the nameservers of the wallet and the roots that each one serves
    Show(Folder),
    /// Send the records of the wallet to one more nameserver, and the part of the log that it lacks
    Add(Change),
    /// Do not use a nameserver any more, also if it gives no answer
    Remove(Change),
}

#[derive(Args)]
pub struct Change {
    #[command(flatten)]
    folder: Folder,
    /// The address of the interface of the nameserver, or a folder
    #[arg(value_name = "URL|FOLDER")]
    nameserver: String,
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Show(folder) => folder.open()?.nameservers().iter().try_for_each(status),
            Command::Add(Change { folder, nameserver }) => {
                let mut wallet = folder.open()?;
                status(&wallet.add_nameserver(&address(&nameserver)?)?)?;
                advance(wallet).map(|_| ())
            }
            Command::Remove(Change { folder, nameserver }) => {
                let mut wallet = folder.open()?;
                // a folder that is gone has only the text of the settings
                let nameserver = address(&nameserver).unwrap_or(nameserver);
                wallet.remove_nameserver(&nameserver)?;
                line(format_args!(
                    "{nameserver}: the wallet does not use this nameserver any more, which can still show the last records \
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
    let folder = fs::canonicalize(text).map_err(|e| format!("the nameserver {text}: {e}"))?;
    Ok(folder.to_str().ok_or("the path of a nameserver is no UTF-8")?.to_owned())
}

fn status(NameserverStatus { address, roots }: &NameserverStatus) -> Outcome {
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
