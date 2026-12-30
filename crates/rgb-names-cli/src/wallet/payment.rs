//! `rgb-names wallet payment`: the proof of a payment for a name, which a third person checks without a wallet.
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use rgb_names::audit_log::reader_depth;
use rgb_names::offer::Currency;
use rgb_names::root::ChainNet;
use rgb_names::spec::RULE_SET;
use rgb_names_nameserver::config::SourceConfig;
use rgb_names_nameserver::open_source;
use rgb_names_resolver::http::{Address, Client};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::Known;
use rgb_names_wallet::Way;
use rgb_names_wallet::payment_proof::{CONFIRMATIONS, MAX_FILE, PaymentCheck, PaymentProof, Promise, Proved, Renewal};
use rgb_names_wallet::rgb::check::{TransferCheck, asset_id};
use rgb_names_wallet::service::{Prices, Question, Reason, Service};

use super::{Folder, chain, line, now};
use crate::Outcome;
use crate::root::{hex32, network};

#[derive(Subcommand)]
pub enum Command {
    /// Write the signed offer and the payment of an order into a file, which proves the payment to a third person
    Proof(ProofFile),
    /// Check such a file: who promised what, that it is paid, and if the promised entry stands in the log. It needs no
    /// wallet
    Check(Check),
}

impl Command {
    pub fn run(self) -> Outcome {
        match self {
            Command::Proof(proof) => proof.run(),
            Command::Check(check) => check.run(),
        }
    }
}

#[derive(Args)]
pub struct ProofFile {
    #[command(flatten)]
    folder: Folder,
    /// The name of the order, without a domain
    name: String,
    /// Number of the order, as `status` prints it; without it the last accepted payment for the name counts
    #[arg(long, value_name = "NUMBER")]
    order: Option<u32>,
    /// JSON file for the proof
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
}

impl ProofFile {
    fn run(self) -> Outcome {
        let proof = self.folder.open()?.payment_proof(&self.name, self.order)?;
        fs::write(&self.out, serde_json::to_vec(&proof)?)?;
        line(format_args!("wrote {}, which proves the payment to everybody who has the log", self.out.display()))
    }
}

#[derive(Args)]
pub struct Check {
    /// The JSON file with the proof
    file: PathBuf,
    /// Contract ID of the root, which is the first log of the registrar
    #[arg(long, value_name = "HEX", value_parser = hex32)]
    root_id: [u8; 32],
    /// Network of the root
    #[arg(long, value_name = "NAME", value_parser = network)]
    network: ChainNet,
    /// Folder with the files of the log
    #[arg(long, value_name = "FOLDER", required_unless_present = "nameservers")]
    logs: Option<PathBuf>,
    /// Nameserver that gives the log; repeat it for each one
    #[arg(long = "nameserver", value_name = "URL", id = "nameservers")]
    nameservers: Vec<Address>,
    /// Electrum server
    #[arg(long, value_name = "HOST:PORT")]
    electrum: String,
    /// Trust the Electrum server that it hides no spend and no block
    #[arg(long)]
    trust_electrum: bool,
    /// RPC interface of an own Bitcoin Core, which then shows the chain instead of the Electrum server
    #[arg(long, value_name = "URL", requires = "core_login")]
    core: Option<String>,
    /// File with user:password for Bitcoin Core, such as its cookie file
    #[arg(long, value_name = "FILE", requires = "core")]
    core_login: Option<PathBuf>,
    /// Server of another chain on which an asset is locked, as CHAIN=URL; repeat it for each chain
    #[arg(long = "chain", value_name = "CHAIN=URL", value_parser = chain)]
    chains: Vec<(u64, String)>,
    /// Confirmations that an entry of the log needs before it counts for you. Without it 6, and on regtest the smallest
    /// number of the root
    #[arg(long, value_name = "NUMBER", value_parser = clap::value_parser!(u8).range(1..))]
    confirmations: Option<u8>,
    /// Address of the program of the registrar. The check asks it for the promised renewal, and orders nothing
    #[arg(long, value_name = "URL")]
    registrar: Option<Address>,
}

impl Check {
    fn run(self) -> Outcome {
        let mut json = vec![];
        File::open(&self.file)?.take(MAX_FILE).read_to_end(&mut json)?;
        let proof: PaymentProof = serde_json::from_slice(&json)?;
        let core = self.core.zip(self.core_login).map(|(url, login_file)| SourceConfig::Core { url, login_file });
        let electrum = || SourceConfig::Electrum { address: self.electrum.clone(), trusted: self.trust_electrum };
        let source = open_source(&core.unwrap_or_else(electrum), self.network)?;
        let depth = reader_depth(self.network, self.confirmations);
        let logs = match &self.logs {
            Some(folder) => LogFiles::load(self.network, RULE_SET, self.root_id.into(), depth, folder)?,
            None => LogFiles::new(self.network, RULE_SET, self.root_id.into(), depth),
        };
        let (client, known) = (Client::default(), Known::default());
        let asked = client.newest_logs(&self.nameservers, logs, &*source, None, &known, now()?)?;
        let transfers = TransferCheck {
            network: self.network.try_into().map_err(|_| "the network is not supported")?,
            electrum: self.electrum,
            chains: self.chains.into_iter().collect(),
            confirmations: CONFIRMATIONS,
        };
        let by = PaymentCheck { source: &*source, logs: &asked.files, transfers };
        let proved = proof.check(&by, now()?)?;
        print(&proved)?;
        match (&proved.renewal, self.registrar) {
            (Some(renewal), Some(registrar)) => ask(&proved, renewal, registrar),
            _ => Ok(()),
        }
    }
}

/// Asks the registrar for the price of the promised renewal and says if it keeps its promise.
fn ask(proved: &Proved, Renewal { promised, from, tip }: &Renewal, registrar: Address) -> Outcome {
    if from.is_none_or(|from| from > *tip) {
        return Ok(());
    }
    let (offer, term) = (&proved.offer, promised.promise.term);
    let question = Question { root: &offer.root, name: &offer.label, term };
    let said = match Service::new(registrar).price(question, Way::Renewal) {
        Err(why) => return line(format_args!("registrar: no clear answer: {why}")),
        Ok(Err(why)) => Err(why),
        Ok(Ok(Prices { amounts, .. })) => {
            let amount = amounts.get(&promised.currency.to_string()).and_then(|amount| amount.parse().ok());
            amount.ok_or(Reason::from("currency".to_owned()))
        }
    };
    match (promised.broken_by(&said), said) {
        (Some(why), _) => line(format_args!("registrar: breaks its promise to renew: {why}")),
        (None, Ok(price)) => line(format_args!("registrar: keeps its promise to renew: it asks {price}")),
        (None, Err(why)) => line(format_args!("registrar: renews nothing at this time: it says {why}")),
    }
}

fn print(proved: &Proved) -> Outcome {
    let Proved { offer, key, key_until, txid, height, confirmations, promise, renewal } = proved;
    line(format_args!(
        "promise: the registrar gives the name {} to the token {} up to height {}, for {}",
        offer.label,
        asset_id(&offer.token),
        offer.end,
        match &offer.currency {
            Currency::Bitcoin => format!("{} sat", offer.amount),
            Currency::Asset(id) => format!("{} units of {}", offer.amount, asset_id(id)),
        }
    ))?;
    let until = key_until.map(|height| format!(" up to height {height}")).unwrap_or_default();
    line(format_args!("signed by: the offer key of the log from height {}{until}", key.from))?;
    let last = offer.pay_until;
    let in_time = if *height <= last { "in time" } else { "too late" };
    line(format_args!(
        "payment: {txid} in block {height} with {confirmations} confirmations, which is {in_time}: the last payment \
         block is {last}"
    ))?;
    let until = offer.append_until;
    match promise {
        Promise::Kept(txid) => line(format_args!("entry: stands in the log with the append {txid}")),
        Promise::Late(txid) => line(format_args!(
            "entry: stands in the log with the append {txid}, which is later than the last append block {until}"
        )),
        Promise::Waiting => line("entry: waits for the confirmation depth"),
        Promise::Open => line(format_args!("entry: not in the log, and the registrar has time up to block {until}")),
        Promise::Missing => line(format_args!(
            "entry: missing after the last append block {until}. This does not show if the registrar paid the money \
             back, or if the first coin of the token was spent"
        )),
        Promise::NotProven => line(format_args!(
            "entry: not proven: this copy of the log can be an old one, and it does not go on behind the last append \
             block {until}"
        )),
    }?;
    let Some(Renewal { promised, from, tip }) = renewal else { return Ok(()) };
    let state = match from {
        None => "does not count any more".to_owned(),
        Some(from) if from > tip => format!("counts from height {from}, because the log allows no longer term before"),
        Some(_) => "counts now".to_owned(),
    };
    line(format_args!("renewal: the registrar promises {promised}, which {state}"))
}
