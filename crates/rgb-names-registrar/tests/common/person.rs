//! A person with a real wallet on a made-up chain, and names whose tokens stand on the outputs of this wallet.
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use bitcoin::{OutPoint, Transaction, TxOut, Txid};
use rgb_lib::{BitcoinNetwork, TransferStatus};
use rgb_names::audit_log::Line;
use rgb_names::clock::now;
use rgb_names::root::ChainNet;
use rgb_names::spec::RULE_SET;
use rgb_names::token::Sale;
use rgb_names_chain::Limits;
use rgb_names_testkit::bitcoin_core::{Fault, TestCore};
use rgb_names_testkit::{NETWORK, entry, sale};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_wallet::rgb::Rgb;
use rgb_names_wallet::{CoreLogin, News, Settings, Wallet};
use rgbstd::ContractId;
use tempfile::TempDir;

use super::stand::{CONFIRMATIONS, Part, Payer, script};
use super::{FEE, Lab, pays, secret_file};

/// The value of each coin of a new wallet.
pub const COIN: u64 = 100_000;

pub struct Person {
    pub folder: TempDir,
    electrum: String,
    /// What is wrong with the Electrum server of the wallet.
    pub fault: Arc<Fault>,
}

impl Person {
    /// A wallet with four coins and five outputs for assets.
    pub fn new(core: &TestCore, root: ContractId, registrar: Option<String>, nameservers: Vec<String>) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let login = folder.path().join("login");
        secret_file(&login, "user:word");
        let fault = Arc::<Fault>::default();
        let electrum = core.electrum_with(fault.clone());
        let settings = Settings {
            root_id: root.to_byte_array(),
            network: ChainNet::BitcoinRegtest,
            electrum: electrum.clone(),
            trust_electrum: false,
            core: Some(CoreLogin { url: core.url.clone(), login }),
            registrar,
            chains: BTreeMap::new(),
            rgb_proxy: None,
            nameservers,
            domains: vec![],
            confirmation_depth: None,
        };
        let person = Person { folder, electrum, fault };
        Wallet::create(&person.path(), &settings, None).unwrap();
        let mut rgb = person.rgb();
        let get_coin = |rgb: &mut Rgb| core.pay(&[pays(&script(&rgb.address().unwrap()), COIN)]);
        get_coin(&mut rgb);
        assert_eq!(rgb.add_outputs(5, 3_000, false, 2).unwrap(), 5);
        for _ in 0..3 {
            get_coin(&mut rgb);
        }
        confirm(core);
        person
    }

    pub fn path(&self) -> PathBuf {
        self.folder.path().join("wallet")
    }

    /// The keys and assets of the wallet, which must not be open. With them the person does what the wallet refuses.
    pub fn rgb(&self) -> Rgb {
        let seed = fs::read_to_string(self.path().join("seed")).unwrap();
        Rgb::open(&self.path().join("rgb-lib"), BitcoinNetwork::Regtest, seed.trim(), &self.electrum).unwrap()
    }

    pub fn wallet(&self) -> Wallet {
        Wallet::open(&self.path(), Limits::default()).unwrap()
    }

    /// The wallet, which must not be open, gets the log as a file.
    pub fn learn_log(&self, lab: &Lab) {
        let (log, folder) = (lab.log(), self.path().join("logs"));
        let mut files = LogFiles::new(NETWORK, RULE_SET, log.id(), 2);
        files.add_log(&log.genesis).unwrap();
        for witness in &log.bundles {
            files.add(log.id(), witness).unwrap();
        }
        fs::create_dir_all(&folder).unwrap();
        files.save(&folder).unwrap();
    }
}

/// The waiting transactions get their confirmations.
pub fn confirm(core: &TestCore) {
    core.mine();
    core.mine_to(core.height() + CONFIRMATIONS - 1);
}

/// Each person gets each of these amounts on an output of its own. No wallet of them is open, and it works once.
pub fn give_units(core: &TestCore, payer: &mut Payer, to: &[&Person], amounts: &[u64]) {
    let mut wallets: Vec<_> = to.iter().map(|person| person.rgb()).collect();
    let mut invoices = vec![];
    for (n, rgb) in wallets.iter_mut().enumerate() {
        rgb.import_contract(payer.contract().as_ref()).unwrap();
        for units in amounts {
            let (invoice, receive) = rgb.sale_invoice(&payer.asset(), *units, 1, now()).unwrap();
            invoices.push((n, invoice, receive, *units));
        }
    }
    let parts = invoices.iter().map(|(_, invoice, _, units)| Part { invoice, units: *units, is_other: false });
    let gift = payer.send(&parts.collect::<Vec<_>>());
    for (n, _, receive, _) in &invoices {
        // one file can have the units for more than one invoice of a wallet
        if wallets[*n].status(*receive).unwrap() == Some(TransferStatus::WaitingCounterparty) {
            wallets[*n].take_transfer(gift.file.as_ref().unwrap(), *receive).unwrap();
        }
    }
    core.mine_these(std::slice::from_ref(&gift.transaction));
    confirm(core);
    for (n, _, receive, _) in &invoices {
        wallets[*n].refresh().unwrap();
        assert_eq!(wallets[*n].status(*receive).unwrap(), Some(TransferStatus::Settled));
    }
}

/// The person holds these names for so many blocks. Their entries are final. Gives the first coin of each token.
pub fn give_names(lab: &mut Lab, person: &Person, names: &[&str], blocks: u32) -> Vec<Sale> {
    let (coins, end) = (person.rgb().free_outputs(false).unwrap(), lab.core.height() + blocks);
    let first = |(first_coin, n)| Sale { first_coin, time: 1_700_000_000, random_number: n };
    let firsts: Vec<_> = coins.into_iter().zip(1..).map(first).take(names.len()).collect();
    let line = |(name, first): (&&str, &Sale)| Line::Sale { label: (*name).into(), first: *first, end };
    let mut lines: Vec<_> = names.iter().zip(&firsts).map(line).collect();
    // the entry behind an entry makes it final
    lines.push(sale("last", 99, end));
    for line in lines {
        let append = lab.append(&[entry(&[line])], &[], FEE);
        lab.take(append);
    }
    confirm(&lab.core);
    person.learn_log(lab);
    let mut wallet = person.wallet();
    names.iter().for_each(|name| wallet.accept(name, now()).unwrap());
    firsts
}

/// A transaction of the chain or of the mempool.
pub fn transaction(core: &TestCore, id: &Txid) -> Option<Transaction> {
    let block = core.place(id).map(|height| core.block(height).txdata).unwrap_or_default();
    block.into_iter().chain(core.waiting()).find(|tx| tx.compute_txid() == *id)
}

/// The outputs that a transaction spends.
pub fn spent(core: &TestCore, tx: &Transaction) -> Vec<TxOut> {
    let output = |coin: OutPoint| transaction(core, &coin.txid).unwrap().output[coin.vout as usize].clone();
    tx.input.iter().map(|input| output(input.previous_output)).collect()
}

/// The settled units of the wallet and those that no open transfer uses.
pub fn units(wallet: &Wallet) -> (u64, u64) {
    let assets = wallet.assets().unwrap();
    assets.iter().find(|asset| !asset.single).map_or((0, 0), |asset| (asset.settled, asset.spendable))
}

/// One step of the wallet. An error of one name stands in the news.
#[track_caller]
pub fn step(wallet: &mut Wallet) -> Vec<News> {
    wallet.advance(now()).unwrap().into_iter().map(|report| report.news).collect()
}
