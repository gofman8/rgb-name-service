//! The logs of the root in the wallet folder, and the names that they show.
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
use rgb_names::audit_log::file;
use rgb_names::label;
use rgb_names::spec::RULE_SET;
use rgb_names_resolver::http::{Address, Client, plain};
use rgb_names_verify::log_files::LogFiles;
use rgb_names_verify::logs::Names;
use rgb_names_verify::readable::Logs;

use crate::error::WalletError;
use crate::order::{PaidFrom, Payment};
use crate::store::Settings;
use crate::wallet::{ONLY_OWNER, Wallet};

/// A payment for a name needs the log from so many nameservers.
pub const NAMESERVERS: usize = 2;
/// The folder with the logs.
const LOGS: &str = "logs";
/// The time for the start of an answer. The wallet is closed for other programs meanwhile.
const ANSWER: Duration = Duration::from_secs(20);
/// The confirmation depth of a payment in bitcoin while the wallet has no log, which has the depth of its root.
const DEPTH: u64 = 6;

/// The names by the best copy of the logs at the newest block.
pub(crate) struct Fresh {
    pub names: Arc<Names>,
    /// Why too few nameservers answered for a payment.
    pub missing: Option<WalletError>,
}

/// Opens the logs in the wallet folder and makes their folder if there is none.
pub(crate) fn open(folder: &Path, settings: &Settings) -> Result<LogFiles, WalletError> {
    let folder = folder.join(LOGS);
    let file = |error: std::io::Error| WalletError::File { path: folder.clone(), error: error.to_string() };
    DirBuilder::new().recursive(true).mode(ONLY_OWNER).create(&folder).map_err(file)?;
    let logs = LogFiles::load(settings.network, RULE_SET, settings.root_id.into(), settings.depth(), &folder);
    logs.map_err(|e| WalletError::File { path: folder.clone(), error: e.to_string() })
}

impl Wallet {
    /// The names at the newest block. The wallet asks the nameservers once for each block.
    pub(crate) fn names(&mut self, now: u64) -> Result<Arc<Names>, WalletError> {
        let tip = self.tip(now)?.hash;
        match &self.names {
            Some((at, names)) if *at == tip => Ok(names.clone()),
            _ => Ok(self.fresh_names(now)?.names),
        }
    }

    /// Asks each nameserver for the logs and keeps the best copy.
    pub(crate) fn fresh_names(&mut self, now: u64) -> Result<Fresh, WalletError> {
        let nameservers = self.log_servers();
        if nameservers.is_empty() && self.logs.log(self.logs.root()).is_none() {
            return Err(WalletError::NoLogs);
        }
        let source = self.source()?;
        let tip = source.tip(now).map(|tip| tip.hash);
        let client = Client::default().answers_in(ANSWER);
        let asked = client.newest_logs(&nameservers, self.logs.clone(), &*source, None, &self.known, now);
        let asked = asked.map_err(|e| WalletError::Logs(plain(&e.to_string())))?;
        if !asked.is_own {
            let folder = self.folder.join(LOGS);
            let saved = asked.files.save(&folder);
            saved.map_err(|e| WalletError::File { path: folder, error: e.to_string() })?;
            self.logs = asked.files;
        }
        let names = Arc::new(asked.names);
        self.names = tip.ok().map(|tip| (tip, names.clone()));
        let silent = asked.silent.iter().map(|(address, why)| plain(&format!("; {address}: {why}"))).collect();
        let missing = asked.answers < NAMESERVERS;
        let missing = missing.then_some(WalletError::FewLogs { answers: asked.answers, silent });
        Ok(Fresh { names, missing })
    }

    /// The nameservers of the settings that have an address. A folder has no log.
    fn log_servers(&self) -> Vec<Address> {
        // the settings check the form of an address
        self.settings
            .nameservers
            .iter()
            .filter(|text| text.contains("://"))
            .filter_map(|text| text.parse().ok())
            .collect()
    }

    /// Gives the nameservers an append with the payment of an order, if the registrar shows it to nobody. A nameserver takes
    /// it from anybody.
    pub(crate) fn show_append(&mut self, names: &Names, payment: &Payment) -> Result<(), WalletError> {
        let (Some(log), PaidFrom::Append { part, .. }) = (names.log, &payment.paid_from) else { return Ok(()) };
        let part = STANDARD.decode(part).map_err(|_| WalletError::Psbt)?;
        let mut part = file::load(&part, file::MAX_FILE)?;
        // the order file has the append without the signature of the registrar
        part.bundles.iter_mut().for_each(|append| append.tx = payment.transaction.clone());
        let part = file::save(&part)?;
        let client = Client::default().answers_in(ANSWER);
        for address in self.log_servers() {
            if client.add_log_part(&address, log, &part).is_ok() {
                self.names = None;
            }
        }
        Ok(())
    }

    /// The logs as the checks of a readable name take them.
    pub(crate) fn logs(&self) -> Logs<'_> {
        let (network, root, rule_set) = (self.logs.network(), self.logs.root(), self.logs.rule_set());
        Logs { network, root, rule_set, copy: self.logs.copy(), known: &self.known }
    }

    /// The confirmation depth of the wallet.
    pub(crate) fn confirmations(&self) -> u64 {
        self.logs.log(self.logs.root()).map_or(DEPTH, |log| self.logs.copy().depth(log.rules()).into())
    }
}

/// Checks the form of a readable name by the rules of its root.
pub(crate) fn check_label(label: &str, names: &Names) -> Result<(), WalletError> {
    Ok(label::check(label, names.rules.smallest_label, names.rules.largest_label)?)
}
