//! The logs of the root in the wallet folder, and the names that they show.
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
use crate::report::{Deed, News, Wait};
use crate::store::Settings;
use crate::wallet::{ONLY_OWNER, Wallet};

/// The folder with the logs.
const LOGS: &str = "logs";
/// The time for the start of an answer. The wallet is closed for other programs meanwhile.
const ANSWER: Duration = Duration::from_secs(20);
/// Behind this time the wallet begins no more upload of a part of the log before the next block.
const UPLOADS: Duration = Duration::from_secs(30);
/// The confirmation depth of a payment in bitcoin while the wallet has no log, which has the depth of its root.
const DEPTH: u64 = 6;

/// The names by the best copy of the logs at the newest block.
pub(crate) struct Fresh {
    pub names: Arc<Names>,
    /// Why no nameserver gave the log. A payment for a name waits for one, because the own copy can be old.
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

fn client() -> Client {
    Client::default().answers_in(ANSWER)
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
        let asked = client().newest_logs(&nameservers, self.logs.clone(), &*source, None, &self.known, now);
        let asked = asked.map_err(|e| WalletError::Logs(plain(&e.to_string())))?;
        if !asked.is_own {
            let folder = self.folder.join(LOGS);
            let saved = asked.files.save(&folder);
            saved.map_err(|e| WalletError::File { path: folder, error: e.to_string() })?;
            self.logs = asked.files;
        }
        let names = Arc::new(asked.names);
        self.names = tip.ok().map(|tip| (tip, names.clone()));
        self.behind = asked.behind;
        let silent = asked.silent.iter().map(|(address, why)| plain(&format!("; {address}: {why}"))).collect();
        let missing = (asked.answers == 0).then_some(WalletError::NoAnswer { silent });
        Ok(Fresh { names, missing })
    }

    /// Gives each nameserver what it lacks of the log. So one with a new database gets the log from the wallets when the
    /// registrar has gone.
    pub(crate) fn give_logs(&mut self, now: u64) -> Result<Vec<News>, WalletError> {
        if self.logs.log(self.logs.root()).is_none() {
            return Ok(vec![]);
        }
        // the work that needs the log tells why nobody can read it
        let Ok(names) = self.names(now) else { return Ok(vec![]) };
        let (client, end, mut news) = (client(), Instant::now() + UPLOADS, vec![]);
        for (address, lacking) in std::mem::take(&mut self.behind) {
            let filled = client.fill(&address, &self.logs, &lacking, names.tip, end);
            let address = address.to_string();
            if filled.taken > 0 {
                news.push(News::Did(Deed::Filled { address: address.clone(), count: filled.taken }));
            }
            news.extend(filled.left.map(|why| News::Waits(Wait::Lacks { address, why: plain(&why.to_string()) })));
        }
        Ok(news)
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
        let (part, client) = (file::save(&part)?, client());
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

#[cfg(test)]
mod tests {
    use rgb_names_check::equal;
    use rgb_names_resolver::logs::id_text;
    use rgb_names_testkit::nameserver::problem;

    use super::*;
    use crate::buy::tests::{Case, NOW, START, sold};

    /// The wallet says this about the log of the nameserver at the next block.
    fn next(case: &mut Case) -> Vec<String> {
        case.source.chain.lock().unwrap().mine();
        said(case)
    }

    fn said(case: &mut Case) -> Vec<String> {
        case.wallet.advance(NOW).unwrap().iter().map(|report| report.news.to_string()).collect()
    }

    #[test]
    fn a_nameserver_without_the_log_gets_it_from_the_wallet() {
        let mut case = Case::new(&sold(START + 50));
        let (whole, address) = (case.nameserver.files().clone(), case.nameserver.address.clone());
        let nothing = LogFiles::new(whole.network(), *whole.rule_set(), whole.root(), 1);
        // a wallet that never needed the log asks nobody for it
        assert!(next(&mut case).is_empty() && case.nameserver.requests().is_empty());
        case.wallet.names(NOW).unwrap();
        assert!(next(&mut case).is_empty());

        *case.nameserver.files() = nothing;
        // the wallet has asked at this block
        assert!(said(&mut case).is_empty() && case.nameserver.files().chain().is_empty());
        let log = format!("/v1/logs/{}", id_text(whole.root()));
        case.nameserver.set(&log, problem(503, "unknown"));
        let refused = next(&mut case);
        case.nameserver.honest();
        let again = said(&mut case);
        let why = "the nameserver answers with the status 503 (unknown)";
        let lacks = format!(
            "waits: the nameserver {address} still lacks a part of the log, and the wallet goes on at the next block: {why}"
        );
        equal("REQ-146", "wallet-says-what-is-missing", (refused, again), (vec![lacks.clone()], vec![]), lacks);

        let given = next(&mut case);
        let gave = format!("gave the nameserver {address} the part of the log that it lacked: 2 transactions");
        let after = next(&mut case);
        let txs = |files: &LogFiles| files.log(files.root()).map(|log| log.txs().len());
        let found = (given, after, txs(&case.nameserver.files()));
        equal("REQ-146", "wallet-gives-at-the-next-block", found, (vec![gave.clone()], vec![], Some(2)), gave);
    }
}
