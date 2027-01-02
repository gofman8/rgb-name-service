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
use rgb_names_resolver::logs::{FetchError, Filled};
use rgb_names_verify::log_files::{Lacking, LogFiles};
use rgb_names_verify::logs::Names;
use rgb_names_verify::readable::Logs;

use crate::error::WalletError;
use crate::order::{PaidFrom, Payment};
use crate::report::{Deed, News, Wait};
use crate::store::{Given, Settings};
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
        let unknown = asked.silent.iter().filter(|(_, why)| !matches!(why, FetchError::NoLog) && !why.is_for_good());
        let unknown = unknown.map(|(address, why)| (address.clone(), Err(plain(&why.to_string()))));
        let behind = asked.behind.into_iter().map(|(address, lacking)| (address, Ok(lacking)));
        self.behind = behind.chain(unknown).collect();
        let silent = asked.silent.iter().map(|(address, why)| plain(&format!("; {address}: {why}"))).collect();
        let missing = (asked.answers == 0).then_some(WalletError::NoAnswer { silent });
        Ok(Fresh { names, missing })
    }

    /// Gives each nameserver what it lacks of the log, once at each newest block. So one with a new database gets the log
    /// from the wallets when the registrar has gone.
    pub(crate) fn give_logs(&mut self, now: u64) -> Result<Vec<News>, WalletError> {
        if self.logs.log(self.logs.root()).is_none() {
            return Ok(vec![]);
        }
        // the work that needs the log tells why nobody can read it
        let Ok(tip) = self.tip(now) else { return Ok(vec![]) };
        let mut news = vec![];
        if self.state.given.as_ref().is_none_or(|given| given.at != tip.hash) {
            let Ok(names) = self.names(now) else { return Ok(vec![]) };
            let mut left = vec![];
            for (address, count, why) in self.fill_nameservers(names.tip, Instant::now() + UPLOADS) {
                if count > 0 {
                    news.push(News::Did(Deed::Filled { address: address.clone(), count }));
                }
                left.extend(why.map(|why| (address, why)));
            }
            self.change(|state| state.given = Some(Given { at: tip.hash, left }))?;
        }
        let left = self.state.given.iter().flat_map(|given| given.left.iter().cloned());
        news.extend(left.map(|(address, why)| News::Waits(Wait::Lacks { address, why })));
        Ok(news)
    }

    /// Gives the nameservers what they lacked at the last reading of the logs, and begins no upload after `end`. Tells for
    /// each address how many transactions were new, and why the nameserver may still lack some.
    fn fill_nameservers(&mut self, tip: u32, end: Instant) -> Vec<(String, usize, Option<String>)> {
        let client = client();
        let fill = |(address, lacking): (Address, Result<Lacking, String>)| {
            let (taken, left) = match lacking {
                Ok(lacking) => {
                    let Filled { taken, left } = client.fill(&address, &self.logs, &lacking, tip, end);
                    (taken, left.map(|why| plain(&why.to_string())))
                }
                Err(why) => (0, Some(why)),
            };
            (address.to_string(), taken, left)
        };
        std::mem::take(&mut self.behind).into_iter().map(fill).collect()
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
    use rgb_names_resolver::http::DOCUMENT;
    use rgb_names_resolver::logs::id_text;
    use rgb_names_testkit::TestNameserver;
    use rgb_names_testkit::nameserver::problem;
    use serde_json::json;

    use super::*;
    use crate::buy::tests::{Case, NOW, START, sold};

    /// The wallet says this at the next block.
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

        // a further call at the same block asks nobody
        *case.nameserver.files() = nothing.clone();
        let (log, mut news, mut asked) = (format!("/v1/logs/{}", id_text(whole.root())), vec![], vec![]);
        for path in ["/v1/root", &log] {
            case.nameserver.set(path, problem(503, "unknown"));
            news.push(next(&mut case));
            case.nameserver.honest();
            case.nameserver.requests();
            case = case.reopened();
            news.push(said(&mut case));
            asked.extend(case.nameserver.requests());
        }
        let why = "the nameserver answers with the status 503 (unknown)";
        let lacks = format!(
            "waits: the nameserver {address} may lack a part of the log, and the wallet asks it again at the next block: \
             {why}"
        );
        let expected = (vec![vec![lacks.clone()]; 4], vec![]);
        equal("REQ-146", "wallet-says-what-is-missing", (news, asked), expected, lacks);

        let given = next(&mut case);
        let gave = format!("gave the nameserver {address} the part of the log that it lacked: 2 transactions");
        let after = next(&mut case);
        let txs = |files: &LogFiles| files.log(files.root()).map(|log| log.txs().len());
        let found = (given, after, txs(&case.nameserver.files()));
        equal("REQ-146", "wallet-gives-at-the-next-block", found, (vec![gave.clone()], vec![], Some(2)), &gave);

        // a new address counts at once, and a nameserver that serves no log lacks nothing
        *case.nameserver.files() = nothing;
        let document = json!({ "interface": address, "root": id_text(whole.root()) });
        case.nameserver.set(DOCUMENT, (200, document.to_string().into_bytes()));
        case.wallet.remove_nameserver(&address).unwrap();
        case.wallet.add_nameserver(&address).unwrap();
        assert_eq!(said(&mut case), [gave]);
        case.nameserver.set("/v1/root", problem(404, "no-log"));
        assert!(next(&mut case).is_empty());
    }

    #[test]
    fn the_nameservers_share_the_time_for_the_uploads() {
        let mut case = Case::new(&sold(START + 50));
        case.wallet.names(NOW).unwrap();
        let whole = case.nameserver.files().clone();
        let nothing = || LogFiles::new(whole.network(), *whole.rule_set(), whole.root(), 1);
        *case.nameserver.files() = nothing();
        let other = TestNameserver::new(nothing(), 100);
        case.wallet.settings.nameservers.push(other.address.clone());
        let tip = case.wallet.fresh_names(NOW).unwrap().names.tip;
        let late = case.wallet.fill_nameservers(tip, Instant::now());
        let why = Some("the time for the uploads is over".to_owned());
        assert_eq!(late, [&case.nameserver, &other].map(|nameserver| (nameserver.address.clone(), 0, why.clone())));
    }
}
