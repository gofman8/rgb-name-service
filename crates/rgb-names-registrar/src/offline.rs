//! What the offline keys do: a link to the next log, or a move of the link right. The registrar writes a request, the
//! offline program shows it in words and signs it, and the registrar sends it with two signatures.
use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names::audit_log::file::{self, FileError, MAX_FILE};
use rgb_names::audit_log::schema::{LINK, MOVE};
use rgb_names::audit_log::writer::{WriteError, link, move_link};
use rgb_names::audit_log::{Append, Line, Link, Log, LogKeys, read_entry, reader_depth};
use rgb_names::spec::RULE_SET;
use rgb_names_chain::SourceError;
use rgb_names_resolver::logs::id_text;
use rgb_names_verify::log_files::{LogFiles, LogFilesError, OtherForm};
use rgbstd::containers::WitnessBundle;
use rgbstd::{ChainNet, ContractId, Genesis, TransitionType};
use serde::{Deserialize, Serialize};

use crate::fees::{DUST, Waiting};
use crate::journal::{Built, Origin, OwnLog};
use crate::keys::{KeyError, OwnKey, Way, complete, has_same_offline_keys, signed_size};
use crate::network::{End, NetworkError, Trouble, View};
use crate::node;
use crate::sales::{LogState, NoSales};
use crate::settings::{KeysForm, OfflineForm, SETTINGS, SettingsError, network_of, read, read_secret, root_of};
use crate::signer::with_value;
use crate::writer::{FULL, Step, Writer, WriterError, hold};

/// A request to the offline keys. The offline program has no node, so it holds everything that the person sees.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestForm {
    /// The files of the logs in Base64, in the order of the links. The link or the move is the last operation of the
    /// last one.
    pub logs: Vec<String>,
    /// The transactions that spent a log coin and that no log shows.
    pub others: Vec<OtherForm>,
    /// The file of the next log, for a link.
    pub next: Option<String>,
    /// The transactions that made the two coins of the next log, in hexadecimal digits.
    pub coins: Vec<String>,
    /// The public keys of the last log.
    pub keys: KeysForm,
    /// The public keys of the next log, for a link.
    pub next_keys: Option<KeysForm>,
    /// The outputs that the transaction spends, in the order of its inputs.
    pub spent: Vec<TxOut>,
    /// The newest block of the registrar.
    pub height: u32,
}

/// The signatures of one offline key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignaturesForm {
    /// The transaction that they sign.
    pub tx: Txid,
    pub signatures: Vec<Signature>,
}

/// Why the offline program signs nothing, or the registrar makes no request.
#[derive(Debug, thiserror::Error)]
pub enum OfflineError {
    #[error(transparent)]
    Writer(#[from] WriterError),
    #[error(transparent)]
    Settings(#[from] SettingsError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    File(#[from] FileError),
    #[error("RGB refuses the log: {0}")]
    Log(#[from] LogFilesError),
    #[error(transparent)]
    Build(#[from] WriteError),
    #[error("the request has a wrong form")]
    Form,
    #[error("the first log is not the root of this program")]
    OtherRoot,
    #[error("the offline keys sign only a link or a move")]
    OtherOperation,
    #[error("the transaction is not the one that this program builds")]
    OtherTransaction,
    #[error("the keys of the request do not belong to the address of the log")]
    OtherKeys,
    #[error("the file of the next log is missing")]
    NoNextLog,
    #[error("no next log lies ready behind this one: make it with `new-log --after {0}`")]
    NothingReady(String),
    #[error("the next log has other rules than this one")]
    OtherRules,
    #[error("the next log was made to follow another log than this one")]
    OtherLogBefore,
    #[error("the next log has the same log address")]
    SameAddress,
    #[error("the money goes to another address than the one of the next log")]
    OtherAddress,
    #[error("no transaction of the request makes the {0} coin of the next log")]
    NoCoin(&'static str),
    #[error("the {0} coin of the next log is not at its address")]
    CoinElsewhere(&'static str),
    #[error("the keys of the request do not belong to the address of the next log")]
    OtherNextKeys,
    #[error("the next log has other offline keys than this one, and nobody asked for new ones")]
    OtherOfflineKeys,
    #[error("the operation spends other coins than it has to")]
    OtherCoins,
    #[error("the outputs hold more than the inputs")]
    MoreThanInputs,
    #[error("the log has ended: {0}")]
    Ended(Trouble),
    #[error("the link {0} waits for its first block, and only the same link with a higher fee can take its place")]
    OtherLink(Txid),
    #[error(
        "the append {0} holds a payment and has no block, so its payer can still end a link. The next append with a block \
         ends this, and --at-once does not wait for it"
    )]
    Paid(Txid),
    #[error("the request holds the transaction {found}, and the person has read {read}")]
    NotRead { found: Txid, read: Txid },
    #[error("the coins hold {} sat, too little for the fee of {fee} sat", coins.to_sat())]
    NoMoney { coins: Amount, fee: u64 },
    #[error("the signatures belong to another transaction")]
    OtherSignatures,
    #[error("the node refuses the transaction: {0}")]
    Refused(String),
}

impl From<NetworkError> for OfflineError {
    fn from(e: NetworkError) -> Self {
        OfflineError::Writer(e.into())
    }
}

impl From<SourceError> for OfflineError {
    fn from(e: SourceError) -> Self {
        OfflineError::Writer(e.into())
    }
}

/// A request that the registrar wrote, with what the person has to know.
#[derive(Clone, Debug)]
pub struct Made {
    pub request: RequestForm,
    pub tx: Txid,
    pub fee: u64,
    /// So much is missing in the link coin of the next log.
    pub missing: Amount,
    /// What the offline program will show.
    pub text: String,
}

/// What an operation of the offline keys needs from the registrar.
struct Parts {
    /// The logs without the operation.
    files: LogFiles,
    log: ContractId,
    keys: LogKeys,
    spent: Vec<TxOut>,
    next: Option<OwnLog>,
}

/// What a link spends, and where it leads.
struct LinkParts {
    next: OwnLog,
    takes_append_right: bool,
    /// The link coin, and the log coin that it takes or drops.
    inputs: Vec<OutPoint>,
    spent: Vec<TxOut>,
}

impl Writer {
    /// Says in one sentence what happened to the last log coin.
    pub fn explain(&mut self) -> Result<String, WriterError> {
        let _held = hold(&self.folder)?;
        let (view, _) = self.look()?;
        let log = id_text(view.log);
        if let LogState::Ended(why) = &self.board().status().state {
            return Ok(format!("the log {log} has ended: {why}"));
        }
        if let Some(lost) = view.lost {
            return Ok(format!(
                "the offline keys have signed the operation {lost} of the log {log}, and it is not in the network"
            ));
        }
        Ok(match view.end {
            End::Open { .. } if self.room(view.log) == 0 => format!("the log {log} is open, but {FULL}"),
            End::Open { coin, value } => format!(
                "the log {log} is open: nothing spends its last log coin {coin}, and its {} sat pay for more appends: {}",
                value.to_sat(),
                self.board().status().can_pay
            ),
            End::Link(link) => format!("the link {link} of the log {log} waits for its first block"),
            End::Trouble(trouble) => format!("ALARM in the log {log}: {trouble}"),
        })
    }

    /// Makes the request for a move of the link right to a new coin of the link address.
    pub fn make_move(&mut self, fee: Option<u64>) -> Result<Made, OfflineError> {
        let _held = hold(&self.folder)?;
        let (view, _) = self.look()?;
        let (keys, log) = (self.network.log(view.log)?.keys, view.log);
        let address = keys.link_address();
        let spent = vec![self.output(view.link_coin)?];
        let files = self.network.files.clone();
        let file = files.log(log).ok_or(OfflineError::Form)?;
        let make = |value| move_link(file, &[], &address, value);
        let (witness, fee) = self.pay(&spent, &address, &[view.link_coin], fee, &make)?;
        self.made(&view, Parts { files, log, keys, spent, next: None }, witness, fee, Amount::ZERO)
    }

    /// Makes the request for a link to the newest log that is ready, or for the same link as the waiting one with
    /// another fee. `at_once`: the person does not wait for a payment that can still end the link.
    pub fn make_link(&mut self, fee: Option<u64>, at_once: bool) -> Result<Made, OfflineError> {
        let _held = hold(&self.folder)?;
        let (view, _) = self.look()?;
        self.check_payments(&view, at_once)?;
        let LinkParts { next, takes_append_right, inputs, spent } = match view.end {
            End::Link(old) => self.same_link(&view, old)?,
            _ => self.new_link(&view)?,
        };
        let (own, mut files) = (self.network.log(view.log)?.clone(), self.network.files.clone());
        if let Some(waiting) = files.log(view.log).and_then(Log::link).copied() {
            files.cut(view.log, waiting.at);
        }
        let file = files.log(view.log).ok_or(OfflineError::Form)?;
        let address = next.keys.log_address();
        let coins = inputs.get(1..).unwrap_or_default();
        let make = |value| link(file, next.id(), takes_append_right, coins, &address, value);
        let (witness, fee) = self.pay(&spent, &own.keys.link_address(), &inputs, fee, &make)?;
        // the link coin of the next log holds as much as the log coin when it has taken the money of this log
        let [(_, log_coin), (_, link_coin)] = &next.coins;
        let needed = log_coin.value + spent.iter().map(|output| output.value).sum();
        let missing = needed.checked_sub(link_coin.value).unwrap_or(Amount::ZERO);
        self.made(&view, Parts { files, log: view.log, keys: own.keys, spent, next: Some(next) }, witness, fee, missing)
    }

    /// The parts of the waiting link.
    fn same_link(&self, view: &View, old: Txid) -> Result<LinkParts, OfflineError> {
        let linked = self.network.files.log(view.log).and_then(Log::link).ok_or(OfflineError::NoNextLog)?;
        let old = self.network.journal.operation(&old).ok_or(WriterError::NoOperation(old))?;
        Ok(LinkParts {
            next: self.network.log(linked.next_log)?.clone(),
            takes_append_right: linked.takes.is_some(),
            inputs: old.tx().input.iter().map(|input| input.previous_output).collect(),
            spent: old.spent.clone(),
        })
    }

    /// A payer can end a link. Somebody who has spent the log coin is worse than that, so then nobody waits.
    fn check_payments(&self, view: &View, at_once: bool) -> Result<(), OfflineError> {
        let End::Open { coin, .. } = view.end else { return Ok(()) };
        match self.network.open_payment(view.last, coin).map_err(OfflineError::from)? {
            Some(paid) if !at_once => Err(OfflineError::Paid(paid)),
            _ => Ok(()),
        }
    }

    /// The form of a new link follows from the last log coin.
    fn new_link(&self, view: &View) -> Result<LinkParts, OfflineError> {
        let used = self.network.files.chain();
        let fits = |log: &&OwnLog| !used.contains(&log.id()) && log.follows(Some(view.log));
        let next = self.network.journal.logs.iter().rfind(fits);
        let next = next.ok_or_else(|| OfflineError::NothingReady(id_text(view.log)))?.clone();
        let first = self.network.log(view.log)?.coins[0].0;
        let last = view.last.map_or(first, |last| OutPoint::new(last, 1));
        let (takes_append_right, coins) = match view.end {
            End::Open { .. } | End::Trouble(Trouble::Waiting { .. } | Trouble::LinkCoin { height: None, .. }) => {
                (true, vec![last])
            }
            End::Trouble(Trouble::Payment { .. }) => (false, vec![]),
            End::Trouble(Trouble::Unreadable { tx }) => (false, vec![OutPoint::new(tx, 1)]),
            End::Trouble(trouble) => return Err(OfflineError::Ended(trouble)),
            End::Link(link) => return Err(OfflineError::OtherLink(link)),
        };
        let inputs = [&[view.link_coin], &coins[..]].concat();
        let spent = inputs.iter().map(|coin| self.output(*coin)).collect::<Result<_, _>>()?;
        Ok(LinkParts { next, takes_append_right, inputs, spent })
    }

    /// An output that the operation spends. It can be spent already by a transaction that the operation replaces.
    fn output(&self, coin: OutPoint) -> Result<TxOut, OfflineError> {
        let node = &self.network.node;
        if let Some(found) = node::coin(node, coin, false)? {
            return Ok(found.output);
        }
        // the transaction waits, so the program made it or the node has it
        let own = self.network.journal.operation(&coin.txid).map(|built| built.tx().clone());
        let tx = match own {
            Some(tx) => Some(tx),
            None => rgb_names_chain::Source::transaction(node, &coin.txid)?,
        };
        let output = tx.and_then(|tx| tx.output.get(usize::try_from(coin.vout).ok()?).cloned());
        output.ok_or(OfflineError::Writer(NetworkError::NoCoin(coin).into()))
    }

    /// Builds the operation with the fee of the person, or the lowest one that takes the place of the waiting
    /// transactions on its coins and pays the rate of the settings for the longest line in front of it.
    fn pay(
        &self,
        spent: &[TxOut],
        link_address: &ScriptBuf,
        inputs: &[OutPoint],
        fee: Option<u64>,
        make: &dyn Fn(Amount) -> Result<WitnessBundle, WriteError>,
    ) -> Result<(WitnessBundle, u64), OfflineError> {
        let sum: Amount = spent.iter().map(|output| output.value).sum();
        let size = signed_size(&make(sum)?.tx, spent, link_address);
        let node = &self.network.node;
        let lines = inputs.iter().filter_map(|coin| node::entry(node, coin.txid).transpose());
        let lines = lines.map(|entry| Ok(entry?.line)).collect::<Result<Vec<_>, SourceError>>()?;
        let own = lines.iter().map(|line| line.fee(size, self.form.fee_rate));
        let lowest = own.fold(Waiting::default().fee(size, self.form.fee_rate), u64::max);
        let fee = fee.unwrap_or(lowest.max(node::rivals(node, inputs)?.fee(&lines, size)));
        let rest = sum.checked_sub(Amount::from_sat(fee)).filter(|rest| rest.to_sat() >= DUST);
        Ok((make(rest.ok_or(OfflineError::NoMoney { coins: sum, fee })?)?, fee))
    }

    fn made(
        &self,
        view: &View,
        parts: Parts,
        witness: WitnessBundle,
        fee: u64,
        missing: Amount,
    ) -> Result<Made, OfflineError> {
        let mut files = parts.files;
        files.add(parts.log, &witness)?;
        let chain = files.chain();
        // the chain can go on in the next log, which has a field of its own
        let logs = chain.iter().take_while(|log| **log != parts.log).chain([&parts.log]);
        let logs = logs.filter_map(|log| files.file(*log)).map(|file| Ok(BASE64_STANDARD.encode(file::save(file)?)));
        let next = parts.next.as_ref();
        let next_file = next.map(|next| file::assemble(&next.genesis, vec![]).and_then(|next| file::save(&next)));
        let request = RequestForm {
            logs: logs.collect::<Result<_, FileError>>()?,
            others: files.copy().others.iter().map(OtherForm::from).collect(),
            next: next_file.transpose()?.map(|next| BASE64_STANDARD.encode(next)),
            coins: next.iter().map(|next| encode::serialize_hex(&next.payment)).collect(),
            keys: parts.keys.into(),
            next_keys: next.map(|next| next.keys.into()),
            spent: parts.spent,
            height: view.tip,
        };
        let checked = check(&request, files.network(), files.root(), files.copy().depth)?;
        Ok(Made { request, tx: witness.tx.compute_txid(), fee, missing, text: checked.text })
    }

    /// Sends an operation with the signatures of two offline keys: the node would take it, the journal has it, two
    /// nameservers have it, and then the network gets it. `at_once` is the one of [`Writer::make_link`].
    pub fn finish(
        &mut self,
        request: &RequestForm,
        signatures: [&SignaturesForm; 2],
        at_once: bool,
    ) -> Result<Step, OfflineError> {
        let _held = hold(&self.folder)?;
        let (view, names) = self.look()?;
        let checked =
            check(request, self.network.files.network(), self.network.files.root(), self.network.files.copy().depth)?;
        let tx = &checked.witness.tx;
        if signatures.iter().any(|own| own.tx != tx.compute_txid()) {
            return Err(OfflineError::OtherSignatures);
        }
        if let Some(next) = checked.next {
            // a journal with a link to an unknown log would stop each later step
            self.network.log(next)?;
            self.check_payments(&view, at_once)?;
        }
        self.check_waiting_link(&view, tx)?;
        let pair = signatures.map(|own| &own.signatures[..]);
        let signed = complete(&checked.keys, tx, &request.spent, Way::Offline, pair)?;
        if let Some(reason) = node::refusal(&self.network.node, &signed)? {
            return Err(OfflineError::Refused(reason));
        }
        let id = signed.compute_txid();
        if self.network.journal.operation(&id).is_none() {
            let mut witness = checked.witness;
            witness.tx = signed;
            let built = Built {
                genesis: checked.genesis,
                witness,
                spent: request.spent.clone(),
                origin: Some(Origin::Offline),
                // a reorganization can put it below the block of the request
                height: request.height.min(view.tip).saturating_sub(names.depth.into()),
                behind: checked.last,
            };
            self.network.journal.add_built(&built).map_err(WriterError::from)?;
        }
        let step = self.send(id, &mut NoSales)?.into();
        self.look()?;
        self.keep();
        Ok(step)
    }
}

impl Writer {
    /// A waiting link gives its place only to the same link with another value of output 1.
    fn check_waiting_link(&self, view: &View, tx: &Transaction) -> Result<(), OfflineError> {
        let End::Link(old) = view.end else { return Ok(()) };
        let waiting = self.network.journal.operation(&old).ok_or(WriterError::NoOperation(old))?;
        let is_same = with_value(&unsigned(waiting.tx()), output(tx).value) == unsigned(tx);
        if is_same { Ok(()) } else { Err(OfflineError::OtherLink(old)) }
    }
}

/// A request that passed every check of the offline program.
pub struct Checked {
    pub witness: WitnessBundle,
    /// The text for the person, one sentence in each line.
    pub text: String,
    keys: LogKeys,
    genesis: Genesis,
    /// The log that a link names.
    next: Option<ContractId>,
    /// The next log has other offline keys.
    has_new_offline_keys: bool,
    /// The last append in front of the operation.
    last: Option<Txid>,
}

fn decode(text: &str) -> Result<Vec<u8>, OfflineError> {
    BASE64_STANDARD.decode(text).map_err(|_| OfflineError::Form)
}

/// The logs of a request, and the last one of them.
fn read_logs(
    request: &RequestForm,
    network: ChainNet,
    root: ContractId,
    depth: u8,
) -> Result<(LogFiles, ContractId), OfflineError> {
    let mut files = LogFiles::new(network, RULE_SET, root, depth);
    let mut last = None;
    for text in &request.logs {
        let content = file::load(&decode(text)?, MAX_FILE)?;
        let id = files.add_log(&content.genesis)?;
        if files.chain().last() != Some(&id) {
            return Err(OfflineError::OtherRoot);
        }
        content.bundles.iter().try_for_each(|witness| files.add(id, witness))?;
        last = Some(id);
    }
    for other in &request.others {
        files.add_other(other.read().ok_or(OfflineError::Form)?)?;
    }
    Ok((files, last.ok_or(OfflineError::Form)?))
}

/// Checks a request and says in words what it does. The program builds the transaction again itself.
pub fn check(request: &RequestForm, network: ChainNet, root: ContractId, depth: u8) -> Result<Checked, OfflineError> {
    let (mut files, id) = read_logs(request, network, root, depth)?;
    let content = files.file(id).ok_or(OfflineError::Form)?;
    let (genesis, witness) =
        (content.genesis.clone(), content.bundles.last().ok_or(OfflineError::OtherOperation)?.clone());
    let keys = request.keys.read().map_err(SettingsError::from)?;
    let linked = files.log(id).and_then(Log::link).copied();
    files.cut(id, files.log(id).map_or(0, |log| log.txs().len() - 1));
    let log = files.log(id).ok_or(OfflineError::Form)?;
    if *log.address() != keys.log_address() {
        return Err(OfflineError::OtherKeys);
    }
    let tx = &witness.tx;
    let kind = witness.bundle.known_transitions.first().map(|known| known.transition.transition_type);
    let last = log.appends().last().map(|append| append.tx);
    let newest = last.map(|last| format!(", the newest one is {last}")).unwrap_or_default();
    let (place, count) = (files.chain().len(), log.appends().len());
    let mut text = format!("root {}, log {place}, {count} appends{newest}\n", id_text(root));
    let has_new_offline_keys = match (kind, linked) {
        (Some(MOVE), None) => check_move(log, &keys, tx, &mut text).map(|()| false)?,
        (Some(LINK), Some(linked)) => check_link(request, log, &keys, &linked, tx, &files, &mut text)?,
        _ => return Err(OfflineError::OtherOperation),
    };
    check_money(request, tx, kind, &mut text)?;
    let _ = writeln!(text, "The transaction is {}.", tx.compute_txid());
    let next = linked.map(|link| link.next_log);
    Ok(Checked { witness, text, keys, genesis, next, has_new_offline_keys, last })
}

fn check_move(log: &Log, keys: &LogKeys, tx: &Transaction, text: &mut String) -> Result<(), OfflineError> {
    let address = keys.link_address();
    if tx.input.len() != 1 {
        return Err(OfflineError::OtherCoins);
    }
    if tx.output.get(1).is_some_and(|output| output.script_pubkey != address) {
        return Err(OfflineError::OtherAddress);
    }
    let own = move_link(log, &[], &address, output(tx).value)?;
    if own.tx != unsigned(tx) {
        return Err(OfflineError::OtherTransaction);
    }
    let _ =
        writeln!(text, "MOVE: the link right goes to a new coin of the same offline keys. Nothing changes for names.");
    Ok(())
}

/// True if the next log has other offline keys.
fn check_link(
    request: &RequestForm,
    log: &Log,
    keys: &LogKeys,
    linked: &Link,
    tx: &Transaction,
    files: &LogFiles,
    text: &mut String,
) -> Result<bool, OfflineError> {
    let (next_id, takes_append_right) = (linked.next_log, linked.takes.is_some());
    let content = request.next.as_ref().ok_or(OfflineError::NoNextLog)?;
    let content = file::load(&decode(content)?, MAX_FILE)?;
    let next = Log::new(log.network(), &RULE_SET, &content.genesis).map_err(LogFilesError::from)?;
    if next.id() != next_id || !content.bundles.is_empty() {
        return Err(OfflineError::NoNextLog);
    }
    if !next.has_rules_of(log) {
        return Err(OfflineError::OtherRules);
    }
    if !next.follows(log.id()) {
        return Err(OfflineError::OtherLogBefore);
    }
    if next.address() == log.address() {
        return Err(OfflineError::SameAddress);
    }
    if output(tx).script_pubkey != *next.address() {
        return Err(OfflineError::OtherAddress);
    }
    let (next_text, has_new_offline_keys) = check_next(request, &next, keys)?;
    let coins: Vec<_> = tx.input.iter().skip(1).map(|input| input.previous_output).collect();
    let own = link(log, next_id, takes_append_right, &coins, next.address(), output(tx).value)?;
    if own.tx != unsigned(tx) {
        return Err(OfflineError::OtherTransaction);
    }
    let _ = writeln!(text, "LINK: this log ends for ever and goes on in the log {}", id_text(next_id));
    let _ = writeln!(text, "{}", link_text(log, takes_append_right, &coins, files)?);
    text.push_str(&next_text);
    Ok(has_new_offline_keys)
}

/// The next log and its two coins belong to the keys of the request, as far as a transaction shows it. Gives the text
/// about them, and if its offline keys are other ones than those of this log.
fn check_next(request: &RequestForm, next: &Log, keys: &LogKeys) -> Result<(String, bool), OfflineError> {
    let own = request.next_keys.ok_or(OfflineError::OtherNextKeys)?.read().map_err(SettingsError::from)?;
    if own.log_address() != *next.address() {
        return Err(OfflineError::OtherNextKeys);
    }
    let txs: Vec<Transaction> = request
        .coins
        .iter()
        .map(|hex| encode::deserialize_hex(hex))
        .collect::<Result<_, _>>()
        .map_err(|_| OfflineError::Form)?;
    let made = |coin: Option<OutPoint>| {
        let coin = coin?;
        let tx = txs.iter().find(|tx| tx.compute_txid() == coin.txid)?;
        tx.output.get(usize::try_from(coin.vout).ok()?)
    };
    let (mut text, mut makers) = (String::new(), BTreeSet::new());
    for (name, coin, address) in
        [("log", next.append_coin(), own.log_address()), ("link", next.link_coin(), own.link_address())]
    {
        let (coin, output) = coin.zip(made(coin)).ok_or(OfflineError::NoCoin(name))?;
        if output.script_pubkey != address {
            return Err(OfflineError::CoinElsewhere(name));
        }
        makers.insert(coin.txid);
        let _ = writeln!(text, "The {name} coin of the next log is {coin} with {} sat.", output.value.to_sat());
    }
    for tx in makers {
        let _ = writeln!(
            text,
            "This program cannot see if the transaction {tx}, which makes a coin of the next log, has a block, so look it \
             up before you sign: without it nobody can write into the next log."
        );
    }
    let [first, second, third] = own.daily;
    let _ = write!(text, "Its daily keys are {first}, {second} and {third}. ");
    let is_same = has_same_offline_keys(&own, keys);
    let [first, second, third] = own.offline;
    text.push_str(&match is_same {
        true => "Its offline keys are the same as now.\n".into(),
        false => format!(
            "It has NEW OFFLINE KEYS: {first}, {second} and {third}. Two of them decide about the next log, and the \
             present ones do not any more.\n"
        ),
    });
    Ok((text, !is_same))
}

/// What the link does with the last append.
fn link_text(
    log: &Log,
    takes_append_right: bool,
    coins: &[OutPoint],
    files: &LogFiles,
) -> Result<String, OfflineError> {
    let (_, last) = log.last(log.appends().len());
    let last = last.ok_or(OfflineError::OtherCoins)?;
    let mut others = files.copy().others.iter().filter(|other| other.spends(last));
    match (takes_append_right, coins) {
        (true, [coin]) if *coin == last => Ok("It keeps every append.".into()),
        (false, []) => {
            let payment = others.find(|other| !other.pays(log.address())).ok_or(OfflineError::OtherCoins)?;
            Ok(format!(
                "It keeps every append, because a wrong payment spent the log coin. The payment is {}. This program \
                 cannot see if it has a block, so look it up before you sign: without it this link does not count, and \
                 the link right is gone.",
                payment.id()
            ))
        }
        (false, [coin]) if *coin == last => {
            let append = log.appends().last().ok_or(OfflineError::OtherCoins)?;
            Ok(format!("It DROPS the newest append {}: {}", append.tx, words(append)))
        }
        (false, [coin]) => {
            let drops = others.find(|other| other.id() == coin.txid && other.pays(log.address()));
            let drops = drops.filter(|_| coin.vout == 1).ok_or(OfflineError::OtherCoins)?;
            Ok(format!(
                "It DROPS the transaction {}, which nobody can read. It keeps every append in front of it.",
                drops.id()
            ))
        }
        _ => Err(OfflineError::OtherCoins),
    }
}

/// The inputs pay the outputs, and each one stands at an address of this log.
fn check_money(
    request: &RequestForm,
    tx: &Transaction,
    kind: Option<TransitionType>,
    text: &mut String,
) -> Result<(), OfflineError> {
    if request.spent.len() != tx.input.len() {
        return Err(KeyError::Outputs.into());
    }
    let sum = request.spent.iter().try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value));
    let fee = sum.and_then(|sum| sum.checked_sub(output(tx).value)).ok_or(OfflineError::MoreThanInputs)?;
    let to = if kind == Some(LINK) { "the log address of the next log" } else { "the link address" };
    let value = output(tx).value.to_sat();
    let _ = writeln!(text, "The fee is {} sat, and {value} sat go to {to}.", fee.to_sat());
    Ok(())
}

fn output(tx: &Transaction) -> TxOut {
    tx.output.get(1).cloned().unwrap_or(TxOut::NULL)
}

fn unsigned(tx: &Transaction) -> Transaction {
    let mut tx = tx.clone();
    tx.input.iter_mut().for_each(|input| input.witness.clear());
    tx
}

/// The lines of an append in words.
pub fn words(append: &Append) -> String {
    let name = |label: &[u8]| rgb_names_resolver::http::plain(&String::from_utf8_lossy(label));
    let lines = append.entries.iter().filter_map(|entry| read_entry(entry)).flatten();
    let line = |line: Line| match line {
        Line::Sale { label, end, .. } => format!("the sale of {} until the block {end}", name(&label)),
        Line::Renewal { label, end, .. } => format!("the renewal of {} until the block {end}", name(&label)),
        Line::Key(_) => "a new offer key".into(),
        Line::Settings { term, grace, .. } => format!("the maximum term {term} and the grace period {grace}"),
        Line::Zone { label, .. } => format!("a log for the names below {}", name(&label)),
    };
    lines.map(line).collect::<Vec<_>>().join(", ")
}

/// The program with one offline key. It asks no network.
pub struct Offline {
    network: ChainNet,
    root: ContractId,
    depth: u8,
    key: OwnKey,
}

impl Offline {
    pub fn open(folder: &Path) -> Result<Self, OfflineError> {
        let form: OfflineForm = read(&folder.join(SETTINGS))?;
        let key = OwnKey::read(&read_secret(&folder.join(&form.key_file))?)?;
        let network = network_of(&form.network)?.0;
        let depth = reader_depth(network, form.confirmation_depth);
        Ok(Offline { network, root: root_of(&form.root)?, depth, key })
    }

    /// Checks the request and gives the text for the person. A next log with other offline keys needs a person who
    /// expects them.
    pub fn read(&self, request: &RequestForm, expects_new_offline_keys: bool) -> Result<Checked, OfflineError> {
        let checked = check(request, self.network, self.root, self.depth)?;
        if checked.has_new_offline_keys && !expects_new_offline_keys {
            return Err(OfflineError::OtherOfflineKeys);
        }
        if checked.keys.offline.contains(&self.key.public()) {
            Ok(checked)
        } else {
            Err(KeyError::OtherKey("offline").into())
        }
    }

    /// Signs the transaction that the person has read.
    pub fn sign(&self, request: &RequestForm, checked: &Checked, read: Txid) -> Result<SignaturesForm, OfflineError> {
        let tx = &checked.witness.tx;
        let found = tx.compute_txid();
        if found != read {
            return Err(OfflineError::NotRead { found, read });
        }
        let signatures = self.key.sign(&checked.keys, tx, &request.spent, Way::Offline)?;
        Ok(SignaturesForm { tx: tx.compute_txid(), signatures })
    }
}
