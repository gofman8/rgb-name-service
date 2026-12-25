//! What the offline keys do: a link to the next log, or a move of the link right. The operator writes a request, the
//! offline program shows it in words and signs it, and the operator sends it with two signatures.
use std::fmt::Write;
use std::path::Path;

use bitcoin::base64::prelude::{BASE64_STANDARD, Engine};
use bitcoin::consensus::encode;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use rgb_names::audit_log::file::{self, FileError, MAX_FILE};
use rgb_names::audit_log::schema::{LINK, MOVE};
use rgb_names::audit_log::writer::{WriteError, link, move_link};
use rgb_names::audit_log::{Append, Line, Log, LogKeys, read_entry};
use rgb_names::spec::RULE_SET;
use rgb_names_resolver::logs::id_text;
use rgb_names_verify::log_files::{LogFiles, LogFilesError, OtherForm};
use rgbstd::containers::WitnessBundle;
use rgbstd::{ChainNet, ContractId, Genesis, TransitionType};
use serde::{Deserialize, Serialize};

use crate::fees::DUST;
use crate::journal::{Built, Origin};
use crate::keys::{KeyError, OwnKey, Way, complete, signed_size};
use crate::network::{End, NetworkError, Trouble, View};
use crate::node;
use crate::sales::NoSales;
use crate::settings::{KeysForm, OfflineForm, SETTINGS, SettingsError, network_of, read, read_secret, root_of};
use crate::writer::{Step, Writer, WriterError, hold};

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
    /// The outputs that the transaction spends, in the order of its inputs.
    pub spent: Vec<TxOut>,
    /// The newest block of the operator.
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

/// Why the offline program signs nothing, or the operator makes no request.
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
    #[error("the next log has other rules than this one")]
    OtherRules,
    #[error("the next log has the same log address")]
    SameAddress,
    #[error("the money goes to another address than the one of the next log")]
    OtherAddress,
    #[error("no transaction of the request makes the {0} coin of the next log")]
    NoCoin(&'static str),
    #[error("the first log coin of the next log is not at its log address")]
    CoinElsewhere,
    #[error("the operation spends other coins than it has to")]
    OtherCoins,
    #[error("the outputs hold more than the inputs")]
    MoreThanInputs,
    #[error("the log has ended: {0}")]
    Ended(Trouble),
    #[error("a link of the operator waits for its first block")]
    LinkWaits,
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

impl From<rgb_names_chain::SourceError> for OfflineError {
    fn from(e: rgb_names_chain::SourceError) -> Self {
        OfflineError::Writer(e.into())
    }
}

/// A request that the operator wrote, with what the person has to know.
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

/// What an operation of the offline keys needs from the operator.
struct Parts {
    log: ContractId,
    keys: LogKeys,
    spent: Vec<TxOut>,
    next: Option<Genesis>,
    coins: Vec<String>,
}

impl Writer {
    /// Says in one sentence what happened to the last log coin.
    pub fn explain(&mut self) -> Result<String, WriterError> {
        let _held = hold(&self.folder)?;
        let (view, _) = self.look()?;
        let log = id_text(view.log);
        if let Some(lost) = view.lost {
            return Ok(format!(
                "the offline keys have signed the operation {lost} of the log {log}, and it is not in the network"
            ));
        }
        Ok(match view.end {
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
        let file = self.network.files.log(log).ok_or(OfflineError::Form)?;
        let make = |value| move_link(file, &[], &address, value);
        let (witness, fee) = self.pay(&spent, &address, &[view.link_coin], fee, &make)?;
        self.made(&view, Parts { log, keys, spent, next: None, coins: vec![] }, witness, fee, Amount::ZERO)
    }

    /// Makes the request for a link to the newest log that is ready. Its form follows from the last log coin.
    pub fn make_link(&mut self, fee: Option<u64>) -> Result<Made, OfflineError> {
        let _held = hold(&self.folder)?;
        let (view, _) = self.look()?;
        let used = self.network.files.chain();
        let next = self.network.journal.logs.iter().rfind(|log| !used.contains(&log.id()));
        let next = next.ok_or(OfflineError::NoNextLog)?.clone();
        let own = self.network.log(view.log)?.clone();
        let last = view.last.map_or(own.coins[0].0, |last| OutPoint::new(last, 1));
        let (takes_append_right, coins) = match view.end {
            End::Open { .. } | End::Trouble(Trouble::Waiting { .. } | Trouble::LinkCoin { height: None, .. }) => {
                (true, vec![last])
            }
            End::Trouble(Trouble::Payment { .. }) => (false, vec![]),
            End::Trouble(Trouble::Unreadable { tx }) => (false, vec![OutPoint::new(tx, 1)]),
            End::Trouble(trouble) => return Err(OfflineError::Ended(trouble)),
            End::Link(_) => return Err(OfflineError::LinkWaits),
        };
        let inputs = [&[view.link_coin], &coins[..]].concat();
        let spent = inputs.iter().map(|coin| self.output(*coin)).collect::<Result<Vec<_>, _>>()?;
        let file = self.network.files.log(view.log).ok_or(OfflineError::Form)?;
        let address = next.keys.log_address();
        let make = |value| link(file, next.id(), takes_append_right, &coins, &address, value);
        let (witness, fee) = self.pay(&spent, &own.keys.link_address(), &inputs, fee, &make)?;
        // the link coin of the next log holds as much as the log coin when it has taken the money of this log
        let [(_, log_coin), (_, link_coin)] = &next.coins;
        let needed = log_coin.value + spent.iter().map(|output| output.value).sum();
        let missing = needed.checked_sub(link_coin.value).unwrap_or(Amount::ZERO);
        let coins = vec![encode::serialize_hex(&next.payment)];
        let parts = Parts { log: view.log, keys: own.keys, spent, next: Some(next.genesis), coins };
        self.made(&view, parts, witness, fee, missing)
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
        let mut lowest = node::rivals(node, inputs)?.fee(size);
        for coin in inputs {
            let line = node::entry(node, coin.txid)?.map(|entry| entry.line).unwrap_or_default();
            lowest = lowest.max(line.fee(size, self.form.fee_rate));
        }
        let fee = fee.unwrap_or(lowest);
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
        let mut files = self.network.files.clone();
        files.add(parts.log, &witness)?;
        let chain = files.chain();
        // the chain can go on in the next log, which has a field of its own
        let logs = chain.iter().take_while(|log| **log != parts.log).chain([&parts.log]);
        let logs = logs.filter_map(|log| files.file(*log)).map(|file| Ok(BASE64_STANDARD.encode(file::save(file)?)));
        let next = parts.next.map(|genesis| file::assemble(&genesis, vec![]).and_then(|next| file::save(&next)));
        let request = RequestForm {
            logs: logs.collect::<Result<_, FileError>>()?,
            others: files.copy().others.iter().map(OtherForm::from).collect(),
            next: next.transpose()?.map(|next| BASE64_STANDARD.encode(next)),
            coins: parts.coins,
            keys: parts.keys.into(),
            spent: parts.spent,
            height: view.tip,
        };
        let checked = check(&request, files.network(), files.root())?;
        Ok(Made { request, tx: witness.tx.compute_txid(), fee, missing, text: checked.text })
    }

    /// Sends an operation with the signatures of two offline keys: the node would take it, the journal has it, two
    /// publishers have it, and then the network gets it.
    pub fn finish(&mut self, request: &RequestForm, signatures: [&SignaturesForm; 2]) -> Result<Step, OfflineError> {
        let _held = hold(&self.folder)?;
        let (view, names) = self.look()?;
        let checked = check(request, self.network.files.network(), self.network.files.root())?;
        let tx = &checked.witness.tx;
        if signatures.iter().any(|own| own.tx != tx.compute_txid()) {
            return Err(OfflineError::OtherSignatures);
        }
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
                height: request.height.min(view.tip).saturating_sub(names.rules.depth.into()),
                behind: checked.last,
            };
            self.network.journal.add_built(&built).map_err(WriterError::from)?;
        }
        let step = self.send(id, &mut NoSales)?.into();
        self.look()?;
        Ok(step)
    }
}

/// A request that passed every check of the offline program.
pub struct Checked {
    pub witness: WitnessBundle,
    /// The text for the person, one sentence in each line.
    pub text: String,
    keys: LogKeys,
    genesis: Genesis,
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
) -> Result<(LogFiles, ContractId), OfflineError> {
    let mut files = LogFiles::new(network, RULE_SET, root);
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
pub fn check(request: &RequestForm, network: ChainNet, root: ContractId) -> Result<Checked, OfflineError> {
    let (mut files, id) = read_logs(request, network, root)?;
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
    match (kind, linked) {
        (Some(MOVE), None) => check_move(log, &keys, tx, &mut text)?,
        (Some(LINK), Some(linked)) => {
            check_link(request, log, linked.next_log, linked.takes.is_some(), tx, &files, &mut text)?;
        }
        _ => return Err(OfflineError::OtherOperation),
    }
    check_money(request, tx, kind, &mut text)?;
    Ok(Checked { witness, text, keys, genesis, last })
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

fn check_link(
    request: &RequestForm,
    log: &Log,
    next_id: ContractId,
    takes_append_right: bool,
    tx: &Transaction,
    files: &LogFiles,
    text: &mut String,
) -> Result<(), OfflineError> {
    let content = request.next.as_ref().ok_or(OfflineError::NoNextLog)?;
    let content = file::load(&decode(content)?, MAX_FILE)?;
    let next = Log::new(log.network(), &RULE_SET, &content.genesis).map_err(LogFilesError::from)?;
    if next.id() != next_id || !content.bundles.is_empty() {
        return Err(OfflineError::NoNextLog);
    }
    if !next.has_rules_of(log) {
        return Err(OfflineError::OtherRules);
    }
    if next.address() == log.address() {
        return Err(OfflineError::SameAddress);
    }
    if output(tx).script_pubkey != *next.address() {
        return Err(OfflineError::OtherAddress);
    }
    check_coins(request, &next)?;
    let coins: Vec<_> = tx.input.iter().skip(1).map(|input| input.previous_output).collect();
    let own = link(log, next_id, takes_append_right, &coins, next.address(), output(tx).value)?;
    if own.tx != unsigned(tx) {
        return Err(OfflineError::OtherTransaction);
    }
    let _ = writeln!(text, "LINK: this log ends for ever and goes on in the log {}", id_text(next_id));
    let _ = writeln!(text, "{}", link_text(log, takes_append_right, &coins, files)?);
    Ok(())
}

/// The two coins of the next log exist, as far as a transaction shows it.
fn check_coins(request: &RequestForm, next: &Log) -> Result<(), OfflineError> {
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
    let log_coin = made(next.append_coin()).ok_or(OfflineError::NoCoin("log"))?;
    made(next.link_coin()).ok_or(OfflineError::NoCoin("link"))?;
    if log_coin.script_pubkey == *next.address() { Ok(()) } else { Err(OfflineError::CoinElsewhere) }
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
            let text = "It keeps every append, because a wrong payment spent the log coin.";
            Ok(format!("{text} The payment is {}.", payment.id()))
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
    };
    lines.map(line).collect::<Vec<_>>().join(", ")
}

/// The program with one offline key. It asks no network.
pub struct Offline {
    network: ChainNet,
    root: ContractId,
    key: OwnKey,
}

impl Offline {
    pub fn open(folder: &Path) -> Result<Self, OfflineError> {
        let form: OfflineForm = read(&folder.join(SETTINGS))?;
        let key = OwnKey::read(&read_secret(&folder.join(&form.key_file))?)?;
        Ok(Offline { network: network_of(&form.network)?.0, root: root_of(&form.root)?, key })
    }

    /// Checks the request and gives the text for the person.
    pub fn read(&self, request: &RequestForm) -> Result<Checked, OfflineError> {
        let checked = check(request, self.network, self.root)?;
        if checked.keys.offline.contains(&self.key.public()) {
            Ok(checked)
        } else {
            Err(KeyError::OtherKey("offline").into())
        }
    }

    /// Signs what the person has read.
    pub fn sign(&self, request: &RequestForm, checked: &Checked) -> Result<SignaturesForm, OfflineError> {
        let tx = &checked.witness.tx;
        let signatures = self.key.sign(&checked.keys, tx, &request.spent, Way::Offline)?;
        Ok(SignaturesForm { tx: tx.compute_txid(), signatures })
    }
}
